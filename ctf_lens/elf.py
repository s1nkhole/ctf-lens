"""
Defensive ELF parser — stdlib only (ELF32/ELF64, little/big endian).

Reads what triage and pwn-style challenges need: headers, segments, sections (with entropy),
the dynamic section (needed libraries, RPATH, binding flags) and symbol tables. It works when the
section header table is missing or tampered with (a common anti-analysis trick): the dynamic
symbols are then found through the program headers instead.
Input is hostile: every read is bounds-checked, counts are capped, damage ends up in
ElfInfo.warnings and never raises past parse_elf().
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .utils import shannon_entropy

MAX_SEGMENTS = 256
MAX_SECTIONS = 4096
MAX_SYMBOLS  = 20_000
MAX_DYNAMIC  = 512

# Program header types
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 3, 0x6474E551, 0x6474E552
PF_X, PF_W, PF_R = 1, 2, 4
# Section header types / flags
SHT_SYMTAB, SHT_NOBITS, SHT_DYNSYM = 2, 8, 11
SHF_WRITE, SHF_ALLOC, SHF_EXEC = 1, 2, 4
# Dynamic tags
DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 1, 4, 5, 6, 10, 11
DT_SONAME, DT_RPATH, DT_BIND_NOW, DT_RUNPATH, DT_FLAGS, DT_FLAGS_1 = 14, 15, 24, 29, 30, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000

ET_NAMES = {0: 'NONE', 1: 'REL (relocatable)', 2: 'EXEC', 3: 'DYN', 4: 'CORE'}
MACHINES = {
    3: 'x86', 8: 'MIPS', 20: 'PowerPC', 21: 'PowerPC64', 40: 'ARM', 62: 'x86-64',
    183: 'AArch64', 243: 'RISC-V', 22: 'S390', 42: 'SuperH', 2: 'SPARC', 43: 'SPARC V9',
}
OS_ABIS = {0: 'System V', 3: 'GNU/Linux', 6: 'Solaris', 9: 'FreeBSD', 12: 'OpenBSD'}


@dataclass
class Segment:
    type:   int
    flags:  int
    offset: int
    vaddr:  int
    filesz: int
    memsz:  int

    @property
    def perms(self) -> str:
        return ('r' if self.flags & PF_R else '-') + ('w' if self.flags & PF_W else '-') + ('x' if self.flags & PF_X else '-')


@dataclass
class Section:
    name:    str
    type:    int
    flags:   int
    addr:    int
    offset:  int
    size:    int
    entropy: float

    @property
    def perms(self) -> str:
        return ('a' if self.flags & SHF_ALLOC else '-') + ('w' if self.flags & SHF_WRITE else '-') + ('x' if self.flags & SHF_EXEC else '-')


@dataclass
class ElfInfo:
    is64:       bool
    little:     bool
    etype:      int
    machine:    int
    os_abi:     int
    entry:      int
    phoff:      int
    shoff:      int
    phnum:      int
    shnum:      int
    shentsize:  int
    shstrndx:   int
    segments:   list[Segment]       = field(default_factory=list)
    sections:   list[Section]       = field(default_factory=list)
    interp:     str                 = ''
    needed:     list[str]           = field(default_factory=list)
    soname:     str                 = ''
    rpath:      str                 = ''
    runpath:    str                 = ''
    dyn_tags:   dict[int, int]      = field(default_factory=dict)
    imports:    list[str]           = field(default_factory=list)    # undefined dynamic symbols
    exports:    list[str]           = field(default_factory=list)    # defined dynamic symbols
    all_symbols: set[str]           = field(default_factory=set)     # names from .dynsym and .symtab
    has_symtab: bool                = False
    image_end:  int                 = 0
    warnings:   list[str]           = field(default_factory=list)

    def segment(self, ptype: int) -> Segment | None:
        return next((s for s in self.segments if s.type == ptype), None)

    @property
    def sections_valid(self) -> bool:
        return bool(self.sections)

    def vaddr_to_offset(self, addr: int) -> int | None:
        for s in self.segments:
            if s.type == PT_LOAD and s.vaddr <= addr < s.vaddr + s.filesz:
                return s.offset + (addr - s.vaddr)
        return None


class _R:
    """Bounds-checked reads with a fixed endianness."""

    def __init__(self, data: bytes, little: bool) -> None:
        self.d = data
        self.e = '<' if little else '>'

    def unpack(self, fmt: str, off: int) -> tuple:
        size = struct.calcsize(self.e + fmt)
        if off < 0 or off + size > len(self.d):
            raise ValueError(f'read outside file at 0x{off:X}')
        return struct.unpack_from(self.e + fmt, self.d, off)

    def cstr(self, off: int, limit: int = 256) -> str:
        if off < 0 or off >= len(self.d):
            raise ValueError(f'string outside file at 0x{off:X}')
        end = self.d.find(b'\x00', off, off + limit)
        end = off + limit if end == -1 else end
        return self.d[off:end].decode('latin-1')


def parse_elf(data: bytes) -> ElfInfo | None:
    """ElfInfo, or None if data is not an ELF. Partial damage is recorded in warnings."""
    if len(data) < 0x34 or data[:4] != b'\x7fELF' or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    is64, little = data[4] == 2, data[5] == 1
    r = _R(data, little)
    try:
        if is64:
            (etype, machine, _ver, entry, phoff, shoff, _fl, _eh, _phes, phnum, shentsize, shnum, shstrndx) = r.unpack('HHIQQQIHHHHHH', 16)
        else:
            (etype, machine, _ver, entry, phoff, shoff, _fl, _eh, _phes, phnum, shentsize, shnum, shstrndx) = r.unpack('HHIIIIIHHHHHH', 16)
    except ValueError:
        return None
    info = ElfInfo(is64=is64, little=little, etype=etype, machine=machine, os_abi=data[7], entry=entry,
                   phoff=phoff, shoff=shoff, phnum=phnum, shnum=shnum, shentsize=shentsize, shstrndx=shstrndx)

    for step in (_read_segments, _read_sections, _read_dynamic, _read_symbols):
        try:
            step(data, r, info)
        except (ValueError, struct.error) as e:
            info.warnings.append(f'{step.__name__.removeprefix("_read_")}: {e}')
    info.image_end = _image_end(info)
    return info


def _read_segments(data: bytes, r: _R, info: ElfInfo) -> None:
    if not info.phnum:
        return
    if info.phnum > MAX_SEGMENTS:
        info.warnings.append(f'{info.phnum} program headers declared; only the first {MAX_SEGMENTS} are read')
    entsize = 56 if info.is64 else 32
    for i in range(min(info.phnum, MAX_SEGMENTS)):
        off = info.phoff + i * entsize
        if off + entsize > len(data):
            info.warnings.append('program header table is truncated')
            break
        if info.is64:
            ptype, flags, offset, vaddr, _pa, filesz, memsz, _al = r.unpack('IIQQQQQQ', off)
        else:
            ptype, offset, vaddr, _pa, filesz, memsz, flags, _al = r.unpack('IIIIIIII', off)
        info.segments.append(Segment(ptype, flags, offset, vaddr, filesz, memsz))
        if ptype == PT_INTERP and 0 <= offset < len(data):
            info.interp = r.cstr(offset, min(max(filesz, 1), 512))


def _read_sections(data: bytes, r: _R, info: ElfInfo) -> None:
    if not info.shoff or not info.shnum:
        return
    entsize = 64 if info.is64 else 40
    if info.shentsize != entsize or info.shoff + entsize > len(data):
        info.warnings.append('section header table is invalid (wrong entry size or offset outside the file)')
        return
    raw: list[tuple] = []
    for i in range(min(info.shnum, MAX_SECTIONS)):
        off = info.shoff + i * entsize
        if off + entsize > len(data):
            info.warnings.append('section header table is truncated')
            break
        if info.is64:
            raw.append(r.unpack('IIQQQQIIQQ', off))
        else:
            raw.append(r.unpack('IIIIIIIIII', off))
    names_off = None
    if 0 <= info.shstrndx < len(raw):
        names_off = raw[info.shstrndx][4]
    for name_idx, stype, flags, addr, offset, size, *_ in raw:
        try:
            name = r.cstr(names_off + name_idx, 64) if names_off is not None else ''
        except ValueError:
            name = ''
        body = data[offset:offset + size] if stype != SHT_NOBITS and size else b''
        info.sections.append(Section(name, stype, flags, addr, offset, size,
                                     shannon_entropy(body[:1 << 20]) if body else 0.0))


def _read_dynamic(data: bytes, r: _R, info: ElfInfo) -> None:
    dyn = info.segment(PT_DYNAMIC)
    if dyn is None:
        return
    width = 16 if info.is64 else 8
    entries: list[tuple[int, int]] = []
    for i in range(min(dyn.filesz // width, MAX_DYNAMIC)):
        tag, val = r.unpack('qQ' if info.is64 else 'iI', dyn.offset + i * width)
        if tag == 0:
            break
        entries.append((tag, val))
        info.dyn_tags[tag] = val
    strtab = info.vaddr_to_offset(info.dyn_tags[DT_STRTAB]) if DT_STRTAB in info.dyn_tags else None
    if strtab is None:
        return
    for tag, val in entries:
        if tag in (DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH):
            try:
                text = r.cstr(strtab + val)
            except ValueError:
                continue
            if tag == DT_NEEDED:
                info.needed.append(text)
            elif tag == DT_SONAME:
                info.soname = text
            elif tag == DT_RPATH:
                info.rpath = text
            else:
                info.runpath = text


def _symbols(r: _R, info: ElfInfo, table: int, count: int, strtab: int) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    entsize = 24 if info.is64 else 16
    for i in range(min(count, MAX_SYMBOLS)):
        off = table + i * entsize
        if off + entsize > len(r.d):
            break
        if info.is64:
            name, _info, _other, shndx, _value, _size = r.unpack('IBBHQQ', off)
        else:
            name, _value, _size, _info, _other, shndx = r.unpack('IIIBBH', off)
        if i == 0 or not name:
            continue
        try:
            out.append((r.cstr(strtab + name), shndx))
        except ValueError:
            continue
    return out


def _read_symbols(data: bytes, r: _R, info: ElfInfo) -> None:
    entsize = 24 if info.is64 else 16
    dynsyms: list[tuple[str, int]] = []
    by_type = {s.type: i for i, s in enumerate(info.sections) if s.type in (SHT_SYMTAB, SHT_DYNSYM)}
    raw_sections = _raw_links(data, r, info)

    if SHT_DYNSYM in by_type:
        sec = info.sections[by_type[SHT_DYNSYM]]
        link = raw_sections.get(by_type[SHT_DYNSYM])
        if link is not None and link < len(info.sections):
            dynsyms = _symbols(r, info, sec.offset, sec.size // entsize, info.sections[link].offset)
    elif DT_SYMTAB in info.dyn_tags and DT_STRTAB in info.dyn_tags:
        # No usable section headers: locate the tables through the dynamic section instead.
        symtab = info.vaddr_to_offset(info.dyn_tags[DT_SYMTAB])
        strtab = info.vaddr_to_offset(info.dyn_tags[DT_STRTAB])
        if symtab is not None and strtab is not None:
            count = 0
            hash_off = info.vaddr_to_offset(info.dyn_tags[DT_HASH]) if DT_HASH in info.dyn_tags else None
            if hash_off is not None:
                count = r.unpack('II', hash_off)[1]                       # DT_HASH: nchain == symbol count
            else:
                count = _symbol_count(info, symtab) // entsize
            dynsyms = _symbols(r, info, symtab, count, strtab)
    for name, shndx in dynsyms:
        (info.imports if shndx == 0 else info.exports).append(name)
        info.all_symbols.add(name)

    if SHT_SYMTAB in by_type:
        info.has_symtab = True
        sec = info.sections[by_type[SHT_SYMTAB]]
        link = raw_sections.get(by_type[SHT_SYMTAB])
        if link is not None and link < len(info.sections):
            info.all_symbols.update(n for n, _ in _symbols(r, info, sec.offset, sec.size // entsize,
                                                           info.sections[link].offset))


# Dynamic tags whose value is the address of another table that may follow .dynsym in the file.
_NEIGHBOUR_TAGS = (4, 5, 7, 17, 23, 0x6FFFFEF5, 0x6FFFFFF0, 0x6FFFFFFC, 0x6FFFFFFE, 12, 13, 25, 26)


def _symbol_count(info: ElfInfo, symtab_off: int) -> int:
    """
    Bytes between the dynamic symbol table and the next structure that follows it (string table,
    version info, relocations, the dynamic section itself, end of file). Without section headers the
    symbol count is not stored anywhere, and the order of these tables is up to the linker.
    """
    ends: list[int] = []
    for tag in _NEIGHBOUR_TAGS:
        if tag in info.dyn_tags:
            off = info.vaddr_to_offset(info.dyn_tags[tag])
            if off is not None and off > symtab_off:
                ends.append(off)
    dyn = info.segment(PT_DYNAMIC)
    if dyn is not None and dyn.offset > symtab_off:
        ends.append(dyn.offset)
    return (min(ends) - symtab_off) if ends else 0


def _raw_links(data: bytes, r: _R, info: ElfInfo) -> dict[int, int]:
    """sh_link of every symbol-table section (index of its string table)."""
    entsize = 64 if info.is64 else 40
    links: dict[int, int] = {}
    for i, s in enumerate(info.sections):
        if s.type in (SHT_SYMTAB, SHT_DYNSYM):
            off = info.shoff + i * entsize
            links[i] = r.unpack('IIQQQQIIQQ' if info.is64 else 'IIIIIIIIII', off)[6]
    return links


def _image_end(info: ElfInfo) -> int:
    """First byte after everything the ELF structures account for."""
    ends = [info.phoff + info.phnum * (56 if info.is64 else 32)] if info.phnum else []
    ends += [s.offset + s.filesz for s in info.segments if s.type != PT_GNU_STACK]
    if info.sections:
        ends += [s.offset + s.size for s in info.sections if s.type != SHT_NOBITS]
        ends.append(info.shoff + info.shnum * info.shentsize)
    return max(ends, default=0)

"""
ELF triage analyzer: hardening (checksec-style), layout anomalies, packers, trailing data,
dangerous libc imports and behaviour groups. Parsing lives in ctf_lens.elf.

Findings are hints for a human analyst: an imported function does not prove behaviour.
Entry point: analyze_elf(data, result)
"""

from __future__ import annotations

import re

from ..elf import (
    parse_elf, ElfInfo, ET_NAMES, MACHINES, OS_ABIS,
    PT_LOAD, PT_GNU_STACK, PT_GNU_RELRO, PF_X, PF_W,
    DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DF_BIND_NOW, DF_1_NOW, DF_1_PIE, SHF_EXEC,
)
from ..models import Finding, AnalysisResult
from ..utils import detect_filetype, shannon_entropy

HIGH_ENTROPY  = 7.2
LARGE_TRAILER = 4096

# Classic stack-overflow / format-string primitives (the __isoc99_ prefix is gcc's rename of scanf & co).
UNSAFE_LIBC = frozenset({'gets', 'strcpy', 'stpcpy', 'strcat', 'sprintf', 'vsprintf', 'scanf'})

# (title, ATT&CK id, severity, minimum distinct functions, functions)
API_GROUPS: list[tuple[str, str, str, int, frozenset[str]]] = [
    ('anti-debugging (ptrace)', 'T1622', 'MEDIUM', 1, frozenset({'ptrace'})),
    ('program execution', '', 'INFO', 1,
     frozenset({'system', 'popen', 'execve', 'execv', 'execvp', 'execl', 'execlp', 'execle', 'fexecve'})),
    ('networking', 'T1095', 'INFO', 3,
     frozenset({'socket', 'connect', 'bind', 'listen', 'accept', 'send', 'recv', 'sendto', 'recvfrom',
                'gethostbyname', 'getaddrinfo'})),
    ('dynamic loading', '', 'INFO', 2, frozenset({'dlopen', 'dlsym'})),
    ('memory permission changes', '', 'INFO', 1, frozenset({'mprotect', 'pkey_mprotect'})),
    ('privilege changes', '', 'INFO', 1, frozenset({'setuid', 'setgid', 'setreuid', 'setresuid', 'seteuid', 'capset'})),
]


def _canon(sym: str) -> str:
    """'__isoc99_scanf@GLIBC_2.7' → 'scanf'."""
    name = sym.split('@')[0]
    return name.removeprefix('__isoc99_')


def analyze_elf(data: bytes, result: AnalysisResult) -> None:
    info = parse_elf(data)
    if info is None:
        result.findings.append(Finding(
            title       = 'ELF header is damaged',
            severity    = 'MEDIUM',
            description = 'The file starts like an ELF but the header cannot be parsed (truncated or tampered).',
            technique   = 'ELF Analysis',
        ))
        return

    hardening = _hardening(info)
    _summary(info, hardening, result)
    _record_details(info, hardening, result)
    _layout_checks(data, info, hardening, result)
    _import_checks(info, result)
    _trailing_data(data, info, result)
    _flag_named_sections(data, info, result)
    for w in info.warnings:
        result.findings.append(Finding(
            title       = 'ELF parsing warning',
            severity    = 'MEDIUM',
            description = f'{w} — structure is damaged or deliberately malformed.',
            technique   = 'ELF Analysis',
        ))


# ── hardening ────────────────────────────────────────────────────────────────

def _hardening(info: ElfInfo) -> dict:
    stack = info.segment(PT_GNU_STACK)
    nx    = bool(stack is not None and not stack.flags & PF_X)
    flags, flags1 = info.dyn_tags.get(DT_FLAGS, 0), info.dyn_tags.get(DT_FLAGS_1, 0)
    pie   = info.etype == 3 and bool(info.interp or flags1 & DF_1_PIE)
    bind_now = DT_BIND_NOW in info.dyn_tags or bool(flags & DF_BIND_NOW) or bool(flags1 & DF_1_NOW)
    relro = 'none'
    if info.segment(PT_GNU_RELRO) is not None:
        relro = 'full' if bind_now else 'partial'
    have_symbols = bool(info.all_symbols)
    canary = ('__stack_chk_fail' in info.all_symbols or '__stack_chk_guard' in info.all_symbols) if have_symbols else None
    fortify = any(s.startswith('__') and s.endswith('_chk') and s != '__stack_chk_fail'
                  for s in info.all_symbols) if have_symbols else None
    # static: no interpreter and no needed libs — but a DYN file that exports symbols is a shared library
    static = (not info.interp and not info.needed and info.segment(PT_LOAD) is not None
              and (info.etype == 2 or (info.etype == 3 and bool(info.entry) and not info.exports and not info.soname)))
    return {
        'nx': nx, 'pie': pie, 'relro': relro, 'canary': canary, 'fortify': fortify,
        'stripped': (not info.has_symtab) if info.sections else None, 'static': static,
        'rpath': info.rpath or info.runpath or '',
    }


def _tri(value: bool | None, yes: str = 'yes', no: str = 'no') -> str:
    return 'unknown (no symbols)' if value is None else (yes if value else no)


def _kind(info: ElfInfo, h: dict) -> str:
    if info.etype == 3:
        return 'PIE executable' if h['pie'] else 'shared object'
    if info.etype == 2:
        return 'executable'
    return ET_NAMES.get(info.etype, f'type {info.etype}')


def _summary(info: ElfInfo, h: dict, result: AnalysisResult) -> None:
    arch = MACHINES.get(info.machine, f'machine {info.machine}')
    bits = '64-bit' if info.is64 else '32-bit'
    endian = 'little-endian' if info.little else 'big-endian'
    linking = 'statically linked' if h['static'] else f'dynamically linked ({info.interp or "no interpreter"})'
    rows = [
        f"NX (non-exec stack): {'enabled' if h['nx'] else 'DISABLED'}",
        f"PIE:                 {'enabled' if h['pie'] else 'no'}",
        f"RELRO:               {h['relro']}",
        f"Stack canary:        {_tri(h['canary'], 'found', 'none')}",
        f"FORTIFY_SOURCE:      {_tri(h['fortify'], 'yes', 'no')}",
        f"Symbols:             {_tri(h['stripped'], 'stripped (no .symtab)', 'present').replace('unknown (no symbols)', 'unknown (no section headers)')}",
    ]
    result.findings.append(Finding(
        title       = f'ELF {_kind(info, h)}: {arch}, {bits} {endian}',
        severity    = 'INFO',
        description = (
            f'{linking}; OS/ABI {OS_ABIS.get(info.os_abi, info.os_abi)}; entry 0x{info.entry:X}. '
            + (f'Needs: {", ".join(info.needed[:6])}{"…" if len(info.needed) > 6 else ""}.' if info.needed else '')
        ),
        data        = '\n'.join(rows),
        hint        = 'For analysis: readelf, objdump, gdb, ghidra, radare2.',
        technique   = 'ELF Analysis',
    ))


def _record_details(info: ElfInfo, h: dict, result: AnalysisResult) -> None:
    result.details['elf'] = {
        'class': 64 if info.is64 else 32,
        'endian': 'little' if info.little else 'big',
        'type': ET_NAMES.get(info.etype, str(info.etype)),
        'machine': MACHINES.get(info.machine, str(info.machine)),
        'entry': info.entry,
        'interpreter': info.interp,
        'needed': info.needed,
        'hardening': h,
        'segments': [{'type': s.type, 'perms': s.perms, 'offset': s.offset, 'vaddr': s.vaddr,
                      'file_size': s.filesz, 'mem_size': s.memsz} for s in info.segments],
        'sections': [{'name': s.name, 'type': s.type, 'perms': s.perms, 'offset': s.offset, 'size': s.size,
                      'entropy': round(s.entropy, 3)} for s in info.sections],
        'imports': info.imports,
        'exports': info.exports,
    }


# ── anomalies ────────────────────────────────────────────────────────────────

def _layout_checks(data: bytes, info: ElfInfo, h: dict, result: AnalysisResult) -> None:
    def add(title: str, severity: str, description: str, data_: str = '') -> None:
        result.findings.append(Finding(title=title, severity=severity, description=description,
                                       data=data_, technique='ELF Analysis'))

    if info.etype in (2, 3) and not info.sections and info.phnum:
        add('ELF section header table is missing', 'MEDIUM',
            'readelf -S, objdump -d and many disassemblers show nothing without it (sstrip, or a deliberate '
            'anti-analysis trick). Program headers are intact'
            + (f', and {len(info.imports)} dynamic symbols were recovered through them.' if info.imports else '.'))
    if not h['nx'] and info.etype in (2, 3):
        add('Executable stack (no NX)', 'MEDIUM',
            'PT_GNU_STACK is missing or marked executable: shellcode on the stack runs (classic pwn target).')
    for seg in info.segments:
        if seg.type == PT_LOAD and seg.flags & PF_X and seg.flags & PF_W:
            add('Writable + executable segment', 'MEDIUM',
                f'LOAD segment at 0x{seg.vaddr:X} is rwx: self-modifying code, an unpacker, or a pwn target.')
    if info.entry and info.etype in (2, 3):
        owner = next((s for s in info.segments if s.type == PT_LOAD and s.vaddr <= info.entry < s.vaddr + s.memsz), None)
        if owner is None:
            add('Entry point is outside every LOAD segment', 'MEDIUM',
                f'e_entry 0x{info.entry:X} maps to no loaded segment (damaged header or anti-analysis trick).')
        elif not owner.flags & PF_X:
            add('Entry point in a non-executable segment', 'MEDIUM', f'e_entry 0x{info.entry:X} is not executable.')

    # Packers
    if b'UPX!' in data[:4096] or b'UPX!' in data[-4096:]:
        add('Packer indicator: UPX', 'HIGH',
            'The UPX marker is present: the real program is unpacked at runtime. Try `upx -d file` first.')
    for seg in info.segments:
        if seg.type == PT_LOAD and seg.flags & PF_X and seg.filesz >= 4096:
            ent = shannon_entropy(data[seg.offset:seg.offset + seg.filesz][:1 << 20])
            if ent >= HIGH_ENTROPY:
                add(f'High-entropy executable segment ({ent:.2f})', 'HIGH',
                    'Code that looks compressed or encrypted — likely packed.')

    if info.rpath or info.runpath:
        add('RPATH/RUNPATH is set', 'INFO',
            f'Library search path baked in: {info.rpath or info.runpath}. A writable directory here enables library hijacking.')
    if h['stripped']:
        add('No symbol table (stripped)', 'INFO', 'Function names are gone; expect to work from strings, imports and disassembly.')


def _import_checks(info: ElfInfo, result: AnalysisResult) -> None:
    names = {_canon(s) for s in info.imports}
    unsafe = sorted(names & UNSAFE_LIBC)
    if unsafe:
        result.findings.append(Finding(
            title       = f'Unsafe libc functions imported ({len(unsafe)})',
            severity    = 'MEDIUM',
            description = 'Classic buffer-overflow / format-string primitives. Check whether their arguments are '
                          'attacker-controlled; an import is a lead, not a verdict.',
            data        = ', '.join(unsafe),
            technique   = 'ELF Imports',
        ))
    for title, attack, severity, minimum, funcs in API_GROUPS:
        hit = sorted(names & funcs)
        if len(hit) < minimum:
            continue
        tag = f' ({attack})' if attack else ''
        result.findings.append(Finding(
            title       = f'Imports suggest: {title}{tag}',
            severity    = severity,
            description = 'Dynamic symbols typical for this behaviour. An import is a hint, not proof.',
            data        = ', '.join(hit),
            technique   = 'ELF Imports',
        ))


def _trailing_data(data: bytes, info: ElfInfo, result: AnalysisResult) -> None:
    end = info.image_end
    if not end or info.etype == 1 or len(data) - end < 1:
        return
    blob = data[end:]
    kind, _cat = detect_filetype(blob[:64]) if len(blob) >= 4 else ('UNKNOWN', '')
    if kind not in ('UNKNOWN', 'TEXT'):
        title, severity, extra = f'Data after the ELF image contains a {kind} file', 'HIGH', ' Appended payload or self-extractor.'
    elif len(blob) >= LARGE_TRAILER:
        title, severity, extra = f'Data after the ELF image ({len(blob):,} bytes)', 'MEDIUM', ' Not loaded by the kernel.'
    else:
        title, severity, extra = f'Data after the ELF image ({len(blob)} bytes)', 'INFO', ''
    result.carved.append(('TRAILING', end))
    result.findings.append(Finding(
        title       = title,
        severity    = severity,
        description = f'{len(blob):,} bytes follow everything the ELF headers describe (entropy {shannon_entropy(blob[:1 << 20]):.2f}/8).{extra}',
        data        = f'Offset: {end} (0x{end:X})',
        hint        = 'Re-run with --extract DIR to save it.',
        technique   = 'File Carving',
        offset      = end,
    ))


_RE_FLAG_WORD = re.compile(r'(?<![A-Za-z0-9])(?:flag|ctf)(?![A-Za-z0-9])', re.IGNORECASE)


def _flag_named_sections(data: bytes, info: ElfInfo, result: AnalysisResult) -> None:
    """A section named flag/.ctf is a strong hint; the bare words in strings are only a lead."""
    if any('flag' in s.name.lower() or s.name.lower() == '.ctf' for s in info.sections):
        result.findings.append(Finding(
            title       = 'Suspicious ELF sections',
            severity    = 'HIGH',
            description = "A section is named 'flag' or '.ctf'.",
            technique   = 'ELF Analysis',
        ))
    # whole words only: 'flags' / '_dl_stack_flags' in glibc strings must not count
    words = [s for s in result._strings_cache if _RE_FLAG_WORD.search(s)]
    if words:
        result.findings.append(Finding(
            title       = f"Strings mention 'flag' or 'ctf' ({len(words)})",
            severity    = 'MEDIUM',
            description = 'Prompts, file names or messages that name the flag:',
            data        = '\n'.join(dict.fromkeys(w[:100] for w in words))[:600],
            technique   = 'ELF Analysis',
        ))

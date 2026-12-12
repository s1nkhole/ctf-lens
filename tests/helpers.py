"""Builders for synthetic test files. Stdlib only, so the same tests run in a
zero-dependency environment (generated at test time instead of committing binaries)."""
from __future__ import annotations

import struct
import zlib


# ── PNG ──────────────────────────────────────────────────────────────────────

def png_chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xFFFFFFFF)


def build_png(width: int = 16, height: int = 16, extra_chunks: tuple[tuple[bytes, bytes], ...] = ()) -> bytes:
    """A valid 8-bit RGB PNG with a deterministic gradient; extra chunks go before IEND."""
    rows = b''.join(
        b'\x00' + bytes((x * 7 + y * 13 + c * 40) % 256 for x in range(width) for c in range(3))
        for y in range(height)
    )
    ihdr = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    out  = b'\x89PNG\r\n\x1a\n' + png_chunk(b'IHDR', ihdr)
    for kind, data in extra_chunks:
        out += png_chunk(kind, data)
    return out + png_chunk(b'IDAT', zlib.compress(rows)) + png_chunk(b'IEND', b'')


# ── PE (just enough structure for signature validation) ──────────────────────

def build_pe_stub(size: int = 400) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3C, 0x80)
    return bytes(dos) + b'PE\x00\x00' + b'\x4c\x01' + b'\x00' * (size - 0x86)


# ── ZipCrypto (the legacy "password" zip) ────────────────────────────────────

_CRC_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if _c & 1 else _c >> 1
    _CRC_TABLE.append(_c)


class _ZipCryptoKeys:
    def __init__(self, password: bytes) -> None:
        self.k = [0x12345678, 0x23456789, 0x34567890]
        for b in password:
            self.update(b)

    @staticmethod
    def _crc(c: int, b: int) -> int:
        return _CRC_TABLE[(c ^ b) & 0xFF] ^ (c >> 8)

    def update(self, b: int) -> None:
        self.k[0] = self._crc(self.k[0], b)
        self.k[1] = ((self.k[1] + (self.k[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        self.k[2] = self._crc(self.k[2], self.k[1] >> 24)

    def stream_byte(self) -> int:
        t = (self.k[2] | 2) & 0xFFFF
        return ((t * (t ^ 1)) >> 8) & 0xFF

    def encrypt(self, plain: bytes) -> bytes:
        out = bytearray()
        for p in plain:
            out.append(p ^ self.stream_byte())
            self.update(p)
        return bytes(out)


def build_zipcrypto_zip(name: str, content: bytes, password: str) -> bytes:
    """Single-file ZIP, stored (no compression), encrypted with ZipCrypto."""
    crc    = zlib.crc32(content) & 0xFFFFFFFF
    header = bytes(range(1, 12)) + bytes([crc >> 24])         # 11 filler bytes + check byte
    body   = _ZipCryptoKeys(password.encode()).encrypt(header + content)
    nm     = name.encode()
    local  = struct.pack('<4sHHHHHIIIHH', b'PK\x03\x04', 20, 1, 0, 0, 0x21, crc, len(body), len(content), len(nm), 0) + nm + body
    central = struct.pack('<4sHHHHHHIIIHHHHHII', b'PK\x01\x02', 20, 20, 1, 0, 0, 0x21, crc,
                          len(body), len(content), len(nm), 0, 0, 0, 0, 0, 0) + nm
    eocd = struct.pack('<4sHHHHIIH', b'PK\x05\x06', 0, 0, 1, 1, len(central), len(local), 0)
    return local + central + eocd


# ── PDF ──────────────────────────────────────────────────────────────────────

def build_pdf(streams: list[bytes], extra_objects: bytes = b'') -> bytes:
    """Minimal PDF whose content streams are Flate-compressed."""
    out = b'%PDF-1.4\n'
    for i, raw in enumerate(streams, 1):
        comp = zlib.compress(raw)
        out += (f'{i} 0 obj\n<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n').encode() + comp + b'\nendstream\nendobj\n'
    return out + extra_objects + b'trailer\n<< /Root 1 0 R >>\n%%EOF\n'


# ── Full synthetic PE builder ─────────────────────────────────────────────────

def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


DEFAULT_IMPORTS = {
    'KERNEL32.dll': ['ExitProcess', 'GetLastError', 'GetModuleHandleA', 'CreateFileA', 'ReadFile',
                     'WriteFile', 'CloseHandle', 'GetCommandLineA'],
    'USER32.dll':   ['MessageBoxA', 'GetMessageA'],
}


def build_pe(
    *,
    is64: bool = True,
    sections: list[dict] | None = None,
    imports: dict[str, list[str]] | None = None,
    timestamp: int = 1_700_000_000,
    entry_section: int = 0,
    dll: bool = False,
    subsystem: int = 3,
    tls_callbacks: int = 0,
    clr: bool = False,
    overlay: bytes = b'',
    cert: bytes = b'',
    export_names: list[str] | None = None,
    delay_imports: dict[str, list[str]] | None = None,
    pdb_path: str | None = None,
) -> bytes:
    """
    Spec-conforming PE32/PE32+ assembled from parts (no compiler needed).
    sections: [{'name', 'data', 'flags', 'vsize'(optional)}]; data=b'' with a vsize gives an
    on-disk-empty section (UPX0 style). imports=None uses a plausible default table, {} means none.
    """
    width   = 8 if is64 else 4
    imports = DEFAULT_IMPORTS if imports is None else imports
    sections = sections if sections is not None else [
        {'name': '.text', 'data': b'\x55\x8b\xec' + bytes(range(32, 120)) * 6, 'flags': 0x60000020},
        {'name': '.data', 'data': b'hello world, plain data section. ' * 20, 'flags': 0xC0000040},
    ]
    entries = [dict(s) for s in sections]
    if imports:
        entries.append({'name': '.idata', 'gen': 'idata', 'flags': 0x40000040})
    if export_names:
        entries.append({'name': '.edata', 'gen': 'edata', 'flags': 0x40000040})
    if tls_callbacks:
        entries.append({'name': '.tls', 'gen': 'tls', 'flags': 0xC0000040})
    if delay_imports:
        entries.append({'name': '.didat', 'gen': 'didata', 'flags': 0x40000040})
    if pdb_path:
        entries.append({'name': '.dbg', 'gen': 'debug', 'flags': 0x40000040})

    # Pass 1: RVAs (generated sections are sized after their content, so assign provisional pages).
    optsize  = 240 if is64 else 224
    nsec     = len(entries)
    hdr_size = _align(0x80 + 24 + optsize + 40 * nsec, 0x200)
    image_base = 0x140000000 if is64 else 0x400000
    rva = 0x1000
    for e in entries:
        e['rva'] = rva
        provisional = len(e.get('data', b'')) if 'gen' not in e else 0x1000
        rva += _align(max(e.get('vsize', 0), provisional, 1), 0x1000)
    dirs = {}

    def idata(base: int) -> bytes:
        dlls = list(imports.items())
        desc = (len(dlls) + 1) * 20
        pos, int_pos, iat_pos = desc, [], []
        for _d, fs in dlls:
            int_pos.append(pos); pos += (len(fs) + 1) * width
        for _d, fs in dlls:
            iat_pos.append(pos); pos += (len(fs) + 1) * width
        hn: list[list[int]] = []
        blob = bytearray()
        for _d, fs in dlls:
            row = []
            for f in fs:
                if f.startswith('#'):
                    row.append(-1); continue
                row.append(pos + len(blob))
                entry = struct.pack('<H', 0) + f.encode() + b'\x00'
                blob += entry + (b'\x00' if len(entry) % 2 else b'')
            hn.append(row)
        name_pos = []
        for d, _fs in dlls:
            name_pos.append(pos + len(blob)); blob += d.encode() + b'\x00'
        out = bytearray(pos + len(blob))
        out[pos:] = blob
        ordflag = 1 << (63 if is64 else 31)
        for k, (_d, fs) in enumerate(dlls):
            struct.pack_into('<IIIII', out, 20 * k, base + int_pos[k], 0, 0, base + name_pos[k], base + iat_pos[k])
            for j, f in enumerate(fs):
                val = (ordflag | int(f[1:])) if f.startswith('#') else base + hn[k][j]
                for arr in (int_pos[k], iat_pos[k]):
                    struct.pack_into('<Q' if is64 else '<I', out, arr + width * j, val)
        dirs[1] = (base, desc)
        return bytes(out)

    def edata(base: int) -> bytes:
        names = export_names or []
        n = len(names)
        head = 40
        addr, nptr, ords = head, head + 4 * n, head + 8 * n
        strs_at = head + 10 * n
        blob, name_rvas = bytearray(), []
        for nm in names:
            name_rvas.append(base + strs_at + len(blob)); blob += nm.encode() + b'\x00'
        dll_name_rva = base + strs_at + len(blob); blob += b'sample.dll\x00'
        out = bytearray(strs_at) + blob
        struct.pack_into('<IIHHIIIIIII', out, 0, 0, 0, 0, 0, dll_name_rva, 1, n, n, base + addr, base + nptr, base + ords)
        for i in range(n):
            struct.pack_into('<I', out, addr + 4 * i, 0x1000)
            struct.pack_into('<I', out, nptr + 4 * i, name_rvas[i])
            struct.pack_into('<H', out, ords + 2 * i, i)
        dirs[0] = (base, len(out))
        return bytes(out)

    def tls(base: int) -> bytes:
        dir_size = 40 if is64 else 24
        idx_at, cb_at, raw_at = dir_size, dir_size + 8, dir_size + 8 + (tls_callbacks + 1) * width
        out = bytearray(raw_at + 8)
        code_va = image_base + 0x1000
        fmt = '<QQQQII' if is64 else '<IIIIII'
        struct.pack_into(fmt, out, 0, image_base + base + raw_at, image_base + base + raw_at + 8,
                         image_base + base + idx_at, image_base + base + cb_at, 0, 0)
        for i in range(tls_callbacks):
            struct.pack_into('<Q' if is64 else '<I', out, cb_at + width * i, code_va + 0x10 * i)
        dirs[9] = (base, dir_size)
        return bytes(out)


    def didata(base: int) -> bytes:
        dlls = list(delay_imports.items())
        desc = (len(dlls) + 1) * 32
        pos, int_pos, iat_pos = desc, [], []
        for _d, fs in dlls:
            int_pos.append(pos); pos += (len(fs) + 1) * width
        for _d, fs in dlls:
            iat_pos.append(pos); pos += (len(fs) + 1) * width
        blob, hn, name_pos = bytearray(), [], []
        for _d, fs in dlls:
            row = []
            for f in fs:
                row.append(pos + len(blob))
                entry = struct.pack('<H', 0) + f.encode() + b'\x00'
                blob += entry + (b'\x00' if len(entry) % 2 else b'')
            hn.append(row)
        for d, _fs in dlls:
            name_pos.append(pos + len(blob)); blob += d.encode() + b'\x00'
        out = bytearray(pos + len(blob)); out[pos:] = blob
        for k, (_d, fs) in enumerate(dlls):
            struct.pack_into('<8I', out, 32 * k, 1, base + name_pos[k], 0, base + iat_pos[k], base + int_pos[k], 0, 0, 0)
            for j, f in enumerate(fs):
                for arr in (int_pos[k], iat_pos[k]):
                    struct.pack_into('<Q' if is64 else '<I', out, arr + width * j, base + hn[k][j])
        dirs[13] = (base, desc)
        return bytes(out)

    def debug(base: int) -> bytes:
        path = pdb_path.encode() + b'\x00'
        cv = b'RSDS' + struct.pack('<IHH', 0x12345678, 0x9ABC, 0xDEF0) + bytes(range(1, 9)) + struct.pack('<I', 3) + path
        # PointerToRawData (file offset) is patched in pass 2, once the section's position is known.
        entry = struct.pack('<IIHHIIII', 0, 1_700_000_000, 0, 0, 2, len(cv), base + 28, 0)
        dirs[6] = (base, 28)
        return entry + cv

    for e in entries:
        if 'gen' in e:
            e['data'] = {'idata': idata, 'edata': edata, 'tls': tls, 'didata': didata, 'debug': debug}[e['gen']](e['rva'])
    if clr:
        dirs[14] = (0x1000, 0x48)

    # Pass 2: file layout
    raw_ptr = hdr_size
    for e in entries:
        data = e.get('data', b'')
        e['rsize'] = _align(len(data), 0x200) if data else 0
        e['rptr']  = raw_ptr if data else 0
        e['vsize_f'] = max(e.get('vsize', 0), len(data))
        if e.get('gen') == 'debug':
            e['data'] = e['data'][:24] + struct.pack('<I', e['rptr'] + 28) + e['data'][28:]    # PointerToRawData
        raw_ptr += e['rsize']
    last_rva_end = max((e['rva'] + _align(max(e['vsize_f'], 1), 0x1000) for e in entries), default=0x1000)

    out = bytearray(hdr_size)
    out[0:2] = b'MZ'
    struct.pack_into('<I', out, 0x3C, 0x80)
    out[0x80:0x84] = b'PE\x00\x00'
    chars = (0x22 if is64 else 0x102) | (0x2000 if dll else 0)
    struct.pack_into('<HHIIIHH', out, 0x84, 0x8664 if is64 else 0x14C, nsec, timestamp, 0, 0, optsize, chars)
    opt = 0x98
    struct.pack_into('<H', out, opt, 0x20B if is64 else 0x10B)
    struct.pack_into('<I', out, opt + 16, entries[entry_section]['rva'] if entries else 0)
    if is64:
        struct.pack_into('<Q', out, opt + 24, image_base)
    else:
        struct.pack_into('<I', out, opt + 28, image_base)
    struct.pack_into('<IIIIH', out, opt + 32, 0x1000, 0x200, 0, 0, 0)       # alignments, versions (unused)
    struct.pack_into('<I', out, opt + 56, last_rva_end)
    struct.pack_into('<I', out, opt + 60, hdr_size)
    struct.pack_into('<HH', out, opt + 68, subsystem, 0x8160)
    struct.pack_into('<I', out, opt + (108 if is64 else 92), 16)
    dd = opt + (112 if is64 else 96)

    body = b''.join(e.get('data', b'').ljust(e['rsize'], b'\x00') for e in entries)
    file_end = hdr_size + len(body) + len(overlay)
    if cert:
        dirs[4] = (file_end, len(cert))
    for k, (r, sz) in dirs.items():
        struct.pack_into('<II', out, dd + 8 * k, r, sz)
    table = opt + optsize
    for i, e in enumerate(entries):
        name = e['name'].encode()[:8].ljust(8, b'\x00')
        struct.pack_into('<8sIIIIIIHHI', out, table + 40 * i, name, e['vsize_f'], e['rva'],
                         e['rsize'], e['rptr'], 0, 0, 0, 0, e['flags'])
    return bytes(out) + body + overlay + cert


# ── PCAP / PCAPNG builders ───────────────────────────────────────────────────

def ip_checksum(header: bytes) -> int:
    """RFC 1071 ones'-complement sum over 16-bit words (checksum field must be zero)."""
    if len(header) % 2:
        header += b'\x00'
    total = sum(struct.unpack('>%dH' % (len(header) // 2), header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ip_bytes(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split('.'))


def ipv4_packet(src: str, dst: str, proto: int, l4: bytes, ident: int = 1, flags_frag: int = 0x4000) -> bytes:
    head = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), ident, flags_frag, 64, proto, 0, _ip_bytes(src), _ip_bytes(dst))
    return head[:10] + struct.pack('>H', ip_checksum(head)) + head[12:] + l4


def ethernet(l3: bytes, ethertype: int = 0x0800, vlan: int | None = None) -> bytes:
    macs = b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01'
    if vlan is not None:
        return macs + struct.pack('>HHH', 0x8100, vlan, ethertype) + l3
    return macs + struct.pack('>H', ethertype) + l3


def tcp_segment(sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b'') -> bytes:
    return struct.pack('>HHIIBBHHH', sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0) + payload


def udp_datagram(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload


def icmp_echo(payload: bytes, kind: int = 8, ident: int = 1, seq: int = 1) -> bytes:
    return struct.pack('>BBHHH', kind, 0, 0, ident, seq) + payload


def frame_tcp(src, dst, sport, dport, seq, ack, flags, payload=b'', **kw) -> bytes:
    return ethernet(ipv4_packet(src, dst, 6, tcp_segment(sport, dport, seq, ack, flags, payload)), **kw)


def frame_udp(src, dst, sport, dport, payload) -> bytes:
    return ethernet(ipv4_packet(src, dst, 17, udp_datagram(sport, dport, payload)))


def frame_icmp(src, dst, payload, kind=8, seq=1) -> bytes:
    return ethernet(ipv4_packet(src, dst, 1, icmp_echo(payload, kind, seq=seq)))


def tcp_session(client: str, server: str, cport: int, sport: int, c2s: bytes, s2c: bytes,
                mss: int = 600, isn_c: int = 1000, isn_s: int = 5000) -> list[bytes]:
    """Handshake, request chunks, response chunks, FIN — as Ethernet frames, in wire order."""
    f = [frame_tcp(client, server, cport, sport, isn_c, 0, 0x02),
         frame_tcp(server, client, sport, cport, isn_s, isn_c + 1, 0x12),
         frame_tcp(client, server, cport, sport, isn_c + 1, isn_s + 1, 0x10)]
    seq_c, seq_s = isn_c + 1, isn_s + 1
    for i in range(0, len(c2s), mss):
        chunk = c2s[i:i + mss]
        f.append(frame_tcp(client, server, cport, sport, seq_c, seq_s, 0x18, chunk)); seq_c += len(chunk)
    for i in range(0, len(s2c), mss):
        chunk = s2c[i:i + mss]
        f.append(frame_tcp(server, client, sport, cport, seq_s, seq_c, 0x18, chunk)); seq_s += len(chunk)
    f.append(frame_tcp(client, server, cport, sport, seq_c, seq_s, 0x11))
    return f


def _dns_name(name: str) -> bytes:
    return b''.join(bytes([len(p)]) + p.encode() for p in name.split('.') if p) + b'\x00'


def dns_query(name: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    return struct.pack('>HHHHHH', txid, 0x0100, 1, 0, 0, 0) + _dns_name(name) + struct.pack('>HH', qtype, 1)


def dns_txt_response(name: str, text: str, txid: int = 0x1234) -> bytes:
    q = _dns_name(name) + struct.pack('>HH', 16, 1)
    data = bytes([len(text)]) + text.encode()
    answer = b'\xc0\x0c' + struct.pack('>HHIH', 16, 1, 60, len(data)) + data       # name = pointer to offset 12
    return struct.pack('>HHHHHH', txid, 0x8180, 1, 1, 0, 0) + q + answer


def build_pcap(frames: list[bytes], linktype: int = 1, nanos: bool = False, big_endian: bool = False,
               start: float = 1_700_000_000.0, step: float = 0.01) -> bytes:
    e = '>' if big_endian else '<'
    magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
    out = struct.pack(e + 'IHHiIII', magic, 2, 4, 0, 0, 65535, linktype)
    for i, fr in enumerate(frames):
        t = start + i * step
        sec, frac = int(t), int(round((t - int(t)) * (1e9 if nanos else 1e6)))
        out += struct.pack(e + 'IIII', sec, frac, len(fr), len(fr)) + fr
    return out


def build_pcapng(frames: list[bytes], linktype: int = 1, big_endian: bool = False,
                 start: float = 1_700_000_000.0, step: float = 0.01) -> bytes:
    e = '>' if big_endian else '<'

    def block(btype: int, body: bytes) -> bytes:
        body += b'\x00' * (-len(body) % 4)
        return struct.pack(e + 'II', btype, len(body) + 12) + body + struct.pack(e + 'I', len(body) + 12)

    out = block(0x0A0D0D0A, struct.pack(e + 'IHHq', 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack(e + 'HHI', linktype, 0, 65535))
    for i, fr in enumerate(frames):
        ticks = int((start + i * step) * 1_000_000)               # default resolution: microseconds
        out += block(6, struct.pack(e + 'IIIII', 0, ticks >> 32, ticks & 0xFFFFFFFF, len(fr), len(fr)) + fr)
    return out


# ── Synthetic ELF builder ────────────────────────────────────────────────────

def build_elf(
    *,
    is64: bool = True,
    little: bool = True,
    etype: int = 3,
    machine: int | None = None,
    interp: str | None = '/lib64/ld-linux-x86-64.so.2',
    needed: tuple[str, ...] = ('libc.so.6',),
    imports: tuple[str, ...] = ('puts', '__libc_start_main'),
    exports: tuple[str, ...] = (),
    nx: bool | None = True,                  # True: GNU_STACK rw-, False: rwx, None: no GNU_STACK header
    relro: str | None = None,                # None | 'partial' | 'full'
    pie_flag: bool = False,                  # DT_FLAGS_1 = DF_1_PIE
    rpath: str = '',
    code: bytes | None = None,
    code_flags: int = 5,                     # PF_R | PF_X (7 = rwx)
    entry_delta: int = 0,                    # added to the entry address (to point outside the code)
    with_sections: bool = True,
    trailing: bytes = b'',
) -> bytes:
    """
    A small but spec-conforming ELF (one PT_LOAD, dynamic section, dynsym/dynstr), assembled in Python so
    tests do not need a compiler. Layout: ehdr | phdrs | interp | dynstr | dynsym | dynamic | code | sections.
    """
    e = '<' if little else '>'
    machine = machine if machine is not None else (62 if is64 else 3)
    ehsize, phentsize, shentsize = (64, 56, 64) if is64 else (52, 32, 40)
    code = code if code is not None else b'\x55\x48\x89\xe5' + bytes(range(1, 60)) * 3
    base = 0x400000 if etype == 2 else 0

    # dynstr
    strtab, offs = bytearray(b'\x00'), {}
    for name in (*needed, *([rpath] if rpath else []), *imports, *exports):
        offs[name] = len(strtab)
        strtab += name.encode() + b'\x00'

    phdr_kinds = (['interp'] if interp else []) + ['load', 'dynamic'] + (['stack'] if nx is not None else []) \
        + (['relro'] if relro else [])
    pos = ehsize + phentsize * len(phdr_kinds)

    def place(blob: bytes) -> tuple[int, bytes]:
        nonlocal pos
        pos = (pos + 7) // 8 * 8
        at = pos
        pos += len(blob)
        return at, blob

    interp_at, interp_b = place(interp.encode() + b'\x00' if interp else b'')
    strtab_at, strtab_b = place(bytes(strtab))
    symsize = 24 if is64 else 16
    syms = bytearray(symsize)                                     # null symbol
    code_at_guess = 0                                             # patched below (exports need the entry address)
    n_syms = 1 + len(imports) + len(exports)
    symtab_at, _ = place(bytes(symsize * n_syms))
    dyn_tags = [(1, offs[n]) for n in needed]
    # the vaddr of dynstr/dynsym are known now
    va = lambda off: base + off
    dyn_tags += [(5, va(strtab_at)), (6, va(symtab_at)), (10, len(strtab_b)), (11, symsize)]
    if relro == 'full':
        dyn_tags.append((30, 0x8))
    if pie_flag:
        dyn_tags.append((0x6FFFFFFB, 0x08000000))
    if rpath:
        dyn_tags.append((15, offs[rpath]))
    dyn_tags.append((0, 0))
    dynent = 16 if is64 else 8
    dyn_at, _ = place(bytes(dynent * len(dyn_tags)))
    code_at, code_b = place(code)
    load_end = pos
    entry = va(code_at) + entry_delta

    # symbols (now that the entry address is known)
    syms = bytearray()
    for i in range(n_syms):
        if i == 0:
            name_off, defined = 0, False
        elif i <= len(imports):
            name_off, defined = offs[imports[i - 1]], False
        else:
            name_off, defined = offs[exports[i - 1 - len(imports)]], True
        if is64:
            syms += struct.pack(e + 'IBBHQQ', name_off, 0x12 if i else 0, 0, 1 if defined else 0, entry if defined else 0, 0)
        else:
            syms += struct.pack(e + 'IIIBBH', name_off, entry if defined else 0, 0, 0x12 if i else 0, 0, 1 if defined else 0)
    dynamic = b''.join(struct.pack(e + ('qQ' if is64 else 'iI'), t, v) for t, v in dyn_tags)

    # program headers
    def ph(ptype, flags, off, size, memsz=None):
        memsz = size if memsz is None else memsz
        if is64:
            return struct.pack(e + 'IIQQQQQQ', ptype, flags, off, va(off), va(off), size, memsz, 8)
        return struct.pack(e + 'IIIIIIII', ptype, off, va(off), va(off), size, memsz, flags, 8)

    phs = b''
    for kind in phdr_kinds:
        if kind == 'interp':
            phs += ph(3, 4, interp_at, len(interp_b))
        elif kind == 'load':
            phs += ph(1, code_flags, 0, load_end)
        elif kind == 'dynamic':
            phs += ph(2, 6, dyn_at, len(dynamic))
        elif kind == 'stack':
            phs += (struct.pack(e + 'IIQQQQQQ', 0x6474E551, 6 if nx else 7, 0, 0, 0, 0, 0, 16) if is64 else
                    struct.pack(e + 'IIIIIIII', 0x6474E551, 0, 0, 0, 0, 0, 6 if nx else 7, 16))
        elif kind == 'relro':
            phs += ph(0x6474E552, 4, dyn_at, len(dynamic))

    body = bytearray(load_end)
    body[ehsize:ehsize + len(phs)] = phs
    body[interp_at:interp_at + len(interp_b)] = interp_b
    body[strtab_at:strtab_at + len(strtab_b)] = strtab_b
    body[symtab_at:symtab_at + len(syms)] = syms
    body[dyn_at:dyn_at + len(dynamic)] = dynamic
    body[code_at:code_at + len(code_b)] = code_b

    shoff = shnum = shstrndx = 0
    if with_sections:
        names = [('', 0, 0, 0, 0, 0), ('.dynsym', 11, 2, symtab_at, len(syms), 0), ('.dynstr', 3, 2, strtab_at, len(strtab_b), 0),
                 ('.text', 1, 6, code_at, len(code_b), 0), ('.dynamic', 6, 3, dyn_at, len(dynamic), 0)]
        if interp:
            names.insert(1, ('.interp', 1, 2, interp_at, len(interp_b), 0))
        names.append(('.shstrtab', 3, 0, 0, 0, 0))
        shstr, name_at = bytearray(b'\x00'), {}
        for n, *_ in names[1:]:
            name_at[n] = len(shstr)
            shstr += n.encode() + b'\x00'
        names[-1] = ('.shstrtab', 3, 0, len(body), len(shstr), 0)
        body += shstr
        body += b'\x00' * (-len(body) % 8)
        shoff, shnum, shstrndx = len(body), len(names), len(names) - 1
        dynstr_idx = [n[0] for n in names].index('.dynstr')
        sh = b''
        for n, stype, flags, off, size, _ in names:
            link = dynstr_idx if stype == 11 else 0
            addr = va(off) if flags & 2 else 0
            if is64:
                sh += struct.pack(e + 'IIQQQQIIQQ', name_at.get(n, 0), stype, flags, addr, off, size, link, 0, 8, symsize if stype == 11 else 0)
            else:
                sh += struct.pack(e + 'IIIIIIIIII', name_at.get(n, 0), stype, flags, addr, off, size, link, 0, 8, symsize if stype == 11 else 0)
        body += sh

    ident = b'\x7fELF' + bytes([2 if is64 else 1, 1 if little else 2, 1, 0]) + b'\x00' * 8
    if is64:
        header = struct.pack(e + 'HHIQQQIHHHHHH', etype, machine, 1, entry, ehsize, shoff, 0, ehsize, phentsize, len(phdr_kinds), shentsize, shnum, shstrndx)
    else:
        header = struct.pack(e + 'HHIIIIIHHHHHH', etype, machine, 1, entry, ehsize, shoff, 0, ehsize, phentsize, len(phdr_kinds), shentsize, shnum, shstrndx)
    body[0:ehsize] = ident + header
    return bytes(body) + trailing


# ── extra link/network layers for PCAP tests ─────────────────────────────────

def sll_frame(l3: bytes, proto: int = 0x0800) -> bytes:
    """Linux cooked capture (SLL v1) header + payload."""
    return struct.pack('>HHH8sH', 0, 1, 6, b'\x02\x00\x00\x00\x00\x01\x00\x00', proto) + l3


def loopback_frame(l3: bytes) -> bytes:
    return struct.pack('<I', 2) + l3                              # BSD loopback: AF_INET


def ipv6_udp_frame(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    import ipaddress
    udp = udp_datagram(sport, dport, payload)
    head = struct.pack('>IHBB', 6 << 28, len(udp), 17, 64) + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed
    return ethernet(head + udp, ethertype=0x86DD)

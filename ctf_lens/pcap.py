"""
PCAP / PCAPNG parsing and TCP stream reassembly — stdlib only.

Covers what CTF and incident-response captures need: classic pcap (micro/nanosecond, both byte
orders) and pcapng; Ethernet (+VLAN), Linux cooked (SLL/SLL2), raw IP and BSD loopback frames;
IPv4 (with fragment reassembly) and IPv6; TCP, UDP, ICMP/ICMPv6.

The capture is hostile input: every length is bounds-checked, counts and memory are capped, and a
damaged capture yields whatever could be read plus entries in Capture.warnings.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterator

MAX_PACKETS       = 500_000
MAX_FRAME         = 16 * 1024 * 1024
MAX_STREAM_BYTES  = 32 * 1024 * 1024
MAX_TOTAL_PAYLOAD = 128 * 1024 * 1024
MAX_DATAGRAMS     = 200_000        # UDP / ICMP records kept
MAX_FRAGMENT_SETS = 2_000

LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_SLL, LINK_RAW2, LINK_SLL2 = 0, 1, 101, 113, 12, 276

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10


# ── container formats ────────────────────────────────────────────────────────

def _classic(data: bytes, warnings: list[str]) -> Iterator[tuple[float, int, bytes]]:
    magic = data[:4]
    table = {b'\xd4\xc3\xb2\xa1': ('<', 1e-6), b'\xa1\xb2\xc3\xd4': ('>', 1e-6),
             b'\x4d\x3c\xb2\xa1': ('<', 1e-9), b'\xa1\xb2\x3c\x4d': ('>', 1e-9)}
    endian, unit = table[magic]
    if len(data) < 24:
        warnings.append('pcap global header is truncated')
        return
    linktype = struct.unpack_from(endian + 'I', data, 20)[0] & 0x0FFFFFFF
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack_from(endian + 'IIII', data, pos)
        pos += 16
        if incl > MAX_FRAME:
            warnings.append(f'packet at offset {pos - 16} claims {incl} bytes — capture is damaged, stopping')
            return
        if pos + incl > len(data):
            warnings.append('last packet is truncated')
            incl = len(data) - pos
        yield sec + frac * unit, linktype, data[pos:pos + incl]
        pos += incl


def _pcapng(data: bytes, warnings: list[str]) -> Iterator[tuple[float, int, bytes]]:
    endian = '<'
    interfaces: list[tuple[int, float]] = []          # (linktype, seconds per tick)
    pos = 0
    while pos + 12 <= len(data):
        btype = struct.unpack_from('<I', data, pos)[0]
        if btype == 0x0A0D0D0A:                         # section header: byte order is inside
            magic = data[pos + 8:pos + 12]
            if magic == b'\x4d\x3c\x2b\x1a':
                endian = '<'
            elif magic == b'\x1a\x2b\x3c\x4d':
                endian = '>'
            else:
                warnings.append('pcapng section header has an unknown byte-order magic')
                return
            interfaces = []
        btype, length = struct.unpack_from(endian + 'II', data, pos)
        if length < 12 or length % 4 or pos + length > len(data):
            warnings.append(f'pcapng block at offset {pos} has an invalid length — stopping')
            return
        body = data[pos + 8:pos + length - 4]
        if btype == 1 and len(body) >= 8:               # interface description
            linktype = struct.unpack_from(endian + 'H', body, 0)[0]
            tick, opt = 1e-6, 8
            while opt + 4 <= len(body):
                code, olen = struct.unpack_from(endian + 'HH', body, opt)
                if code == 0:
                    break
                if code == 9 and olen >= 1:             # if_tsresol
                    v = body[opt + 4]
                    tick = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                opt += 4 + (olen + 3) // 4 * 4
            interfaces.append((linktype, tick))
        elif btype == 6 and len(body) >= 20:            # enhanced packet
            iface, th, tl, cap, _orig = struct.unpack_from(endian + 'IIIII', body, 0)
            if iface < len(interfaces) and 20 + cap <= len(body):
                linktype, tick = interfaces[iface]
                yield ((th << 32 | tl) * tick), linktype, body[20:20 + cap]
        elif btype == 3 and len(body) >= 4 and interfaces:   # simple packet
            orig = struct.unpack_from(endian + 'I', body, 0)[0]
            yield 0.0, interfaces[0][0], body[4:4 + min(orig, len(body) - 4)]
        pos += length


def read_capture(data: bytes, warnings: list[str]) -> Iterator[tuple[float, int, bytes]]:
    """Yield (timestamp, linktype, frame) from pcap or pcapng bytes."""
    if data[:4] in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
        yield from _classic(data, warnings)
    elif data[:4] == b'\x0a\x0d\x0d\x0a':
        yield from _pcapng(data, warnings)
    else:
        warnings.append('not a pcap/pcapng file')


# ── decoded model ────────────────────────────────────────────────────────────

@dataclass
class TcpStream:
    key:       tuple                       # canonical ((ip, port), (ip, port))
    id:        int
    first_ts:  float
    # direction 0: key[0] → key[1]; direction 1: key[1] → key[0]
    segments:  list[list[tuple[int, bytes]]] = field(default_factory=lambda: [[], []])
    syn_seq:   list[int | None]              = field(default_factory=lambda: [None, None])
    packets:   list[int]                     = field(default_factory=lambda: [0, 0])
    first_dir: int                           = 0
    syn_dir:   int | None                    = None
    stored:    int                           = 0
    truncated: bool                          = False

    @property
    def client_dir(self) -> int:
        return self.syn_dir if self.syn_dir is not None else self.first_dir

    def endpoints(self, direction: int) -> tuple[tuple, tuple]:
        return (self.key[0], self.key[1]) if direction == 0 else (self.key[1], self.key[0])

    def reassemble(self, direction: int) -> tuple[bytes, int]:
        """Contiguous byte stream for one direction and the number of gaps (lost segments)."""
        segs = self.segments[direction]
        if not segs:
            return b'', 0
        base = self.syn_seq[direction]
        base = (base + 1) & 0xFFFFFFFF if base is not None else min(s for s, _ in segs)
        out, gaps, end = bytearray(), 0, 0                    # end: stream offset reached so far
        for rel, payload in sorted(((s - base) & 0xFFFFFFFF, p) for s, p in segs):
            if rel > 0x7FFFFFFF:                              # before the stream start (old retransmission)
                continue
            if rel > end:
                gaps += 1                                     # bytes between `end` and `rel` were never captured
                start = rel
            else:
                skip = end - rel                              # overlap with what we already have
                if skip >= len(payload):
                    continue                                  # complete retransmission
                payload, start = payload[skip:], end
            out += payload
            end = start + len(payload)
            if len(out) >= MAX_STREAM_BYTES:
                break
        return bytes(out), gaps


@dataclass
class Datagram:
    ts:      float
    src:     str
    dst:     str
    sport:   int
    dport:   int
    payload: bytes


@dataclass
class IcmpPacket:
    ts:      float
    src:     str
    dst:     str
    type:    int
    code:    int
    payload: bytes


@dataclass
class Capture:
    packets:    int = 0
    bytes:      int = 0
    first_ts:   float | None = None
    last_ts:    float | None = None
    protocols:  Counter = field(default_factory=Counter)
    hosts:      Counter = field(default_factory=Counter)          # source IP → packets
    ports:      Counter = field(default_factory=Counter)          # destination port → packets
    contacted:  set[str] = field(default_factory=set)             # destination IPs
    streams:    dict[tuple, TcpStream] = field(default_factory=dict)
    udp:        list[Datagram] = field(default_factory=list)
    icmp:       list[IcmpPacket] = field(default_factory=list)
    link_types: set[int] = field(default_factory=set)
    warnings:   list[str] = field(default_factory=list)
    unsupported: int = 0

    @property
    def duration(self) -> float:
        return (self.last_ts - self.first_ts) if self.first_ts is not None and self.last_ts is not None else 0.0


# ── frame decoding ───────────────────────────────────────────────────────────

def _l3_from_frame(linktype: int, frame: bytes) -> tuple[int, bytes] | None:
    """Strip the link layer. Returns (ethertype 0x0800/0x86DD, L3 bytes) or None if unsupported."""
    if linktype == LINK_ETHERNET:
        if len(frame) < 14:
            return None
        etype, pos = struct.unpack_from('>H', frame, 12)[0], 14
        for _ in range(2):                                      # up to two VLAN tags
            if etype in (0x8100, 0x88A8) and len(frame) >= pos + 4:
                etype, pos = struct.unpack_from('>H', frame, pos + 2)[0], pos + 4
        return etype, frame[pos:]
    if linktype == LINK_SLL and len(frame) >= 16:
        return struct.unpack_from('>H', frame, 14)[0], frame[16:]
    if linktype == LINK_SLL2 and len(frame) >= 20:
        return struct.unpack_from('>H', frame, 0)[0], frame[20:]
    if linktype in (LINK_RAW, LINK_RAW2) and frame:
        v = frame[0] >> 4
        return (0x0800 if v == 4 else 0x86DD if v == 6 else 0), frame
    if linktype == LINK_NULL and len(frame) >= 4:
        fam = struct.unpack_from('<I', frame, 0)[0]
        if fam > 0xFFFF:
            fam = struct.unpack_from('>I', frame, 0)[0]
        return (0x0800 if fam == 2 else 0x86DD if fam in (10, 24, 28, 30) else 0), frame[4:]
    return None


def _ipv4(l3: bytes) -> tuple[str, str, int, bytes, int, int, int, bool] | None:
    """(src, dst, proto, payload, ident, frag_offset_bytes, 0, more_fragments)"""
    if len(l3) < 20 or l3[0] >> 4 != 4:
        return None
    ihl = (l3[0] & 0x0F) * 4
    total = struct.unpack_from('>H', l3, 2)[0]
    if ihl < 20 or ihl > len(l3):
        return None
    ident, flags_frag = struct.unpack_from('>HH', l3, 4)
    end = min(total, len(l3)) if total >= ihl else len(l3)        # trim Ethernet padding
    src, dst = str(ipaddress.IPv4Address(l3[12:16])), str(ipaddress.IPv4Address(l3[16:20]))
    return src, dst, l3[9], l3[ihl:end], ident, (flags_frag & 0x1FFF) * 8, 0, bool(flags_frag & 0x2000)


def _ipv6(l3: bytes) -> tuple[str, str, int, bytes] | None:
    if len(l3) < 40 or l3[0] >> 4 != 6:
        return None
    plen, nxt = struct.unpack_from('>HB', l3, 4)
    src, dst = str(ipaddress.IPv6Address(l3[8:24])), str(ipaddress.IPv6Address(l3[24:40]))
    pos = 40
    for _ in range(8):                                             # walk extension headers
        if nxt in (0, 43, 60) and len(l3) >= pos + 8:
            nxt, hlen = l3[pos], (l3[pos + 1] + 1) * 8
            pos += hlen
        else:
            break
    if nxt == 44:                                                  # IPv6 fragment: not reassembled
        return None
    return src, dst, nxt, l3[pos:40 + plen if plen else len(l3)]


class _Fragments:
    """IPv4 reassembly: collect (offset, data) per datagram until the last fragment closes the hole."""

    def __init__(self) -> None:
        self.sets: dict[tuple, dict] = {}

    def add(self, key: tuple, offset: int, data: bytes, more: bool) -> bytes | None:
        if len(self.sets) >= MAX_FRAGMENT_SETS and key not in self.sets:
            return None
        entry = self.sets.setdefault(key, {'parts': {}, 'total': None})
        entry['parts'][offset] = data
        if not more:
            entry['total'] = offset + len(data)
        if entry['total'] is None:
            return None
        out, pos = bytearray(), 0
        for off in sorted(entry['parts']):
            if off > pos:
                return None                                        # hole
            out += entry['parts'][off][max(0, pos - off):]
            pos = max(pos, off + len(entry['parts'][off]))
        if pos >= entry['total']:
            del self.sets[key]
            return bytes(out[:entry['total']])
        return None


def parse_capture(data: bytes) -> Capture:
    cap = Capture()
    frags = _Fragments()
    total_payload = 0

    for ts, linktype, frame in read_capture(data, cap.warnings):
        if cap.packets >= MAX_PACKETS:
            cap.warnings.append(f'only the first {MAX_PACKETS:,} packets were analysed')
            break
        cap.packets += 1
        cap.bytes += len(frame)
        cap.link_types.add(linktype)
        cap.first_ts = ts if cap.first_ts is None else min(cap.first_ts, ts)
        cap.last_ts = ts if cap.last_ts is None else max(cap.last_ts, ts)

        l3 = _l3_from_frame(linktype, frame)
        if l3 is None:
            cap.unsupported += 1
            continue
        etype, body = l3
        if etype == 0x0806:
            cap.protocols['ARP'] += 1
            continue
        try:
            if etype == 0x0800:
                v4 = _ipv4(body)
                if v4 is None:
                    continue
                src, dst, proto, payload, ident, frag_off, _z, more = v4
                if frag_off or more:                               # fragment
                    cap.protocols['IPv4 fragment'] += 1
                    payload = frags.add((src, dst, ident, proto), frag_off, payload, more)
                    if payload is None:
                        continue
            elif etype == 0x86DD:
                v6 = _ipv6(body)
                if v6 is None:
                    continue
                src, dst, proto, payload = v6
            else:
                cap.protocols['other'] += 1
                continue
        except (ValueError, struct.error):
            continue

        cap.hosts[src] += 1
        cap.contacted.add(dst)
        if proto == 6 and len(payload) >= 20:
            total_payload = _tcp(cap, ts, src, dst, payload, total_payload)
        elif proto == 17 and len(payload) >= 8:
            sport, dport, ulen = struct.unpack_from('>HHH', payload, 0)
            cap.protocols['UDP'] += 1
            cap.ports[dport] += 1
            if len(cap.udp) < MAX_DATAGRAMS:
                cap.udp.append(Datagram(ts, src, dst, sport, dport, payload[8:ulen] if 8 <= ulen <= len(payload) else payload[8:]))
        elif proto in (1, 58) and len(payload) >= 8:
            cap.protocols['ICMP' if proto == 1 else 'ICMPv6'] += 1
            if len(cap.icmp) < MAX_DATAGRAMS:
                cap.icmp.append(IcmpPacket(ts, src, dst, payload[0], payload[1], payload[8:]))
        else:
            cap.protocols[f'IP proto {proto}'] += 1
    return cap


def _tcp(cap: Capture, ts: float, src: str, dst: str, seg: bytes, total_payload: int) -> int:
    sport, dport, seq, _ack, off_flags = struct.unpack_from('>HHIIH', seg, 0)
    offset, flags = (off_flags >> 12) * 4, off_flags & 0x1FF
    if offset < 20 or offset > len(seg):
        return total_payload
    payload = seg[offset:]
    cap.protocols['TCP'] += 1
    cap.ports[dport] += 1
    a, b = (src, sport), (dst, dport)
    key = (a, b) if a <= b else (b, a)
    direction = 0 if (a, b) == key else 1
    stream = cap.streams.get(key)
    if stream is None:
        stream = cap.streams[key] = TcpStream(key=key, id=len(cap.streams) + 1, first_ts=ts, first_dir=direction)
    stream.packets[direction] += 1
    if flags & TCP_SYN:
        stream.syn_seq[direction] = seq
        if not flags & TCP_ACK:
            stream.syn_dir = direction
    if payload and total_payload < MAX_TOTAL_PAYLOAD and stream.stored < MAX_STREAM_BYTES:
        stream.segments[direction].append((seq, payload))
        stream.stored += len(payload)
        total_payload += len(payload)
    elif payload:
        stream.truncated = True
    return total_payload

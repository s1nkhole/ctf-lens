"""
Network capture analyzer: PCAP / PCAPNG.

Parses the capture (ctf_lens.pcap), reassembles TCP streams, decodes HTTP / DNS / cleartext
credentials (ctf_lens.netproto), and hunts for flags, transferred files, DNS tunnelling and ICMP
data channels. Everything reported is derived from bytes actually present in the capture.
Entry point: analyze_network(data, result)
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter

from ..config import FLAG_PATTERNS, PEEL_MAX_DEPTH, PEEL_MAX_BLOB
from ..models import Finding, AnalysisResult
from ..netproto import parse_http_stream, http_credentials, line_credentials, parse_dns, Credential
from ..pcap import parse_capture, Capture, TcpStream
from ..peel import peel_layers
from ..registry import register_flag
from ..utils import (
    safe_decode, flag_is_clean, looks_like_flag, detect_filetype, printable_ratio, extract_strings,
)

MAX_STREAMS_ANALYSED = 2_000
PEEL_STREAM_BUDGET   = 30
MAX_HTTP_RECORDS     = 200
MAX_EXTRACTED_FILES  = 25
SHOW                 = 8

_WINDOWS_PING = b'abcdefghijklmnopqrstuvwabcdefghi'


# ── helpers ──────────────────────────────────────────────────────────────────

def _scan_flags(text: str, result: AnalysisResult, source: str) -> None:
    if not looks_like_flag(text):                       # fast path: no '{' / no prefix → nothing to scan
        return
    for pat in FLAG_PATTERNS:
        for m in pat.finditer(text):
            context = text[max(0, m.start() - 10): m.end() + 10]
            if flag_is_clean(context):
                register_flag(m.group(0), result, source=source)


def _peel(payload: bytes, result: AnalysisResult, budget: list[int]) -> None:
    if budget[0] <= 0 or not payload or len(payload) > PEEL_MAX_BLOB or printable_ratio(payload[:4096]) < 0.7:
        return
    budget[0] -= 1
    peel_layers(payload, extract_strings(payload), result, result._options.get('peel_depth', PEEL_MAX_DEPTH))


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def _fmt(ep: tuple) -> str:
    return f'{ep[0]}:{ep[1]}'


def _add_iocs(result: AnalysisResult, kind: str, values) -> list[str]:
    current = result.iocs.setdefault(kind, [])
    added = []
    for v in values:
        if v not in current and len(current) < 500:
            current.append(v)
            added.append(v)
    if not current:
        del result.iocs[kind]
    return added


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ── entry point ──────────────────────────────────────────────────────────────

def analyze_network(data: bytes, result: AnalysisResult) -> None:
    cap = parse_capture(data)
    _scan_flags(safe_decode(data), result, 'PCAP payload')       # whole file, as before (covers odd encapsulations)

    if cap.packets == 0:
        _legacy_markers(data, result, cap)
        return

    _summary(cap, result)
    budget = [PEEL_STREAM_BUDGET]
    creds: list[Credential] = []
    http_records: list[dict] = []
    extracted = 0

    for stream in list(cap.streams.values())[:MAX_STREAMS_ANALYSED]:
        extracted = _analyze_stream(stream, result, creds, http_records, budget, extracted)

    if creds:
        result.findings.append(Finding(
            title       = f'Cleartext credentials ({len(creds)})',
            severity    = 'HIGH',
            description = 'Credentials sent without encryption (decoded from the reassembled streams).',
            data        = '\n'.join(f'{c.protocol} {c.where}: {c.detail}' for c in creds[:SHOW]),
            technique   = 'Network Analysis',
        ))
    if http_records:
        lines = [f"{r['method']} {r['host']}{r['path']} → {r['status'] or '?'} {r['content_type'] or '?'} {r['size']:,} B"
                 for r in http_records[:SHOW]]
        if len(http_records) > SHOW:
            lines.append(f'… {len(http_records) - SHOW} more')
        result.findings.append(Finding(
            title       = f'HTTP requests ({len(http_records)})',
            severity    = 'MEDIUM',
            description = 'Requests reassembled from TCP streams (method, host+path, status, type, size).',
            data        = '\n'.join(lines),
            technique   = 'Network Analysis',
        ))

    dns_names, tunnels = _analyze_dns(cap, result, budget)
    _analyze_udp(cap, result)
    _analyze_icmp(cap, result, budget)
    _network_iocs(cap, http_records, dns_names, result)

    for w in cap.warnings:
        result.findings.append(Finding(
            title='PCAP parsing warning', severity='MEDIUM',
            description=f'{w} — the capture is damaged or truncated; results cover what could be read.',
            technique='Network Analysis'))
    if cap.unsupported:
        result.findings.append(Finding(
            title       = f'{cap.unsupported:,} packets use an unsupported link layer',
            severity    = 'INFO',
            description = f'Link types seen: {sorted(cap.link_types)}. Supported: Ethernet(+VLAN), Linux cooked, raw IP, loopback.',
            technique   = 'Network Analysis',
        ))

    result.details['pcap'] = {
        'packets': cap.packets, 'bytes': cap.bytes, 'duration_s': round(cap.duration, 3),
        'protocols': dict(cap.protocols), 'tcp_streams': len(cap.streams),
        'top_talkers': cap.hosts.most_common(10), 'top_ports': cap.ports.most_common(10),
        'streams': [
            {'id': s.id, 'client': _fmt(s.endpoints(s.client_dir)[0]), 'server': _fmt(s.endpoints(s.client_dir)[1]),
             'packets': sum(s.packets), 'bytes': s.stored}
            for s in list(cap.streams.values())[:100]
        ],
        'http': http_records[:MAX_HTTP_RECORDS],
        'dns_names': dns_names[:MAX_HTTP_RECORDS],
        'dns_tunnel_candidates': tunnels,
        'credentials': [{'protocol': c.protocol, 'where': c.where, 'detail': c.detail} for c in creds[:50]],
    }


def _legacy_markers(data: bytes, result: AnalysisResult, cap: Capture) -> None:
    """Capture could not be parsed into packets: fall back to byte-pattern hints."""
    result.findings.append(Finding(
        title='PCAP file', severity='INFO',
        description='Network capture file. Full analysis: Wireshark, tshark, scapy. '
                    + (' '.join(cap.warnings) if cap.warnings else 'No packets could be decoded.'),
        technique='Network Analysis'))
    found_http = [p.decode() for p in (b'HTTP/1.', b'HTTP/2', b'GET /', b'POST /', b'Host: ') if p in data]
    if found_http:
        result.findings.append(Finding(
            title='HTTP traffic in PCAP', severity='MEDIUM',
            description=f'HTTP markers found: {", ".join(found_http)}. Use Wireshark: Follow → TCP Stream.',
            technique='Network Analysis'))
    found_creds = [p.decode() for p in (b'password=', b'passwd=', b'Authorization: Basic ', b'login=') if p in data]
    if found_creds:
        result.findings.append(Finding(
            title='Possible credentials in traffic', severity='HIGH',
            description=f'Patterns found: {", ".join(found_creds)}', technique='Network Analysis'))


# ── pieces ───────────────────────────────────────────────────────────────────

def _summary(cap: Capture, result: AnalysisResult) -> None:
    top_hosts = ', '.join(f'{h} ({n})' for h, n in cap.hosts.most_common(4))
    top_ports = ', '.join(f'{p} ({n})' for p, n in cap.ports.most_common(5))
    proto = ', '.join(f'{k} {v:,}' for k, v in cap.protocols.most_common(6))
    result.findings.append(Finding(
        title       = f'PCAP: {cap.packets:,} packets, {len(cap.streams)} TCP streams, {cap.duration:.1f} s',
        severity    = 'INFO',
        description = f'{cap.bytes / 1024:,.1f} KB of frames. Reassembled by ctf-lens; confirm details in Wireshark.',
        data        = f'Protocols: {proto}\nTop sources: {top_hosts}\nTop destination ports: {top_ports}',
        technique   = 'Network Analysis',
    ))


def _analyze_stream(stream: TcpStream, result: AnalysisResult, creds: list[Credential],
                    http_records: list[dict], budget: list[int], extracted: int) -> int:
    c_dir = stream.client_dir
    (c_ip, c_port), (s_ip, s_port) = stream.endpoints(c_dir)
    where = f'{c_ip}:{c_port} → {s_ip}:{s_port}'
    c2s, _g1 = stream.reassemble(c_dir)
    s2c, _g2 = stream.reassemble(1 - c_dir)

    for direction_label, payload in ((where, c2s), (f'{s_ip}:{s_port} → {c_ip}:{c_port}', s2c)):
        if payload:
            _scan_flags(payload.decode('latin-1'), result, f'TCP stream #{stream.id} ({direction_label})')

    requests  = parse_http_stream(c2s, True) if c2s else []
    responses = parse_http_stream(s2c, False) if s2c else []
    if requests:
        for i, req in enumerate(requests):
            resp = responses[i] if i < len(responses) else None
            host = req.headers.get('host', s_ip)
            body = resp.body if resp else b''
            ftype = detect_filetype(body[:64])[0] if len(body) >= 4 else 'UNKNOWN'
            real_file = ftype not in ('UNKNOWN', 'TEXT')
            if len(http_records) < MAX_HTTP_RECORDS:
                http_records.append({
                    'stream': stream.id, 'method': req.method, 'host': host, 'path': req.path,
                    'status': resp.status if resp else 0, 'content_type': resp.content_type if resp else '',
                    'size': len(body), 'file_type': ftype if real_file else '',
                })
            creds.extend(http_credentials(req, where))
            if req.body:
                _scan_flags(req.body.decode('latin-1'), result, f'HTTP request body #{stream.id} {req.method} {host}{req.path}')
                _peel(req.body, result, budget)
            if resp and body:
                label = f'{req.method} {host}{req.path}'
                _scan_flags(body.decode('latin-1'), result, f'HTTP response #{stream.id} {label}')
                _peel(body, result, budget)
                if real_file:
                    result.findings.append(Finding(
                        title       = f'HTTP transfer contains a {ftype} file',
                        severity    = 'HIGH',
                        description = f'{label} returned {len(body):,} bytes that start like a {ftype} file.',
                        data        = f'Stream #{stream.id}: {where}',
                        hint        = 'Re-run with --extract DIR to save it.',
                        technique   = 'Network Analysis',
                    ))
                if extracted < MAX_EXTRACTED_FILES and (real_file or len(body) >= 1024):
                    kind = ftype.lower() if real_file else (resp.content_type or 'body')
                    result.layers.append((f'HTTP {label} → {kind}', body))
                    extracted += 1
    else:
        creds.extend(line_credentials(c2s, where, s_port))
        _peel(c2s, result, budget)
        _peel(s2c, result, budget)
    return extracted


def _parent(name: str) -> str:
    parts = name.lower().rstrip('.').split('.')
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ('co', 'com', 'org', 'net', 'gov', 'ac'):
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def _strip_constant_labels(rows: list[list[str]]) -> list[list[str]]:
    """Drop right-hand labels that are identical in every query (session ids, fixed tags): they are not data."""
    while rows and all(len(r) > 1 for r in rows) and len({r[-1] for r in rows}) == 1:
        rows = [r[:-1] for r in rows]
    return rows


def _analyze_dns(cap: Capture, result: AnalysisResult, budget: list[int]) -> tuple[list[str], list[dict]]:
    queries: list[str] = []
    txt: list[tuple[str, str]] = []
    for d in cap.udp:
        if 53 not in (d.sport, d.dport):
            continue
        msg = parse_dns(d.payload)
        if msg is None:
            continue
        if not msg.is_response:
            queries.extend(name for name, _t in msg.questions)
        for name, rtype, text in msg.answers:
            if rtype == 16 and text:
                txt.append((name, text))
    if not queries and not txt:
        return [], []

    unique = list(dict.fromkeys(q.lower() for q in queries))
    _scan_flags('\n'.join(unique), result, 'DNS query names')
    for name, text in txt:
        _scan_flags(text, result, f'DNS TXT record for {name}')
        if len(text) >= 16:
            _peel(text.encode('latin-1', 'replace'), result, budget)
    if unique:
        result.findings.append(Finding(
            title       = f'DNS queries ({len(unique)} unique names)',
            severity    = 'INFO',
            description = f'{len(queries)} queries seen.',
            data        = '\n'.join(unique[:SHOW]) + (f'\n… {len(unique) - SHOW} more' if len(unique) > SHOW else ''),
            technique   = 'Network Analysis',
        ))

    groups: dict[str, list[str]] = {}
    for q in queries:
        groups.setdefault(_parent(q), []).append(q.lower())
    tunnels: list[dict] = []
    for parent, names in groups.items():
        distinct = list(dict.fromkeys(names))
        labels = [n[:-(len(parent) + 1)] if n.endswith('.' + parent) else '' for n in distinct]
        labels = [lab for lab in labels if lab]
        if len(distinct) < 5 or not labels:
            continue
        rows = _strip_constant_labels([lab.split('.') for lab in labels])
        joined = ''.join(''.join(r) for r in rows)
        avg = sum(len(lab) for lab in labels) / len(labels)
        ent = _entropy(joined)
        if avg >= 16 or (avg >= 10 and ent >= 3.5):
            tunnels.append({'domain': parent, 'queries': len(distinct), 'avg_label_length': round(avg, 1),
                            'entropy': round(ent, 2)})
            result.findings.append(Finding(
                title       = f'DNS tunnelling / exfiltration suspected: {parent}',
                severity    = 'MEDIUM',
                description = (f'{len(distinct)} distinct queries to one domain with long, high-entropy sub-domains '
                               f'(avg {avg:.0f} chars, entropy {ent:.1f}). Data may be encoded in the labels.'),
                data        = '\n'.join(distinct[:3]),
                hint        = 'The labels were concatenated and run through the decoder chain (hex/base32/base64 …).',
                technique   = 'Network Analysis',
            ))
            depth = result._options.get('peel_depth', PEEL_MAX_DEPTH)
            first_only = ''.join(r[0] for r in rows if r)
            for candidate in dict.fromkeys((joined, first_only)):       # all data labels, then the leftmost label only
                if candidate and len(candidate) <= PEEL_MAX_BLOB:
                    peel_layers(candidate.encode(), [candidate], result, depth)
    return unique, tunnels


def _analyze_udp(cap: Capture, result: AnalysisResult) -> None:
    flows: dict[tuple, bytearray] = {}
    for d in cap.udp:
        if 53 in (d.sport, d.dport):
            continue
        key = (d.src, d.sport, d.dst, d.dport)
        if key not in flows and len(flows) >= 500:
            continue
        buf = flows.setdefault(key, bytearray())
        if len(buf) < 1 << 20:
            buf += d.payload
    for (src, sport, dst, dport), buf in flows.items():
        _scan_flags(bytes(buf).decode('latin-1'), result, f'UDP {src}:{sport} → {dst}:{dport}')


def _is_standard_ping(payload: bytes) -> bool:
    """Payloads that ordinary ping implementations generate (Windows alphabet, incrementing fill)."""
    if not payload:
        return True
    if _WINDOWS_PING.startswith(payload) or payload.startswith(_WINDOWS_PING):
        return True
    return all(payload[i] == (payload[0] + i) % 256 for i in range(len(payload)))


def _analyze_icmp(cap: Capture, result: AnalysisResult, budget: list[int]) -> None:
    flows: dict[tuple, bytearray] = {}
    for p in cap.icmp:
        if p.type in (8, 128) and not _is_standard_ping(p.payload):
            flows.setdefault((p.src, p.dst), bytearray()).extend(p.payload)
    for (src, dst), buf in flows.items():
        payload = bytes(buf)
        _scan_flags(payload.decode('latin-1'), result, f'ICMP payloads {src} → {dst}')
        _peel(payload, result, budget)
        if len(payload) >= 16:
            preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:80])
            result.findings.append(Finding(
                title       = f'ICMP payloads carry data ({len(payload):,} bytes)',
                severity    = 'MEDIUM',
                description = f'Echo requests {src} → {dst} contain non-standard payloads: a covert channel or exfiltration.',
                data        = preview,
                technique   = 'Network Analysis',
            ))


def _network_iocs(cap: Capture, http_records: list[dict], dns_names: list[str], result: AnalysisResult) -> None:
    domains = [n for n in dns_names if not n.endswith(('.arpa', '.local', '.lan')) and '.' in n]
    domains += [r['host'].split(':')[0].lower() for r in http_records if r['host'] and not r['host'][0].isdigit()]
    ips = sorted(ip for ip in cap.contacted if _is_public(ip) and ':' not in ip)[:200]
    new_domains = _add_iocs(result, 'domain', dict.fromkeys(domains))
    new_ips = _add_iocs(result, 'ipv4', ips)
    if new_domains or new_ips:
        result.findings.append(Finding(
            title       = f'Network indicators from the capture ({len(new_domains)} domains, {len(new_ips)} public IPs)',
            severity    = 'INFO',
            description = 'Names from DNS queries and HTTP Host headers, and public addresses that were contacted.',
            data        = '\n'.join(new_domains[:6] + new_ips[:6]),
            technique   = 'IOC Extraction',
        ))

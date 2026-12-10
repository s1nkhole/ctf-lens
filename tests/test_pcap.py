"""PCAP/PCAPNG: containers, link layers, TCP reassembly, HTTP/DNS/ICMP/credentials, robustness."""
import base64
import gzip
import json
import random
import subprocess
import sys
from pathlib import Path

from ctf_lens import analyze
from ctf_lens.pcap import parse_capture
from helpers import (
    build_png, build_pcap, build_pcapng, ethernet, frame_icmp, frame_tcp, frame_udp, ip_checksum, ipv4_packet,
    ipv6_udp_frame, loopback_frame, sll_frame, tcp_session, udp_datagram, dns_query, dns_txt_response,
)

ROOT = Path(__file__).resolve().parent.parent
REQ = b'GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n'
RESP = b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Type: text/plain\r\n\r\nhello world'


def _file(tmp_path, blob, name='t.pcap'):
    p = tmp_path / name
    p.write_bytes(blob)
    return str(p)


def _run(tmp_path, frames, **kw):
    return analyze(_file(tmp_path, build_pcap(frames)), **kw)


def _titles(result):
    return [f.title for f in result.findings]


def _streams(cap):
    out = []
    for st in cap.streams.values():
        c = st.client_dir
        out.append((st.reassemble(c), st.reassemble(1 - c)))
    return out


# ── containers and link layers ───────────────────────────────────────────────

def test_ipv4_checksum_matches_the_published_example():
    header = bytes.fromhex('450000730000400040110000c0a80001c0a800c7')       # checksum field zeroed
    assert ip_checksum(header) == 0xB861


def test_every_container_variant_gives_the_same_stream():
    frames = tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, RESP)
    for name, blob in {'pcap-le': build_pcap(frames), 'pcap-be': build_pcap(frames, big_endian=True),
                       'pcap-ns': build_pcap(frames, nanos=True), 'pcapng-le': build_pcapng(frames),
                       'pcapng-be': build_pcapng(frames, big_endian=True)}.items():
        cap = parse_capture(blob)
        ((c2s, g1), (s2c, g2)), = _streams(cap)
        assert (c2s, s2c, g1 + g2, cap.warnings) == (REQ, RESP, 0, []), name
        assert abs(cap.duration - 0.05) < 1e-3, name


def test_link_layers_vlan_cooked_raw_loopback_ipv6():
    ip = ipv4_packet('10.0.0.5', '10.0.0.9', 6, b'')
    cases = {
        'vlan':     (1,   [frame_tcp('10.0.0.5', '10.0.0.9', 1234, 80, 1, 0, 0x18, REQ, vlan=100)]),
        'cooked':   (113, [sll_frame(ipv4_packet('10.0.0.5', '10.0.0.9', 6, __import__('helpers').tcp_segment(1234, 80, 1, 0, 0x18, REQ)))]),
        'raw':      (101, [ipv4_packet('10.0.0.5', '10.0.0.9', 6, __import__('helpers').tcp_segment(1234, 80, 1, 0, 0x18, REQ))]),
        'loopback': (0,   [loopback_frame(ipv4_packet('10.0.0.5', '10.0.0.9', 6, __import__('helpers').tcp_segment(1234, 80, 1, 0, 0x18, REQ)))]),
    }
    for name, (linktype, frames) in cases.items():
        cap = parse_capture(build_pcap(frames, linktype=linktype))
        ((c2s, _),) = [s[0] for s in _streams(cap)] and [_streams(cap)[0][0]]
        assert c2s == REQ and cap.unsupported == 0, name
    v6 = parse_capture(build_pcap([ipv6_udp_frame('2001:db8::1', '2001:db8::2', 5353, 53, dns_query('v6.example.test'))]))
    assert v6.udp[0].dport == 53 and v6.udp[0].src == '2001:db8::1'


def test_unsupported_link_type_is_reported_not_fatal(tmp_path):
    r = analyze(_file(tmp_path, build_pcap([b'\x00' * 40] * 3, linktype=147)))
    assert any('unsupported link layer' in t for t in _titles(r))


def test_ipv4_fragments_are_reassembled():
    dns = dns_query('fragmented.example.test')
    l4 = udp_datagram(5353, 53, dns)
    first, second = l4[:24], l4[24:]
    frames = [ethernet(ipv4_packet('10.0.0.5', '8.8.8.8', 17, first, ident=77, flags_frag=0x2000)),
              ethernet(ipv4_packet('10.0.0.5', '8.8.8.8', 17, second, ident=77, flags_frag=24 // 8))]
    cap = parse_capture(build_pcap(frames))
    assert len(cap.udp) == 1 and cap.udp[0].payload == dns


# ── TCP reassembly under bad conditions ──────────────────────────────────────

def _data_frames(isn_c=1000, text=b'AAAABBBBCCCCDDDD'):
    """Handshake + four 4-byte segments; returns (handshake, data frames)."""
    hs = [frame_tcp('10.0.0.5', '10.0.0.9', 40000, 80, isn_c, 0, 0x02)]
    data = [frame_tcp('10.0.0.5', '10.0.0.9', 40000, 80, isn_c + 1 + i, 0, 0x18, text[i:i + 4]) for i in range(0, len(text), 4)]
    return hs, data


def _c2s(frames):
    cap = parse_capture(build_pcap(frames))
    st = next(iter(cap.streams.values()))
    return st.reassemble(st.client_dir)


def test_out_of_order_and_duplicate_segments():
    hs, data = _data_frames()
    assert _c2s(hs + data[::-1]) == (b'AAAABBBBCCCCDDDD', 0)
    assert _c2s(hs + data + data[1:3]) == (b'AAAABBBBCCCCDDDD', 0)           # retransmissions


def test_overlapping_segments_keep_one_copy():
    hs = [frame_tcp('10.0.0.5', '10.0.0.9', 40000, 80, 1000, 0, 0x02)]
    segs = [frame_tcp('10.0.0.5', '10.0.0.9', 40000, 80, 1001, 0, 0x18, b'AAAABBBB'),
            frame_tcp('10.0.0.5', '10.0.0.9', 40000, 80, 1005, 0, 0x18, b'BBBBCCCC')]
    assert _c2s(hs + segs) == (b'AAAABBBBCCCC', 0)


def test_missing_segment_is_counted_as_a_gap():
    hs, data = _data_frames()
    out, gaps = _c2s(hs + [data[0], data[2], data[3]])
    assert gaps == 1 and out == b'AAAACCCCDDDD'


def test_sequence_number_wraparound():
    hs, data = _data_frames(isn_c=0xFFFFFFFA)                                  # data crosses 2**32
    assert _c2s(hs + data) == (b'AAAABBBBCCCCDDDD', 0)


# ── HTTP ─────────────────────────────────────────────────────────────────────

def test_flag_in_gzip_response_body(tmp_path):
    body = gzip.compress(b'secret: flag{http_gzip_body_flag}')
    resp = b'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n' % len(body) + body
    r = _run(tmp_path, tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, resp))
    assert 'flag{http_gzip_body_flag}' in r.flags()
    assert any('HTTP response #1' in f.description for f in r.findings if f.title == '🚩 Flag found!')


def test_chunked_response_and_pipelined_requests(tmp_path):
    req = b'GET /a HTTP/1.1\r\nHost: h.test\r\n\r\nGET /b HTTP/1.1\r\nHost: h.test\r\n\r\n'
    resp = (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n'
            b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')
    r = _run(tmp_path, tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, req, resp))
    rec = r.details['pcap']['http']
    assert [(x['path'], x['status'], x['size']) for x in rec] == [('/a', 200, 11), ('/b', 404, 0)]


def test_downloaded_file_is_reported_and_extractable(tmp_path):
    png = build_png(8, 8)
    resp = b'HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n' % len(png) + png
    req = b'GET /img.png HTTP/1.1\r\nHost: files.test\r\n\r\n'
    r = _run(tmp_path, tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, req, resp), extract_dir=str(tmp_path / 'out'))
    assert 'HTTP transfer contains a PNG file' in _titles(r)
    layers = [p for p in r.extracted if 'layer' in p and 'img.png' in p]
    assert layers and Path(layers[0]).read_bytes() == png


def test_credentials_http_basic_form_ftp_imap(tmp_path):
    form = b'user=bob&password=hunter2'
    http = (b'POST /login HTTP/1.1\r\nHost: x.test\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n'
            b'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n' % len(form) + form)
    frames = tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, http, b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')
    frames += tcp_session('10.0.0.5', '198.51.100.7', 40001, 21, b'USER admin\r\nPASS s3cret\r\n', b'230 ok\r\n')
    frames += tcp_session('10.0.0.5', '198.51.100.8', 40002, 143, b'a1 LOGIN carol "p4ss"\r\n', b'a1 OK\r\n')
    r = _run(tmp_path, frames)
    creds = {(c['protocol'], c['detail']) for c in r.details['pcap']['credentials']}
    assert ('HTTP Basic', 'alice:secret') in creds and ('HTTP form', 'user=bob&password=hunter2') in creds
    assert ('FTP', 'admin:s3cret') in creds and ('IMAP', 'carol:p4ss') in creds
    assert next(f for f in r.findings if f.title.startswith('Cleartext credentials')).severity == 'HIGH'


def test_base64_flag_in_a_response_is_peeled(tmp_path):
    payload = base64.b64encode(b'flag{base64_in_http_body}')
    resp = b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(payload) + payload
    assert 'flag{base64_in_http_body}' in _run(tmp_path, tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, resp)).flags()


def test_flag_in_plain_tcp_stream(tmp_path):
    r = _run(tmp_path, tcp_session('10.0.0.5', '10.0.0.9', 40000, 9001, b'hello\n', b'welcome! flag{raw_tcp_stream_flag}\n'))
    assert 'flag{raw_tcp_stream_flag}' in r.flags()


# ── DNS ──────────────────────────────────────────────────────────────────────

def test_dns_txt_record_flag_and_names(tmp_path):
    frames = [frame_udp('10.0.0.5', '8.8.8.8', 5353, 53, dns_query('t.example.net', 16)),
              frame_udp('8.8.8.8', '10.0.0.5', 53, 5353, dns_txt_response('t.example.net', 'flag{dns_txt_record_flag}'))]
    r = _run(tmp_path, frames)
    assert 'flag{dns_txt_record_flag}' in r.flags() and 't.example.net' in r.details['pcap']['dns_names']


def test_dns_exfiltration_in_hex_labels_is_detected_and_decoded(tmp_path):
    message = b'flag{dns_exfil_via_labels_and_more_data_here}'
    hexed = message.hex()
    chunks = [hexed[i:i + 18] for i in range(0, len(hexed), 18)]
    frames = [frame_udp('10.0.0.5', '8.8.8.8', 5000 + i, 53, dns_query(f'{c}.x.exfil-domain.test', txid=i)) for i, c in enumerate(chunks)]
    r = _run(tmp_path, frames)
    assert message.decode() in r.flags()
    assert any(t.startswith('DNS tunnelling / exfiltration suspected: exfil-domain.test') for t in _titles(r))
    assert r.details['pcap']['dns_tunnel_candidates'][0]['domain'] == 'exfil-domain.test'


def test_ordinary_dns_is_not_flagged_as_tunnelling(tmp_path):
    names = ['www.example.com', 'mail.example.com', 'api.example.com', 'cdn.example.com', 'login.example.com',
             'static.example.com', 'img.example.com']
    r = _run(tmp_path, [frame_udp('10.0.0.5', '8.8.8.8', 5000 + i, 53, dns_query(n, txid=i)) for i, n in enumerate(names)])
    assert not any('tunnelling' in t for t in _titles(r)) and r.flags() == []


def test_malformed_dns_does_not_crash(tmp_path):
    junk = [b'', b'\x12\x34', b'\x00' * 11, b'\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\xc0\x0c' * 3,
            b'\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\x3f' + b'a' * 10]
    _run(tmp_path, [frame_udp('10.0.0.5', '8.8.8.8', 5000 + i, 53, j) for i, j in enumerate(junk)])


# ── ICMP / UDP ───────────────────────────────────────────────────────────────

def test_icmp_covert_channel_carries_a_flag(tmp_path):
    msg = b'flag{icmp_covert_channel_payload}'
    frames = [frame_icmp('10.0.0.5', '203.0.113.9', msg[i:i + 11], seq=i) for i in range(0, len(msg), 11)]
    r = _run(tmp_path, frames)
    assert 'flag{icmp_covert_channel_payload}' in r.flags()
    assert any(t.startswith('ICMP payloads carry data') for t in _titles(r))


def test_ordinary_ping_payloads_are_not_flagged(tmp_path):
    windows = [frame_icmp('10.0.0.5', '203.0.113.9', b'abcdefghijklmnopqrstuvwabcdefghi', seq=i) for i in range(4)]
    linux = [frame_icmp('10.0.0.5', '203.0.113.9', bytes(range(8, 56)), seq=i) for i in range(4)]
    r = _run(tmp_path, windows + linux)
    assert not any(t.startswith('ICMP payloads') for t in _titles(r))


def test_flag_in_a_udp_flow(tmp_path):
    assert 'flag{udp_custom_protocol}' in _run(tmp_path, [frame_udp('10.0.0.5', '10.0.0.9', 4444, 9999, b'xx flag{udp_custom_protocol} yy')]).flags()


# ── reporting / output ───────────────────────────────────────────────────────

def test_ordinary_browsing_capture_has_no_high_findings(tmp_path):
    frames = tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, RESP)
    frames += [frame_udp('10.0.0.5', '8.8.8.8', 5353, 53, dns_query('example.test'))]
    r = _run(tmp_path, frames)
    assert [f.title for f in r.findings if f.severity == 'HIGH'] == []


def test_summary_details_and_network_iocs(tmp_path):
    frames = tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, RESP)
    frames += [frame_udp('10.0.0.5', '8.8.8.8', 5353, 53, dns_query('evil-c2.example.net'))]
    r = _run(tmp_path, frames)
    d = r.details['pcap']
    assert d['tcp_streams'] == 1 and d['protocols']['TCP'] == 6 and d['http'][0]['host'] == 'example.test'
    assert 'evil-c2.example.net' in r.iocs['domain'] and '93.184.216.34' in r.iocs['ipv4'] and '8.8.8.8' in r.iocs['ipv4']
    assert '10.0.0.5' not in r.iocs.get('ipv4', [])                              # private addresses are not IOCs


def test_json_output_has_pcap_details(tmp_path):
    path = _file(tmp_path, build_pcap(tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, RESP)))
    out = subprocess.run([sys.executable, '-m', 'ctf_lens', path, '--json'], cwd=ROOT, capture_output=True, text=True)
    assert json.loads(out.stdout)['details']['pcap']['http'][0]['path'] == '/index.html'


# ── robustness ───────────────────────────────────────────────────────────────

def test_garbage_with_pcap_magic_falls_back_gracefully(tmp_path):
    r = analyze(_file(tmp_path, b'\xd4\xc3\xb2\xa1' + b'\xff' * 200))
    assert any(t == 'PCAP file' for t in _titles(r))


def test_truncated_capture_reports_a_warning(tmp_path):
    blob = build_pcap(tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, RESP))
    r = analyze(_file(tmp_path, blob[:-25]))
    assert any(t == 'PCAP parsing warning' for t in _titles(r))


def test_damaged_captures_never_raise(tmp_path):
    good = build_pcap(tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, REQ, RESP)
                      + [frame_udp('10.0.0.5', '8.8.8.8', 5353, 53, dns_query('x.example.test'))])
    for cut in range(0, len(good), 29):
        parse_capture(good[:cut])
    rng = random.Random(2024)
    for _ in range(300):
        blob = bytearray(good)
        for _ in range(rng.randint(1, 10)):
            blob[rng.randrange(len(blob))] = rng.randrange(256)
        parse_capture(bytes(blob))
    for i in range(15):
        blob = bytearray(good)
        for _ in range(6):
            blob[rng.randrange(24, len(blob))] = rng.randrange(256)
        analyze(_file(tmp_path, bytes(blob), f'f{i}.pcap'))

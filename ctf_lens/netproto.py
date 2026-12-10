"""
Application-protocol decoders for reassembled streams: HTTP, DNS, cleartext credentials.
Stdlib only; every parser treats input as hostile (length caps, loop guards, no exceptions out).
"""

from __future__ import annotations

import base64
import binascii
import re
import struct
import urllib.parse
import zlib
from dataclasses import dataclass, field

MAX_HTTP_MESSAGES = 500
MAX_BODY          = 32 * 1024 * 1024

_RE_REQUEST  = re.compile(rb'^([A-Z]{3,10}) (\S+) HTTP/(\d(?:\.\d)?)$')
_RE_RESPONSE = re.compile(rb'^HTTP/(\d(?:\.\d)?) (\d{3})(?: (.*))?$')
_SECRET_KEYS = re.compile(r'pass(word|wd)?|pwd|secret|token|user(name)?|login|email|auth', re.IGNORECASE)


# ── HTTP ─────────────────────────────────────────────────────────────────────

@dataclass
class HttpMessage:
    is_request: bool
    method:     str = ''
    path:       str = ''
    status:     int = 0
    headers:    dict[str, str] = field(default_factory=dict)
    body:       bytes = b''
    complete:   bool = True

    @property
    def content_type(self) -> str:
        return self.headers.get('content-type', '').split(';')[0].strip().lower()


def _decode_chunked(data: bytes) -> tuple[bytes, int, bool]:
    """(body, bytes consumed, complete)"""
    out, pos = bytearray(), 0
    while True:
        eol = data.find(b'\r\n', pos)
        if eol == -1:
            return bytes(out), pos, False
        try:
            size = int(data[pos:eol].split(b';')[0].strip() or b'0', 16)
        except ValueError:
            return bytes(out), pos, False
        pos = eol + 2
        if size == 0:
            end = data.find(b'\r\n\r\n', pos - 2)               # optional trailers
            return bytes(out), (end + 4 if end != -1 else len(data)), True
        if pos + size > len(data) or len(out) + size > MAX_BODY:
            out += data[pos:pos + size]
            return bytes(out), len(data), False
        out += data[pos:pos + size]
        pos += size + 2


def _decompress(body: bytes, encoding: str) -> bytes:
    enc = encoding.lower().strip()
    try:
        if enc in ('gzip', 'x-gzip'):
            return zlib.decompressobj(wbits=31).decompress(body, MAX_BODY)
        if enc == 'deflate':
            try:
                return zlib.decompressobj().decompress(body, MAX_BODY)
            except zlib.error:
                return zlib.decompressobj(wbits=-15).decompress(body, MAX_BODY)
    except zlib.error:
        pass
    return body


def parse_http_stream(data: bytes, is_request: bool) -> list[HttpMessage]:
    messages: list[HttpMessage] = []
    pos = 0
    while pos < len(data) and len(messages) < MAX_HTTP_MESSAGES:
        end = data.find(b'\r\n\r\n', pos)
        sep = 4
        if end == -1:
            end, sep = data.find(b'\n\n', pos), 2
            if end == -1:
                break
        lines = data[pos:end].replace(b'\r\n', b'\n').split(b'\n')
        m = (_RE_REQUEST if is_request else _RE_RESPONSE).match(lines[0])
        if not m:
            break
        msg = HttpMessage(is_request=is_request)
        if is_request:
            msg.method, msg.path = m.group(1).decode(), m.group(2).decode('latin-1')
        else:
            msg.status = int(m.group(2))
        for line in lines[1:]:
            name, colon, value = line.partition(b':')
            if colon:
                msg.headers[name.strip().lower().decode('latin-1')] = value.strip().decode('latin-1')
        body_start = end + sep
        if 'chunked' in msg.headers.get('transfer-encoding', '').lower():
            msg.body, used, msg.complete = _decode_chunked(data[body_start:])
            pos = body_start + used
        elif 'content-length' in msg.headers:
            try:
                n = min(int(msg.headers['content-length']), MAX_BODY)
            except ValueError:
                n = 0
            msg.body = data[body_start:body_start + n]
            msg.complete = len(msg.body) == n
            pos = body_start + len(msg.body)
        elif not is_request and msg.status not in (204, 304) and not 100 <= msg.status < 200:
            msg.body, msg.complete, pos = data[body_start:body_start + MAX_BODY], True, len(data)   # until close
        else:
            pos = body_start
        if msg.body and 'content-encoding' in msg.headers:
            msg.body = _decompress(msg.body, msg.headers['content-encoding'])
        messages.append(msg)
        if not msg.complete:
            break
    return messages


# ── credentials ──────────────────────────────────────────────────────────────

@dataclass
class Credential:
    protocol: str
    where:    str
    detail:   str


def http_credentials(req: HttpMessage, where: str) -> list[Credential]:
    found: list[Credential] = []
    auth = req.headers.get('authorization', '')
    if auth.lower().startswith('basic '):
        try:
            found.append(Credential('HTTP Basic', where, base64.b64decode(auth[6:].strip(), validate=False).decode('latin-1')))
        except (binascii.Error, ValueError):
            pass
    if req.method == 'POST' and 'urlencoded' in req.content_type and req.body:
        pairs = urllib.parse.parse_qsl(req.body[:8192].decode('latin-1'), keep_blank_values=True)
        secret = [f'{k}={v}' for k, v in pairs if _SECRET_KEYS.search(k)]
        if any(re.search('pass|pwd|secret|token', k, re.I) for k, _ in pairs):
            found.append(Credential('HTTP form', f'{where} {req.path}', '&'.join(secret)))
    return found


_RE_USER = re.compile(rb'^USER (.{1,64}?)\r?$', re.MULTILINE | re.IGNORECASE)
_RE_PASS = re.compile(rb'^PASS (.{1,128}?)\r?$', re.MULTILINE | re.IGNORECASE)
_RE_IMAP = re.compile(rb'^\S+ LOGIN (\S+) (\S+)\r?$', re.MULTILINE | re.IGNORECASE)


def line_credentials(client_stream: bytes, where: str, port: int) -> list[Credential]:
    """FTP / POP3 (USER+PASS) and IMAP (LOGIN) sent in clear text."""
    head = client_stream[:65536]
    found: list[Credential] = []
    users, passwords = _RE_USER.findall(head), _RE_PASS.findall(head)
    if users and passwords:
        proto = {21: 'FTP', 110: 'POP3'}.get(port, 'USER/PASS')
        found.append(Credential(proto, where, f'{users[0].decode("latin-1")}:{passwords[0].decode("latin-1")}'))
    for u, p in _RE_IMAP.findall(head)[:3]:
        found.append(Credential('IMAP', where, f'{u.decode("latin-1").strip(chr(34))}:{p.decode("latin-1").strip(chr(34))}'))
    return found


# ── DNS ──────────────────────────────────────────────────────────────────────

@dataclass
class DnsMessage:
    is_response: bool
    questions:   list[tuple[str, int]] = field(default_factory=list)
    answers:     list[tuple[str, int, str]] = field(default_factory=list)


def _dns_name(msg: bytes, pos: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name; returns (name, position after it in the original stream)."""
    labels: list[str] = []
    end, jumps = -1, 0
    while True:
        if pos >= len(msg):
            raise ValueError('name runs past the message')
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                raise ValueError('truncated pointer')
            if end == -1:
                end = pos + 2
            pos = ((n & 0x3F) << 8) | msg[pos + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError('compression loop')
            continue
        if n > 63 or pos + 1 + n > len(msg):
            raise ValueError('bad label')
        labels.append(msg[pos + 1:pos + 1 + n].decode('latin-1'))
        pos += 1 + n
        if len(labels) > 127:
            raise ValueError('too many labels')
    return '.'.join(labels), (end if end != -1 else pos)


def parse_dns(payload: bytes) -> DnsMessage | None:
    if len(payload) < 12:
        return None
    try:
        _id, flags, qd, an, _ns, _ar = struct.unpack_from('>HHHHHH', payload, 0)
        if qd > 20 or an > 50:
            return None
        out, pos = DnsMessage(is_response=bool(flags & 0x8000)), 12
        for _ in range(qd):
            name, pos = _dns_name(payload, pos)
            qtype = struct.unpack_from('>H', payload, pos)[0]
            out.questions.append((name, qtype))
            pos += 4
        for _ in range(an):
            name, pos = _dns_name(payload, pos)
            rtype, _cls, _ttl, rdlen = struct.unpack_from('>HHIH', payload, pos)
            pos += 10
            rdata = payload[pos:pos + rdlen]
            if len(rdata) != rdlen:
                break
            if rtype == 1 and rdlen == 4:
                text = '.'.join(str(b) for b in rdata)
            elif rtype == 28 and rdlen == 16:
                text = ':'.join(f'{rdata[i]:02x}{rdata[i + 1]:02x}' for i in range(0, 16, 2))
            elif rtype in (2, 5, 12):
                text = _dns_name(payload, pos)[0]
            elif rtype == 16:
                parts, i = [], 0
                while i < len(rdata):
                    n = rdata[i]
                    parts.append(rdata[i + 1:i + 1 + n].decode('latin-1'))
                    i += 1 + n
                text = ''.join(parts)
            else:
                text = rdata.hex()
            out.answers.append((name, rtype, text))
            pos += rdlen
        return out
    except (ValueError, struct.error, IndexError):
        return None

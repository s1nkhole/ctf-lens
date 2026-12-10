"""
Markdown report for a finished analysis (--report FILE): ready to paste into a write-up,
a ticket or a case file. Output is deterministic (no timestamps) so reports can be diffed.
"""

from __future__ import annotations

import re
from pathlib import Path

from .models import AnalysisResult, Finding
from .output import __version__

_SEVERITIES = ('HIGH', 'MEDIUM', 'LOW', 'INFO')
_ICON = {'HIGH': '🔴', 'MEDIUM': '🟡', 'LOW': '🔵', 'INFO': '⚪'}


def _cell(text: object) -> str:
    """Make text safe inside a Markdown table cell."""
    return str(text).replace('\\', '\\\\').replace('|', '\\|').replace('\n', ' ').replace('\r', ' ')


def _code(text: str) -> str:
    """Inline code that survives backticks inside the text."""
    longest = max((len(m) for m in re.findall(r'`+', text)), default=0)
    fence = '`' * (longest + 1)
    pad = ' ' if text.startswith('`') or text.endswith('`') else ''
    return f'{fence}{pad}{text}{pad}{fence}'


def _block(text: str) -> list[str]:
    """Fenced block whose fence is longer than any backtick run in the text."""
    longest = max((len(m) for m in re.findall(r'`+', text)), default=2)
    fence = '`' * max(3, longest + 1)
    return [fence, text.rstrip('\n'), fence]


def _finding(f: Finding) -> list[str]:
    meta = [m for m in (f.technique, f'offset 0x{f.offset:X}' if f.offset is not None else '') if m]
    out = [f'### {_ICON.get(f.severity, "")} {f.title}', '']
    if meta:
        out += [f'*{" · ".join(meta)}*', '']
    if f.description:
        out += [f.description, '']
    if f.data:
        out += _block(f.data) + ['']
    if f.hint:
        out += [f'> 💡 {f.hint}', '']
    return out


def _details(result: AnalysisResult) -> list[str]:
    out: list[str] = []
    pe = result.details.get('pe')
    if pe:
        out += ['## Windows executable', '',
                f"{pe['format']} · {pe['machine']} · {pe['kind']} · {pe['subsystem']} · compiled {pe['timestamp']}",
                '', f"Import hash: {_code(pe['imphash'] or 'n/a')} · entry in `{pe['entry_section']}` · "
                f"TLS callbacks: {pe['tls_callbacks']} · overlay: {pe['overlay']['size']:,} bytes · "
                f"signature blob: {'yes (not verified)' if pe['signed'] else 'no'}", '']
        if pe.get('pdb'):
            out += [f"PDB: {_code(pe['pdb']['path'])} · GUID `{pe['pdb']['guid']}` · age {pe['pdb']['age']}", '']
        out += ['| Section | Virtual size | Raw size | Entropy | Perms | MD5 |', '|---|---:|---:|---:|---|---|']
        out += [f"| {_cell(s['name'])} | {s['virtual_size']:,} | {s['raw_size']:,} | {s['entropy']} | {s['perms']} | `{s['md5'][:12]}` |"
                for s in pe['sections']]
        out += ['', '| DLL | Functions |', '|---|---:|']
        out += [f'| {_cell(d)} | {len(f)} |' for d, f in pe['imports'].items()]
        out += ['']
    elf = result.details.get('elf')
    if elf:
        h = elf['hardening']
        out += ['## ELF binary', '',
                f"{elf['machine']} · {elf['class']}-bit {elf['endian']}-endian · {elf['type']}"
                + (f" · interpreter `{elf['interpreter']}`" if elf['interpreter'] else ''), '',
                '| Protection | State |', '|---|---|',
                f"| NX | {'enabled' if h['nx'] else '**disabled**'} |", f"| PIE | {'enabled' if h['pie'] else 'no'} |",
                f"| RELRO | {h['relro']} |",
                f"| Stack canary | {'unknown' if h['canary'] is None else ('found' if h['canary'] else 'none')} |",
                f"| FORTIFY | {'unknown' if h['fortify'] is None else ('yes' if h['fortify'] else 'no')} |", '']
        if elf['needed']:
            out += [f"Needs: {', '.join(_code(n) for n in elf['needed'])}", '']
    cap = result.details.get('pcap')
    if cap:
        out += ['## Network capture', '',
                f"{cap['packets']:,} packets · {cap['duration_s']} s · {cap['tcp_streams']} TCP streams · "
                + ', '.join(f'{k} {v:,}' for k, v in cap['protocols'].items()), '']
        if cap['http']:
            out += ['| Method | URL | Status | Type | Size |', '|---|---|---:|---|---:|']
            out += [f"| {_cell(r['method'])} | {_cell(r['host'] + r['path'])} | {r['status'] or ''} | {_cell(r['content_type'])} | {r['size']:,} |"
                    for r in cap['http'][:50]]
            out += ['']
        if cap['credentials']:
            out += ['**Cleartext credentials**', ''] + [f"- {c['protocol']} {_code(c['detail'])} ({_cell(c['where'])})" for c in cap['credentials']] + ['']
    return out


def render_markdown(result: AnalysisResult) -> str:
    name = Path(result.filepath).name
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in _SEVERITIES}
    lines = [f'# ctf-lens report: {name}', '',
             '| | |', '|---|---|',
             f'| File | {_code(name)} |', f'| Type | {result.filetype} ({result.filecategory}) |',
             f'| Size | {result.filesize:,} bytes |', f'| MD5 | `{result.md5}` |', f'| SHA-256 | `{result.sha256}` |',
             f'| Entropy | {result.entropy:.3f} / 8 |', f'| Tool | ctf-lens {__version__} |', '']

    flags = result.flags()
    lines += [f'## Flags ({len(flags)})', '']
    lines += [f'- {_code(f)}' for f in flags] if flags else ['No flags found.']
    lines += ['', '## Summary', '',
              ' · '.join(f'{_ICON[s]} {s.title()}: {counts[s]}' for s in _SEVERITIES), '']

    for sev in ('HIGH', 'MEDIUM', 'LOW'):
        group = [f for f in result.findings if f.severity == sev]
        if group:
            lines += [f'## {_ICON[sev]} {sev.title()} findings ({len(group)})', '']
            for f in group:
                lines += _finding(f)
    info = [f for f in result.findings if f.severity == 'INFO']
    if info:
        lines += [f'## ⚪ Informational ({len(info)})', '']
        lines += [f'- **{f.title}**' + (f' — {f.description}' if f.description else '') for f in info]
        lines += ['']

    if result.decoded:
        lines += ['## Decoded data', '']
        for d in result.decoded:
            lines += [f'**{d.title}** — {d.description}', ''] + (_block(d.data) + [''] if d.data else [])

    if result.iocs:
        lines += ['## Indicators of compromise', '', '| Type | Value |', '|---|---|']
        lines += [f'| {kind} | {_code(v)} |' for kind, values in result.iocs.items() for v in values]
        lines += ['']

    lines += _details(result)
    if result.extracted:
        lines += ['## Extracted files', ''] + [f'- {_code(p)}' for p in result.extracted] + ['']
    return '\n'.join(lines).rstrip('\n') + '\n'

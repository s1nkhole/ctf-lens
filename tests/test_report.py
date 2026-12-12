"""Markdown report, IOC export formats, and the non-UTF-8 console regression."""
import csv
import io
import json
import os
import subprocess
import sys
from pathlib import Path

from ctf_lens import analyze
from ctf_lens.models import AnalysisResult, Finding
from ctf_lens.report import render_markdown
from helpers import build_elf, build_pe, build_pcap, tcp_session

ROOT = Path(__file__).resolve().parent.parent


def _cli(*args, env=None, encoding='utf-8'):
    """Run the CLI; decode its output with the encoding the child was told to use."""
    e = dict(os.environ, **(env or {}))
    r = subprocess.run([sys.executable, '-m', 'ctf_lens', *args], cwd=ROOT, capture_output=True, env=e)
    r.stdout, r.stderr = r.stdout.decode(encoding, errors='replace'), r.stderr.decode(encoding, errors='replace')
    return r


def _file(tmp_path, content, name='t.bin'):
    p = tmp_path / name
    p.write_bytes(content if isinstance(content, bytes) else content.encode())
    return str(p)


# ── report ───────────────────────────────────────────────────────────────────

def test_report_for_the_polyglot_example(example):
    md = render_markdown(analyze(example('example_polyglot.png')))
    assert md.startswith('# ctf-lens report: example_polyglot.png')
    assert '## Flags (' in md and '`flag{appended_after_eof_example}`' in md      # the LSB flag needs numpy, so the count varies
    assert 'Data after PNG IEND' in md and 'offset 0xE8A4' in md
    assert md == render_markdown(analyze(example('example_polyglot.png')))        # deterministic


def test_report_survives_pipes_and_backticks():
    r = AnalysisResult('x/evil|name`.bin', 3, 'BIN', 'unknown', 'a' * 32, 'b' * 64, 1.0)
    r.findings.append(Finding(title='a | b `c`', severity='HIGH', description='d', data='line\n```\nnot a fence\n```\nend'))
    r.iocs['domain'] = ['weird`domain.test', 'ok.test']
    md = render_markdown(r)
    assert '```' in md and '````' in md                          # outer fence is longer than the inner one
    assert '`` weird`domain.test ``' in md or '``weird`domain.test``' in md.replace(' ', '')
    assert md.count('\n## ') >= 3


def test_report_contains_format_sections(tmp_path):
    pe = render_markdown(analyze(_file(tmp_path, build_pe(pdb_path=r'C:\Users\a\x.pdb'), 's.exe')))
    assert '## Windows executable' in pe and '| .text |' in pe and 'Import hash:' in pe and 'PDB:' in pe
    elf = render_markdown(analyze(_file(tmp_path, build_elf(imports=('puts', 'gets')), 's.elf')))
    assert '## ELF binary' in elf and '| NX | enabled |' in elf and '| RELRO |' in elf
    req = b'GET /x HTTP/1.1\r\nHost: h.test\r\n\r\n'
    cap = render_markdown(analyze(_file(tmp_path, build_pcap(tcp_session('10.0.0.5', '93.184.216.34', 40000, 80, req, b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')), 's.pcap')))
    assert '## Network capture' in cap and '| GET | h.test/x | 200 |' in cap


def test_cli_report_file_and_clean_stdout(tmp_path, example):
    out = tmp_path / 'r.md'
    r = _cli(example('example_text.txt'), '-q', '--report', str(out))
    assert r.returncode == 0 and r.stdout.strip() == 'flag{this_is_a_plaintext_flag_example}' and r.stderr == ''
    assert out.read_text(encoding='utf-8').startswith('# ctf-lens report: example_text.txt')


def test_cli_report_to_an_unwritable_path_is_an_error(tmp_path, example):
    r = _cli(example('example_text.txt'), '--report', str(tmp_path / 'missing-dir' / 'r.md'))
    assert r.returncode == 1 and 'cannot write report' in r.stderr


# ── IOC export ───────────────────────────────────────────────────────────────

def test_iocs_formats(tmp_path):
    path = _file(tmp_path, 'C2 at evil-c2.ru / 185.220.101.4', 'c.txt')
    tsv = _cli(path, '--iocs')
    assert tsv.stdout.splitlines() == ['domain\tevil-c2.ru', 'ipv4\t185.220.101.4']
    rows = list(csv.reader(io.StringIO(_cli(path, '--iocs', '--iocs-format', 'csv').stdout)))
    assert rows == [['type', 'value'], ['domain', 'evil-c2.ru'], ['ipv4', '185.220.101.4']]
    assert json.loads(_cli(path, '--iocs', '--iocs-format', 'json').stdout) == [
        {'type': 'domain', 'value': 'evil-c2.ru'}, {'type': 'ipv4', 'value': '185.220.101.4'}]


# ── console encoding regression ──────────────────────────────────────────────

def test_cli_does_not_crash_on_a_console_that_cannot_encode_emoji(example):
    for enc in ('ascii', 'cp1252'):
        r = _cli(example('example_text.txt'), env={'PYTHONIOENCODING': enc}, encoding=enc)
        assert r.returncode == 0 and 'UnicodeEncodeError' not in r.stderr, enc
        assert 'flag{this_is_a_plaintext_flag_example}' in r.stdout

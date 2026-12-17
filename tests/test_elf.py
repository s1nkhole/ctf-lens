"""ELF parsing and triage: layouts, hardening, anomalies, packers — synthetic files plus real gcc output."""
import random
import re
import shutil
import subprocess
import sys
import json
import os
from pathlib import Path

import pytest

from ctf_lens import analyze
from ctf_lens.elf import parse_elf
from helpers import build_elf

ROOT = Path(__file__).resolve().parent.parent
# External tools print translated messages ("Разделяемая библиотека" instead of "Shared library") under other locales.
C_LOCALE = {**os.environ, 'LC_ALL': 'C', 'LANG': 'C'}
LAYOUTS = {'64-LE': {}, '64-BE': {'little': False}, '32-LE': {'is64': False}, '32-BE': {'is64': False, 'little': False}}


def _analyze(tmp_path, data, name='t.elf', **kw):
    p = tmp_path / name
    p.write_bytes(data)
    return analyze(str(p), **kw)


def _titles(result):
    return [f.title for f in result.findings]


def _hard(result):
    return result.details['elf']['hardening']


def _alarms(result):
    return [f.title for f in result.findings if f.severity in ('HIGH', 'MEDIUM') and f.technique.startswith('ELF')]


# ── parser ───────────────────────────────────────────────────────────────────

def test_parser_reads_every_layout():
    for name, kw in LAYOUTS.items():
        e = parse_elf(build_elf(imports=('puts', 'gets'), exports=('add',), **kw))
        assert e.needed == ['libc.so.6'] and e.interp == '/lib64/ld-linux-x86-64.so.2', name
        assert sorted(e.imports) == ['gets', 'puts'] and e.exports == ['add'], name
        assert [s.name for s in e.sections][:2] == ['', '.interp'] and e.warnings == [], name


def test_symbols_are_recovered_without_section_headers():
    """readelf shows nothing here; the parser follows the dynamic section instead."""
    for name, kw in LAYOUTS.items():
        e = parse_elf(build_elf(imports=('puts', 'gets', '__stack_chk_fail'), exports=('add',), with_sections=False, **kw))
        assert not e.sections and sorted(e.imports) == ['__stack_chk_fail', 'gets', 'puts'] and e.exports == ['add'], name


def test_not_an_elf_and_short_headers():
    assert parse_elf(b'MZ' + b'\x00' * 100) is None
    assert parse_elf(b'\x7fELF\x02\x01') is None
    assert parse_elf(b'\x7fELF\x09\x01' + b'\x00' * 100) is None               # unknown class


def test_damaged_files_never_raise(tmp_path):
    good = build_elf(exports=('add',), rpath='/x', relro='full')
    for cut in range(0, len(good), 41):
        parse_elf(good[:cut])
    rng = random.Random(4321)
    for _ in range(300):
        blob = bytearray(good)
        for _ in range(rng.randint(1, 10)):
            blob[rng.randrange(len(blob))] = rng.randrange(256)
        parse_elf(bytes(blob))
    for i in range(20):
        blob = bytearray(good)
        for _ in range(6):
            blob[rng.randrange(0, 0x200)] = rng.randrange(256)
        _analyze(tmp_path, bytes(blob), f'f{i}.elf')                           # full pipeline


# ── hardening ────────────────────────────────────────────────────────────────

def test_hardened_binary(tmp_path):
    r = _analyze(tmp_path, build_elf(relro='full', pie_flag=True, imports=('puts', '__stack_chk_fail', '__printf_chk')))
    h = _hard(r)
    assert h['nx'] and h['pie'] and h['relro'] == 'full' and h['canary'] is True and h['fortify'] is True
    assert _alarms(r) == []


def test_weak_binary(tmp_path):
    r = _analyze(tmp_path, build_elf(etype=2, nx=False, relro=None, imports=('puts', 'gets')))
    h = _hard(r)
    assert not h['nx'] and not h['pie'] and h['relro'] == 'none' and h['canary'] is False
    assert 'Executable stack (no NX)' in _titles(r)


def test_missing_gnu_stack_means_executable_stack(tmp_path):
    assert _hard(_analyze(tmp_path, build_elf(nx=None)))['nx'] is False


def test_relro_levels_and_pie(tmp_path):
    assert _hard(_analyze(tmp_path, build_elf(relro='partial')))['relro'] == 'partial'
    assert _hard(_analyze(tmp_path, build_elf(relro='full', etype=3)))['relro'] == 'full'
    assert _hard(_analyze(tmp_path, build_elf(etype=3, interp='/lib/ld.so', pie_flag=False)))['pie'] is True
    assert _hard(_analyze(tmp_path, build_elf(etype=2)))['pie'] is False


def test_static_versus_shared_object(tmp_path):
    static = _analyze(tmp_path, build_elf(etype=2, interp=None, needed=(), imports=()))
    assert _hard(static)['static'] is True and any(t.startswith('ELF executable') for t in _titles(static))
    shared = _analyze(tmp_path, build_elf(etype=3, interp=None, needed=(), imports=(), exports=('add',)), 'lib.so')
    assert _hard(shared)['static'] is False and any(t.startswith('ELF shared object') for t in _titles(shared))
    pie = _analyze(tmp_path, build_elf(etype=3), 'pie.elf')
    assert any(t.startswith('ELF PIE executable') for t in _titles(pie))


def test_symbols_unknown_when_no_section_headers_and_no_symbols(tmp_path):
    r = _analyze(tmp_path, build_elf(imports=(), with_sections=False))
    assert _hard(r)['canary'] is None and _hard(r)['stripped'] is None


def test_stripped_flag(tmp_path):
    assert _hard(_analyze(tmp_path, build_elf()))['stripped'] is True            # synthetic file has no .symtab


# ── anomalies ────────────────────────────────────────────────────────────────

def test_missing_section_table_is_reported_and_symbols_still_found(tmp_path):
    r = _analyze(tmp_path, build_elf(imports=('puts', 'gets'), with_sections=False))
    assert 'ELF section header table is missing' in _titles(r)
    assert 'Unsafe libc functions imported (1)' in _titles(r)                      # found through program headers


def test_entry_point_outside_load_segment_and_wx_segment(tmp_path):
    assert 'Entry point is outside every LOAD segment' in _titles(_analyze(tmp_path, build_elf(entry_delta=0x100000)))
    assert 'Writable + executable segment' in _titles(_analyze(tmp_path, build_elf(code_flags=7), 'w.elf'))


def test_entry_point_in_non_executable_segment(tmp_path):
    assert 'Entry point in a non-executable segment' in _titles(_analyze(tmp_path, build_elf(code_flags=4)))


def test_upx_marker_and_high_entropy_code(tmp_path):
    packed = build_elf(code=b'UPX!' + random.Random(1).randbytes(8000))
    t = _titles(_analyze(tmp_path, packed))
    assert 'Packer indicator: UPX' in t and any(x.startswith('High-entropy executable segment') for x in t)
    plain = _alarms(_analyze(tmp_path, build_elf(), 'plain.elf'))
    assert plain == []


def test_trailing_data_with_embedded_zip_is_high_and_extractable(tmp_path):
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        zf.writestr('payload.txt', 'secret ' * 40)
    payload = buf.getvalue()
    elf = build_elf()
    r = _analyze(tmp_path, elf + payload, extract_dir=str(tmp_path / 'out'))
    hit = next(f for f in r.findings if f.title == 'Data after the ELF image contains a ZIP file')
    assert hit.severity == 'HIGH' and hit.offset == len(elf)
    saved = [p for p in r.extracted if 'trailing' in p]
    assert saved and Path(saved[0]).read_bytes() == payload


def test_small_trailing_text_is_info_and_clean_file_has_none(tmp_path):
    t = _titles(_analyze(tmp_path, build_elf() + b'0123456789'))
    assert 'Data after the ELF image (10 bytes)' in t
    assert not any(x.startswith('Data after the ELF image') for x in _titles(_analyze(tmp_path, build_elf(), 'c.elf')))


def test_rpath_is_reported(tmp_path):
    f = next(f for f in _analyze(tmp_path, build_elf(rpath='/tmp/evil')).findings if f.title == 'RPATH/RUNPATH is set')
    assert '/tmp/evil' in f.description


# ── imports ──────────────────────────────────────────────────────────────────

def test_unsafe_functions_and_behaviour_groups(tmp_path):
    r = _analyze(tmp_path, build_elf(imports=('gets', 'strcpy', '__isoc99_scanf', 'puts', 'ptrace', 'system',
                                              'socket', 'connect', 'bind', 'mprotect', 'dlopen', 'dlsym', 'setuid')))
    t = _titles(r)
    unsafe = next(f for f in r.findings if f.title.startswith('Unsafe libc functions'))
    assert unsafe.data == 'gets, scanf, strcpy' and unsafe.severity == 'MEDIUM'
    for wanted in ('anti-debugging (ptrace) (T1622)', 'program execution', 'networking (T1095)', 'dynamic loading',
                   'memory permission changes', 'privilege changes'):
        assert f'Imports suggest: {wanted}' in t, wanted


def test_ordinary_imports_raise_no_alarms(tmp_path):
    assert _alarms(_analyze(tmp_path, build_elf(imports=('puts', 'printf', 'malloc', 'free', 'memcpy', 'strlen')))) == []


# ── the flag/ctf heuristic ───────────────────────────────────────────────────

def test_glibc_style_strings_do_not_trigger_flag_findings(tmp_path):
    noisy = build_elf(code=b'_dl_stack_flags\x00mode_flags\x00DT_FLAGS_1\x00' + b'\x90' * 40)
    t = _titles(_analyze(tmp_path, noisy))
    assert 'Suspicious ELF sections' not in t and not any(x.startswith("Strings mention 'flag'") for x in t)


def test_prompt_mentioning_flag_is_a_lead_not_an_alarm_of_the_old_kind(tmp_path):
    r = _analyze(tmp_path, build_elf(code=b'Enter the flag: \x00' + b'\x90' * 40))
    hit = next(f for f in r.findings if f.title.startswith("Strings mention 'flag'"))
    assert hit.severity == 'MEDIUM' and 'Enter the flag:' in hit.data
    assert 'Suspicious ELF sections' not in _titles(r)


# ── output ───────────────────────────────────────────────────────────────────

def test_details_in_json_output(tmp_path):
    p = tmp_path / 'j.elf'
    p.write_bytes(build_elf(imports=('puts', 'gets')))
    r = subprocess.run([sys.executable, '-m', 'ctf_lens', str(p), '--json'], cwd=ROOT, capture_output=True, text=True)
    elf = json.loads(r.stdout)['details']['elf']
    assert elf['hardening']['nx'] is True and elf['needed'] == ['libc.so.6'] and 'gets' in elf['imports']
    assert elf['sections'][1]['name'] == '.interp' and elf['segments'][0]['perms'] == 'r--'


# ── real compiler output (skipped where gcc / readelf are missing) ───────────

HELLO = '#include <stdio.h>\n#include <string.h>\nint main(int c, char **v) { char b[64]; if (c > 1) strcpy(b, v[1]); else strcpy(b, "hi"); printf("%s\\n", b); return 0; }\n'


def _compile(tmp_path, *flags):
    if not shutil.which('gcc'):
        pytest.skip('gcc not available')
    src = tmp_path / 'hello.c'
    src.write_text(HELLO)
    out = tmp_path / ('bin_' + str(abs(hash(flags))))
    r = subprocess.run(['gcc', '-w', *flags, str(src), '-o', str(out)], capture_output=True, text=True, env=C_LOCALE)
    if r.returncode != 0:
        pytest.skip(f'gcc could not build with {flags}: {r.stderr[:100]}')
    # MinGW (Windows) appends '.exe' to the output name and builds PE files, not ELF: these tests do not apply there.
    out = next((c for c in (out, out.with_name(out.name + '.exe')) if c.exists()), out)
    if not out.exists() or out.read_bytes()[:4] != b'\x7fELF':
        pytest.skip('this gcc does not produce ELF binaries (e.g. MinGW on Windows)')
    return out


def test_gcc_weak_build(tmp_path):
    h = _hard(analyze(str(_compile(tmp_path, '-no-pie', '-fno-stack-protector', '-z', 'norelro', '-z', 'execstack'))))
    assert not h['nx'] and not h['pie'] and h['relro'] == 'none' and h['canary'] is False


def test_gcc_hardened_build(tmp_path):
    h = _hard(analyze(str(_compile(tmp_path, '-O2', '-fstack-protector-all', '-D_FORTIFY_SOURCE=2', '-Wl,-z,relro,-z,now', '-pie'))))
    assert h['nx'] and h['pie'] and h['relro'] == 'full' and h['canary'] is True and h['fortify'] is True


def test_gcc_stripped_and_static_builds(tmp_path):
    assert _hard(analyze(str(_compile(tmp_path, '-s'))))['stripped'] is True
    static = _compile(tmp_path, '-static')
    r = analyze(str(static))
    assert _hard(r)['static'] is True


def test_parser_matches_readelf_on_a_real_binary(tmp_path):
    if not shutil.which('readelf'):
        pytest.skip('readelf not available')
    binary = _compile(tmp_path, '-no-pie')
    e = parse_elf(binary.read_bytes())
    rd = lambda *a: subprocess.run(['readelf', *a, str(binary)], capture_output=True, text=True, env=C_LOCALE).stdout
    sections = [(n, int(o, 16), int(s, 16)) for n, o, s in
                re.findall(r'^\s+\[\s*\d+\]\s+(\S*)\s+\S+\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)', rd('-SW'), re.M)][1:]
    assert [(s.name, s.offset, s.size) for s in e.sections][1:] == sections
    assert e.needed == re.findall(r'\(NEEDED\)\s+Shared library: \[(.+?)\]', rd('-d'))
    undefined = []
    for line in rd('--dyn-syms', '-W').splitlines():
        m = re.match(r'\s*\d+:\s+[0-9a-f]+\s+\d+\s+\S+\s+\S+\s+\S+\s+(\S+)\s+(\S+)', line)
        if m and m.group(1) == 'UND' and m.group(2):
            undefined.append(m.group(2).split('@')[0])
    assert sorted(e.imports) == sorted(undefined)

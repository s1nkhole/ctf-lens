"""The fast path for flag detection must give exactly the answers of the plain regex."""
import random
import time

from ctf_lens.config import FLAG_PATTERNS
from ctf_lens.utils import looks_like_flag, custom_flag_format, _builtin_flag_in


def test_fast_path_equals_the_regex_on_edge_cases_and_random_text():
    cases = ['flag{x}', 'flag{}', 'FLAG{abc}', 'xxpicoCTF{a}', 'no flag here', 'ctf{', 'ctf{unclosed', 'a{b}c',
             'HTB{x}y', 'MYCTF{abc_def}', '{flag}', 'flag {x}', 'flag{x}' * 50, '}{flag{', 'ctf{}}',
             'x' * 5000 + 'flag{ok}' + 'y' * 5000, '']
    rng = random.Random(7)
    alphabet = 'flagctfHTB{}x _'
    cases += [''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 60))) for _ in range(5000)]
    builtin = FLAG_PATTERNS[-1]
    assert [c for c in cases if _builtin_flag_in(c) != bool(builtin.search(c))] == []
    assert [c for c in cases if looks_like_flag(c) != bool(builtin.search(c))] == []


def test_large_text_without_braces_is_fast_and_a_late_flag_is_found():
    prose = 'The quick brown fox jumps over the lazy dog. ' * 100_000          # 4.5 MB
    start = time.perf_counter()
    assert looks_like_flag(prose) is False
    assert time.perf_counter() - start < 1.0                                     # the regex scan needs ~1 s per 4 MB
    assert looks_like_flag(prose + ' answer: flag{found_at_the_very_end}') is True


def test_brace_heavy_text_still_answers_correctly():
    code = 'if (x) { y(); } else { z(); }\n' * 3000 + 'ctf{real_one}'
    assert looks_like_flag(code) is True
    assert looks_like_flag('if (x) { y(); }\n' * 3000) is False


def test_custom_flag_format_without_braces_still_works():
    text = 'prize: SECRET-12345 and nothing else'
    assert looks_like_flag(text) is False
    with custom_flag_format(r'SECRET-\d+'):
        assert looks_like_flag(text) is True
    assert looks_like_flag(text) is False

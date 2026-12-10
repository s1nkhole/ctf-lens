"""
Executable file analyzer: ELF, PE (EXE/DLL), Java CLASS.
Entry point: analyze_executable(data, result)
Note: result._strings_cache must be populated by analyze() before calling this.
"""

from ..config import INTERESTING_KEYWORDS, MIN_STRING_LEN_EXEC
from ..models import Finding, AnalysisResult
from ..utils import looks_like_flag, flag_is_clean
from .pe import analyze_pe
from .elf import analyze_elf


def analyze_executable(data: bytes, result: AnalysisResult) -> None:
    """Analyze binary: extract interesting strings, dispatch ELF/PE specific checks."""
    strings = result._strings_cache  # guaranteed populated by core.analyze()

    result.findings.append(Finding(
        title       = f'Strings in binary ({len(strings)})',
        severity    = 'INFO',
        description = f'Extracted strings longer than {MIN_STRING_LEN_EXEC} characters.',
        technique   = 'Binary Analysis',
    ))

    interesting: list[str] = []
    for s in strings:
        if looks_like_flag(s) and flag_is_clean(s):
            result.findings.append(Finding(
                title       = '🚩 Flag in binary!',
                severity    = 'HIGH',
                description = 'String matches a flag pattern.',
                data        = s,
                technique   = 'Binary Analysis',
            ))
        elif any(kw in s.lower() for kw in INTERESTING_KEYWORDS):
            interesting.append(s)

    if interesting:
        result.findings.append(Finding(
            title       = f'Interesting strings ({len(interesting)})',
            severity    = 'MEDIUM',
            description = 'Strings containing keywords:',
            data        = '\n'.join(interesting[:20]),
            technique   = 'Binary Analysis',
        ))

    if result.filetype == 'ELF':
        analyze_elf(data, result)
    elif result.filetype == 'EXE':
        analyze_pe(data, result)

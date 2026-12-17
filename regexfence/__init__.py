"""regexfence -- audit, bound and fence regular expressions.

Three layers of protection against catastrophic regular-expression
backtracking (ReDoS):

* audit: ``regexfence.risk`` statically analyzes a pattern and returns a
  0-100 risk score, a verdict band and finding codes with fix suggestions.
* bound: ``regexfence.engine`` executes a supported subset with a hard
  step budget -- it terminates on any pattern/input pair, whatever the
  pattern looks like.
* guard: ``regexfence.guard`` runs arbitrary native ``re`` calls under a
  deadline for the constructs the bounded subset does not cover.

Zero runtime dependencies; patterns and inputs are treated as pure data
(no eval, no exec, no network).
"""
from __future__ import annotations

from .corpus import EVIL_CORPUS, EvilEntry
from .engine import (
    BoundedMatch, CompiledBounded, DEFAULT_MAX_STEPS,
    UnsupportedPatternError, compile as compile_bounded,
    fullmatch as bounded_fullmatch, match as bounded_match,
    search as bounded_search,
)
from .guard import (
    DEFAULT_DEADLINE_S, GuardedResult, TimeoutExceeded,
    guarded_fullmatch, guarded_match, guarded_search,
)
from .parser import PatternError, parse
from .risk import (
    BANDS, FINDING_CODES, Finding, ScanResult, scan_pattern,
    scan_python_source, scan_source_text,
)
from .selfcheck import run_selfcheck

__version__ = "1.0.0"

__all__ = [
    "__version__",
    # audit
    "scan_pattern", "scan_python_source", "scan_source_text",
    "ScanResult", "Finding", "BANDS", "FINDING_CODES",
    # bounded engine
    "compile_bounded", "bounded_search", "bounded_match",
    "bounded_fullmatch", "BoundedMatch", "CompiledBounded",
    "DEFAULT_MAX_STEPS", "UnsupportedPatternError",
    # guard
    "guarded_search", "guarded_match", "guarded_fullmatch",
    "GuardedResult", "TimeoutExceeded", "DEFAULT_DEADLINE_S",
    # corpus & selfcheck
    "EVIL_CORPUS", "EvilEntry", "run_selfcheck",
    # parser
    "parse", "PatternError",
]

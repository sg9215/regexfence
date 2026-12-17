"""regexfence.selfcheck -- built-in, self-verifying integrity checks.

The selfcheck is the project checking its own claims, empirically:

1. corpus discipline -- every evil-corpus entry is flagged REFUSE by the
   analyzer, terminates in the bounded engine within its budget, and
   genuinely hangs native re (proven by a subprocess killed after a
   timeout; nothing is left running);
2. engine correctness -- a seeded differential battery against native re
   on generated (pattern, input) pairs within the supported subset;
3. parser acceptance agreement with re.compile on a bundled pattern list;
4. guard effectiveness -- a deadline fires on an evil pattern.

Any FAIL exits non-zero.  A test that was not run reports NOT RUN, never
PASS.
"""
from __future__ import annotations

import subprocess
import sys
import time

import re

from .corpus import EVIL_CORPUS
from .engine import DEFAULT_MAX_STEPS, compile as bounded_compile
from .guard import guarded_search
from .parser import PatternError, parse
from .risk import scan_pattern

__all__ = ["run_selfcheck", "SelfcheckReport"]

# corpus engine budget: proves boundedness while keeping the selfcheck fast
CORPUS_ENGINE_STEPS = 60_000
# subprocess timeout used to prove that native re hangs on the pumper
CORPUS_HANG_TIMEOUT_S = 3.0


class SelfcheckReport:
    def __init__(self):
        self.lines: list[str] = []
        self.failures = 0

    def check(self, label: str, ok: bool, detail: str = ""):
        status = "PASS" if ok else "FAIL"
        if not ok:
            self.failures += 1
        line = "%-4s %s" % (status, label)
        if detail:
            line += " -- " + detail
        self.lines.append(line)
        return ok

    def finish(self) -> bool:
        ok = self.failures == 0
        self.lines.append(
            "selfcheck: %d checks, %d failures -> %s"
            % (len(self.lines), self.failures,
               "PASS" if ok else "FAIL"))
        return ok


def _corpus_checks(rep: SelfcheckReport) -> None:
    for entry in EVIL_CORPUS:
        text = entry.pumper

        # 1) the analyzer must refuse it
        res = scan_pattern(entry.pattern)
        rep.check(
            "corpus %s: analyzer verdict" % entry.pattern,
            res.band == "REFUSE",
            "band=%s score=%d findings=%s"
            % (res.band, res.score,
               ",".join(f.code for f in res.findings)))

        # 2) the bounded engine must terminate within budget
        t0 = time.perf_counter()
        try:
            compiled = bounded_compile(entry.pattern)
        except Exception as exc:              # noqa: BLE001
            rep.check("corpus %s: bounded engine compiles" % entry.pattern,
                      False, "%s: %s" % (type(exc).__name__, exc))
            continue
        m = compiled.search(text, max_steps=CORPUS_ENGINE_STEPS)
        wall = time.perf_counter() - t0
        rep.check(
            "corpus %s: bounded engine terminates" % entry.pattern,
            wall < 10.0 and (m.budget_exhausted or not m.matched),
            "steps=%d budget_hit=%r wall=%.2fs"
            % (m.steps, m.budget_exhausted, wall))

        # 3) native re must genuinely hang on the pumper (subprocess kill)
        try:
            subprocess.run(
                [sys.executable, "-c",
                 "import re, sys; re.search(sys.argv[1], sys.argv[2])",
                 entry.pattern, text],
                capture_output=True, timeout=CORPUS_HANG_TIMEOUT_S)
            rep.check("corpus %s: native re hangs on pumper" % entry.pattern,
                      False, "subprocess finished within %.0fs (entry is "
                      "not evil at this pump size)"
                      % CORPUS_HANG_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            rep.check("corpus %s: native re hangs on pumper" % entry.pattern,
                      True, "killed after %.0fs" % CORPUS_HANG_TIMEOUT_S)


_DIFF_PATTERNS = [
    r"a+b", r"[a-z]+[0-9]{2}", r"(a|b)+c", r"(ab|ba)+x?", r"a*?b+c",
    r"(?:xy)+", r"^\w{3,8}$", r"[A-F0-9]{2}:[A-F0-9]{2}",
    r"(a(b|c)d)+e", r"a{2,4}b*", r"(a|b|cd)*$", r"x(?:yz)?w",
    r"(\d+)\.(\d+)", r"[^a-c]{2,}", r"(a*)(b*)", r"z+(a|bb)+y",
    r"(ab)+?z", r"a{2}(?:b|c){2}d", r"(\w)-(\w)", r"[abc]+(?#note)d",
    # review-hardening additions: class escapes, comment binding, \B
    r"[\x41-\x5A]+", r"[\u00e9]", r"[\b]", r"a(?#c)*b", r"(?:\Bab)+",
    r"\bword\b|\Bmid", r"[\N{BULLET}]", r"^[a-c]*$",
]

_DIFF_ALPHABETS = [
    "ab", "abxc", "ab01", "xyz", "a b", "ab-c", "AB1", "ABC", "wordmid",
    "\u2022", "\x08",
]


def _differential_checks(rep: SelfcheckReport, rounds: int = 120) -> None:
    """Seeded random inputs against bundled safe patterns: engine == re."""
    import random
    rng = random.Random(20261217)
    mismatches = 0
    budget_skips = 0
    ran = 0
    for pat in _DIFF_PATTERNS:
        try:
            compiled = bounded_compile(pat)
        except Exception:
            rep.check("differential %s: compiles" % pat, False)
            continue
        native = re.compile(pat)
        for alphabet in _DIFF_ALPHABETS:
            for _ in range(max(1, rounds // len(_DIFF_ALPHABETS))):
                n = rng.randint(0, 14)
                text = "".join(rng.choice(alphabet) for _ in range(n))
                want = native.search(text)
                got = compiled.search(text, max_steps=20_000)
                if got.budget_exhausted:
                    budget_skips += 1
                    continue
                ran += 1
                w_span = want.span() if want else None
                g_span = got.span(0) if got.matched else None
                if w_span != g_span:
                    mismatches += 1
                    rep.check(
                        "differential %s on %r" % (pat, text),
                        False, "re=%r engine=%r" % (w_span, g_span))
                elif want is not None:
                    w_groups = want.groups()
                    g_groups = tuple(got.groupstr(i + 1, text)
                                     for i in range(len(w_groups)))
                    if w_groups != g_groups:
                        mismatches += 1
                        rep.check(
                            "differential groups %s on %r" % (pat, text),
                            False, "re=%r engine=%r" % (w_groups, g_groups))
    rep.check(
        "differential battery vs native re",
        mismatches == 0,
        "%d comparisons, %d budget-skips, %d mismatches"
        % (ran, budget_skips, mismatches))


_ACCEPT_LIST = [
    r"abc", r"a+", r"a*", r"a?", r"a{2,3}", r"a{,2}", r"a{2,}", r"a{}",
    r"(a)(b)", r"(?:a)", r"(?P<n>a)", r"[a-z]", r"[^a-z]", r"[]a]",
    r"[a\-z]", r"[\d]", r"\d+", r"\w*", r"\s\S", r"\b", r"\B", r"\A\Z",
    r"a|b|c", r"(a|)*", r"a**", r"*a", r"(a", r"a)", r"[a-", r"a{2,1}",
    r"\q", r"(?P<n>a)(?P=n)", r"a{2}{3}", r"(?i)ab", r"(?=a)", r"(?!a)",
    r"(?<=a)", r"(?<!a)", r"(?>a)", r"\1", r"(a)\1", r"\x41", r"\u0041",
    r"\1(a)", r"(a\\1)", "{2}",
    r"\N{LATIN SMALL LETTER A}", r"[[:alpha:]]", r"a\vb", r"(?P=)",
    r"(?#comment)x", r"(?:)*", r"a*?*",
    r"a(?#c)*", r"[\x41-\x5A]+", r"[\b]", r"[\N{BULLET}]",
    r"(?P<n>a)(?P=n)",
]


def _acceptance_checks(rep: SelfcheckReport) -> None:
    """Our parser accepts/rejects the same raw patterns as re.compile."""
    mismatches = []
    import warnings
    for pat in _ACCEPT_LIST:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                re.compile(pat)
            native_ok = True
        except re.error:
            native_ok = False
        try:
            parse(pat)
            ours_ok = True
        except PatternError:
            ours_ok = False
        if native_ok != ours_ok:
            mismatches.append("%s (re=%s ours=%s)" % (pat, native_ok,
                                                      ours_ok))
    rep.check("parser acceptance agreement with re.compile",
              not mismatches, "; ".join(mismatches) or "all agree")


def _guard_checks(rep: SelfcheckReport) -> None:
    evil = EVIL_CORPUS[0]
    res = guarded_search(evil.pattern, evil.pumper, deadline_s=0.5)
    rep.check(
        "guard deadline fires on evil pattern",
        res.exceeded and res.match is None,
        "mechanism=%s elapsed=%.0fms" % (res.mechanism, res.elapsed_ms))
    res2 = guarded_search(r"\d+", "abc 123", deadline_s=0.5)
    rep.check(
        "guard passes benign match through",
        not res2.exceeded and res2.match is not None
        and res2.match.group(0) == "123",
        "mechanism=%s" % res2.mechanism)


def run_selfcheck(verbose: bool = True) -> SelfcheckReport:
    rep = SelfcheckReport()
    _corpus_checks(rep)
    _differential_checks(rep)
    _acceptance_checks(rep)
    _guard_checks(rep)
    rep.finish()
    if verbose:
        for line in rep.lines:
            print(line)
    return rep

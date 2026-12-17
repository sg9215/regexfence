"""Engine tests: differential vs re, captures, budget, modes, quirks."""
import re
import sys

import pytest

from regexfence.engine import (
    DEFAULT_MAX_STEPS, UnsupportedPatternError, compile as bounded_compile,
    fullmatch as bounded_fullmatch, match as bounded_match,
    search as bounded_search,
)
from regexfence.parser import PatternError


def re_search_span(pat, text):
    m = re.search(pat, text)
    return m.span() if m else None


class TestDifferentialVsRe:
    """The bounded engine must agree with native re on the supported subset."""

    CASES = [
        (r"abc", "xxabcyy"), (r"a+bc", "aaaabc"),
        (r"[a-z]+\d*", "abc123zz9"), (r"(a|ab)(c|bcd)", "abcd"),
        (r"(a*)*", "b"), (r"(a*)*", "aaa"), (r"(a?)*", "aab"),
        (r"(a|)*", "b"), (r"(?:a|b)+c", "ababc"), (r"a{2,3}", "aaaa"),
        (r"a{,2}b", "aab"), (r"\d+", "  42x"),
        (r"^\w+@\w+\.\w+$", "user@site.com"), (r"\bword\b", "a word here"),
        (r"(a)$", "ab\n"), (r"x.*y", "xhello"),
        (r"(ab|a)b", "ab"), (r"(a|ab)b", "ab"),
        (r"[]]", "]"), (r"[]a]+", "a]a"), (r"a{}", "a{}"), (r"a{5", "a{5"),
        (r"", "abc"), (r"(a|)", "a"), (r"(a)(b)?", "a"),
        (r"(a*)+b", "aaab"), (r"(a+)+b", "aaab"), (r"(a*)(a*)", "aaa"),
        (r"(a+)(a*)", "aaa"), (r"(.*)(.*)", "hello"),
        (r"(ab)+?", "ababab"), (r"(ab)+?c", "abababc"),
        (r"(a|ab)+?c", "abc"), (r"(aa|a)+?x", "aax"), (r"(a|ab)+c", "abc"),
        (r"a*?b", "aaab"), (r"a{1,3}?b", "aaab"), (r"[^a]+", "bbb"),
        (r"(a(b(c)))", "abc"), (r"a\-c", "a-c"), (r"[a\-c]+", "a-cb"),
        (r"(?:a|b)*c", "ababc"), (r"a*$", "aaa\n"), (r"\bfoo\b", "foo bar"),
        (r"(a?){3}a{3}", "aaa"), (r"(a|b|ab)*c", "ababc"),
        (r"(x+|y+)+z", "xxxyyyz"), (r"((a)|(b))*c", "ababc"),
        (r"\Aab", "ab"), (r"ab\Z", "ab"), (r"(a)*?(b)", "aab"),
        (r"(?:a|)?b", "b"), (r"((a)|b)+$", "abab"), (r"(a|b)*?$", "abab"),
        (r"(?:z)*b", "b"), (r"(?:a?)*b", "aab"), (r"a{0}b", "b"),
        (r"(a{0,2})*b", "aab"), (r"(ab*)*c", "abbbc"),
        (r"(a??)*b", "aab"), (r"(?:ab|a)*?c", "abac"), (r"(a?)*(a?)", "aa"),
        (r"(a?)+$", "aa"), (r"\w+\s?\w*", "hello world"),
        (r"(<[^>]+>)+", "<a><b>c"), (r"[abc]+(?#note)d", "abcd"),
    ]

    @pytest.mark.parametrize("pat,text", CASES)
    def test_span_matches_re(self, pat, text):
        try:
            compiled = bounded_compile(pat)
        except UnsupportedPatternError:
            pytest.skip("unsupported construct")
        m = compiled.search(text, max_steps=50_000)
        assert not m.budget_exhausted, "unexpected budget hit on a benign case"
        assert (m.span(0) if m.matched else None) == re_search_span(pat, text)

    @pytest.mark.parametrize("pat,text", CASES)
    def test_groups_match_re(self, pat, text):
        if (pat, text) == (r"(a|ab)+?c", "abc") and \
                sys.version_info < (3, 11):
            # CPython 3.10 had a capture bug here (group 'b' is impossible
            # from branches a|ab); fixed in 3.11.  The engine implements
            # the fixed semantics - skip the buggy interpreter.
            pytest.skip("CPython 3.10 capture bug fixed in 3.11")
        try:
            compiled = bounded_compile(pat)
        except UnsupportedPatternError:
            pytest.skip("unsupported construct")
        m = compiled.search(text, max_steps=50_000)
        want = re.search(pat, text)
        if want is None or not m.matched:
            return
        w_groups = want.groups()
        g_groups = tuple(m.groupstr(i + 1, text)
                         for i in range(len(w_groups)))
        assert g_groups == w_groups

    def test_seeded_random_differential(self):
        """Random texts over small alphabets for a battery of safe patterns."""
        import random
        rng = random.Random(1234)
        patterns = [r"a+b", r"[a-z]+[0-9]{2}", r"(a|b)+c", r"(ab|ba)+x?",
                    r"a*?b+c", r"(?:xy)+", r"\w{3,8}", r"(a(b|c)d)+e",
                    r"a{2,4}b*", r"(a|b|cd)*$", r"x(?:yz)?w", r"(\d+)\.(\d+)"]
        alphabets = ["ab", "abxc", "ab01", "xyz"]
        for pat in patterns:
            compiled = bounded_compile(pat)
            native = re.compile(pat)
            for _ in range(120):
                n = rng.randint(0, 12)
                text = "".join(rng.choice(rng.choice(alphabets))
                               for _ in range(n))
                want = native.search(text)
                got = compiled.search(text, max_steps=20_000)
                assert not got.budget_exhausted
                assert (want.span() if want else None) == \
                    (got.span(0) if got.matched else None), \
                    (pat, text, want, got)


class TestBudget:
    def test_evil_pattern_hits_budget_and_terminates(self):
        m = bounded_search(r"(a+)+$", "a" * 500 + "X",
                           max_steps=DEFAULT_MAX_STEPS)
        assert m.budget_exhausted and not m.matched

    def test_low_budget_on_benign_pattern(self):
        m = bounded_search(r"a+", "aaa", max_steps=10)
        assert m.budget_exhausted

    def test_steps_are_reported(self):
        m = bounded_search(r"a+", "aaaa")
        assert m.matched and 5 <= m.steps <= 30

    def test_zero_budget(self):
        m = bounded_search(r"a", "a", max_steps=0)
        assert m.budget_exhausted and not m.matched


class TestModes:
    def test_match_anchors(self):
        assert bounded_match(r"ab", "xxab").matched is False
        m = bounded_match(r"ab", "ab")
        assert m.matched and m.span(0) == (0, 2)

    def test_fullmatch_requires_all(self):
        assert bounded_fullmatch(r"ab", "abc").matched is False
        assert bounded_fullmatch(r"ab", "ab").matched

    def test_fullmatch_backtracks_into_repeat(self):
        assert bounded_fullmatch(r"a+", "aaa").matched
        assert bounded_fullmatch(r"a*", "aaa").matched

    def test_start_offset(self):
        m = bounded_search(r"a+", "xxaa", start=1)
        assert m.matched and m.span(0) == (2, 4)

    def test_start_anchored_pattern_ignores_offset(self):
        m = bounded_search(r"^a", "xxa", start=0)
        assert not m.matched


class TestUnsupported:
    @pytest.mark.parametrize("pat,kind", [
        (r"a(?=b)", "lookahead"), (r"(?<!a)b", "lookbehind-negative"),
        (r"(a)\1", "backref"), (r"(?i)ab", "flags"),
    ] + ([(r"(?>a)", "atomic"), (r"a*+a", "possessive"),
          (r"(?:ab|a)*+ab", "possessive")]
         if sys.version_info >= (3, 11) else []))
    def test_compile_rejects(self, pat, kind):
        with pytest.raises(UnsupportedPatternError) as exc:
            bounded_compile(pat)
        assert kind in exc.value.kinds

    @pytest.mark.skipif(sys.version_info >= (3, 11),
                        reason="3.10 re rejects the atomic syntax itself")
    def test_atomic_and_possessive_syntax_rejected_on_310(self):
        with pytest.raises(PatternError):
            bounded_compile(r"(?>a)")
        with pytest.raises(PatternError):
            bounded_compile(r"a*+a")

    def test_invalid_pattern_raises_pattern_error(self):
        with pytest.raises(PatternError):
            bounded_compile("(a")

    def test_bad_flags_rejected(self):
        with pytest.raises(UnsupportedPatternError):
            bounded_compile(r"\d+", flags=re.IGNORECASE)


class TestBoundaryEdges:
    def test_b_and_B_never_match_empty_string(self):
        # re 3.12: re.search(r"\B", "") -> None, re.search(r"\b", "") -> None
        assert not bounded_search(r"\B", "").matched
        assert not bounded_search(r"\b", "").matched
        assert not bounded_search(r"(\B|a)", "").matched

    def test_B_matches_between_word_chars(self):
        assert bounded_search(r"\B", "ab").span(0) == (1, 1)

    def test_possessive_never_compiles(self):
        # a*+a matches nothing in re (possessive, no backtrack); running it
        # as greedy would silently produce wrong verdicts.  On 3.10 the
        # syntax itself is rejected by re and by the parser (PatternError).
        with pytest.raises((UnsupportedPatternError, PatternError)):
            bounded_compile(r"a*+a")


class TestScanBudgetContract:
    def test_lead_skip_honors_budget(self):
        # searching for 'a' in 300k b's with a tiny budget must report
        # exhaustion, not burn the whole skip in unbounded steps
        m = bounded_search(r"a", "b" * 300_000, max_steps=2_000)
        assert m.budget_exhausted and m.steps <= 2_000

    def test_lead_skip_finds_late_needle_within_budget(self):
        m = bounded_search(r"needle", "-" * 5_000 + "needle",
                           max_steps=200_000)
        assert m.matched and m.span(0) == (5_000, 5_006)


class TestDollarQuirk:
    def test_dollar_matches_before_trailing_newline(self):
        assert bounded_search(r"ab$", "ab\n").matched
        assert bounded_search(r"b$", "ab\n").matched

    def test_dollar_not_earlier(self):
        assert not bounded_search(r"a$", "a\nb").matched


class TestLeadSkip:
    def test_search_finds_late_match_with_skip(self):
        m = bounded_search(r"x+", "------xxxxx")
        assert m.matched and m.span(0) == (6, 11)

    def test_skip_never_misses_empty_leads(self):
        m = bounded_search(r"[^z]*z", "aaz")
        assert m.matched and m.span(0) == (0, 3)

    def test_skip_with_middle_wildcard(self):
        m = bounded_search(r"\d{3}-\d{4}", "call 555-1234 now")
        assert m.matched and m.span(0) == (5, 13)

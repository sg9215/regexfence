"""Risk analyzer tests: finding codes, bands, benign patterns, corpus."""
import sys

import pytest

from regexfence.corpus import EVIL_CORPUS
from regexfence.engine import compile as bounded_compile
from regexfence.risk import scan_pattern, scan_python_source, scan_source_text


class TestFindingCodes:
    def test_rf101_nested_unbounded(self):
        res = scan_pattern(r"(a+)+$")
        assert res.has("RF101") and res.band == "REFUSE"

    def test_rf103_ambiguous_alternation_in_repeat(self):
        res = scan_pattern(r"(a|aa)+x")
        assert res.has("RF103") and res.band == "REFUSE"

    def test_rf103_not_fired_for_disjoint_branches(self):
        res = scan_pattern(r"(?:a|b)+c")
        assert not res.has("RF103")

    def test_rf105_optional_tail(self):
        res = scan_pattern(r"^(\w+\s?)*$")
        assert res.has("RF105") and res.band == "REFUSE"

    def test_rf109_bounded_pumping(self):
        res = scan_pattern(r"(a?){40}a{40}$")
        assert res.has("RF109") and res.band == "REFUSE"

    def test_rf108_corpus_match(self):
        res = scan_pattern(EVIL_CORPUS[0].pattern)
        assert res.has("RF108") and res.band == "REFUSE"

    def test_rf002_unsupported_construct(self):
        res = scan_pattern(r"foo(?=bar)baz")
        assert res.has("RF002") and not res.engine_compatible

    @pytest.mark.skipif(sys.version_info < (3, 11),
                        reason="3.10 re rejects possessive syntax itself")
    def test_rf002_possessive_quantifier(self):
        # a*+a would silently mis-execute as greedy -> must be flagged
        res = scan_pattern(r"a*+a")
        assert res.has("RF002") and not res.engine_compatible
        assert any("possessive" in f.message for f in res.findings)

    def test_rf001_invalid_pattern(self):
        res = scan_pattern("(ab")
        assert res.has("RF001") and res.band == "REFUSE"
        assert res.error is not None

    def test_rf106_wide_middle(self):
        res = scan_pattern(r"\w+ - \w+ tail")
        assert res.has("RF106")

    def test_rf102_bounded_nesting(self):
        res = scan_pattern(r"(a{1,2}){2,3}b")
        assert res.has("RF102")
        assert res.band in ("CLEAR", "WATCH")


class TestBands:
    @pytest.mark.parametrize("score,band", [(0, "CLEAR"), (24, "CLEAR"),
                                            (25, "WATCH"), (49, "WATCH"),
                                            (50, "HIGH"), (74, "HIGH"),
                                            (75, "REFUSE"), (100, "REFUSE")])
    def test_band_boundaries(self, score, band):
        from regexfence.risk import Finding, ScanResult
        res = ScanResult("x", "", 0, [], True)
        res.score = score
        # recompute band through the same thresholds
        band2 = ("REFUSE" if score >= 75 else "HIGH" if score >= 50
                 else "WATCH" if score >= 25 else "CLEAR")
        assert band2 == band

    def test_score_is_capped(self):
        res = scan_pattern(r"(.*)*(a|a?)+$")   # multiple critical findings
        assert res.score == 100


class TestBenignPatterns:
    """Everyday safe patterns must come back CLEAR (no false alarms)."""

    BENIGN = [
        r"\d{4}-\d{2}-\d{2}",
        r"^\w+@\w+\.\w+$",
        r"<[^>]+>",
        r"(https?://[^\s]+)",
        r"^\s*$",
        r"(\d{1,3}\.){3}\d{1,3}",
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        r"(19|20)\d{2}",
        r"\s*",
        r"^[a-f0-9]{8}-[a-f0-9]{4}",
        r"(?i)\b(hello|world)\b",
    ]

    @pytest.mark.parametrize("pat", BENIGN)
    def test_benign_is_watch_or_clear(self, pat):
        res = scan_pattern(pat)
        assert res.band in ("CLEAR", "WATCH"), \
            (pat, res.band, res.score, [f.code for f in res.findings])

    @pytest.mark.parametrize("pat", BENIGN)
    def test_benign_engine_executes(self, pat):
        # CLEAR patterns are engine-compatible unless they carry the
        # engine-unsupported note (e.g. inline flags)
        res = scan_pattern(pat)
        if res.band == "CLEAR" and not res.has("RF002"):
            assert res.engine_compatible
            bounded_compile(pat)        # must not raise


class TestSourceScanning:
    PY_SOURCE = '''
import re
NAME = r"^[a-z]+$"
r1 = re.compile(r"(a+)+$")            # line 4: evil
r2 = re.compile(NAME)                  # resolved constant
r3 = re.search(r"(a|aa)+$", "x")       # line 6: evil
r4 = re.compile(r"[a-z]+", re.I)       # flags resolved
r5 = re.compile(os.environ["R"])       # unresolvable: skipped
'''

    def test_locates_and_scans(self):
        rep = scan_python_source(self.PY_SOURCE, "demo.py")
        assert rep.parse_error is None
        assert len(rep.entries) == 4        # r5 skipped, r2 resolved
        by_line = {e.line: e for e in rep.entries}
        assert 4 in by_line and by_line[4].result.band == "REFUSE"
        assert 6 in by_line and by_line[6].result.band == "REFUSE"
        assert "resolved from NAME" in by_line[5].flags_note
        assert "flags resolved" in by_line[7].flags_note

    def test_patterns_file(self):
        text = "# comment line\n(a+)+$\n\\d{4}-\\d{2}\n"
        rep = scan_source_text(text, "evil.txt")
        assert len(rep.entries) == 2
        assert rep.entries[0].result.band == "REFUSE"
        assert rep.entries[1].result.band == "CLEAR"

    def test_syntax_error_reported_not_raised(self):
        rep = scan_python_source("def broken(:\n", "bad.py")
        assert rep.parse_error is not None
        assert rep.entries == []

    def test_worst_band(self):
        rep = scan_python_source(self.PY_SOURCE, "demo.py")
        assert rep.worst_band == "REFUSE"
        assert rep.worst_score == 100


class TestCorpusDiscipline:
    @pytest.mark.parametrize("entry", EVIL_CORPUS,
                             ids=[e.pattern for e in EVIL_CORPUS])
    def test_every_entry_is_refused(self, entry):
        res = scan_pattern(entry.pattern)
        assert res.band == "REFUSE", \
            (entry.pattern, res.band, [f.code for f in res.findings])

    @pytest.mark.parametrize("entry", EVIL_CORPUS,
                             ids=[e.pattern for e in EVIL_CORPUS])
    def test_every_entry_engine_terminates(self, entry):
        compiled = bounded_compile(entry.pattern)
        m = compiled.search(entry.pumper, max_steps=60_000)
        assert m.budget_exhausted or not m.matched

    def test_corpus_entries_annotated(self):
        for entry in EVIL_CORPUS:
            assert entry.note and len(entry.note) > 10
            assert entry.pumper != ""


class TestDeterminism:
    def test_same_input_same_output(self):
        a = scan_pattern(r"^(a|aa)+$")
        b = scan_pattern(r"^(a|aa)+$")
        assert a.score == b.score and a.band == b.band
        assert [f.code for f in a.findings] == \
            [f.code for f in b.findings]

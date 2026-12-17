"""regexfence.corpus -- built-in adversarial pattern corpus.

Every entry is a pattern with a known catastrophic-backtracking shape plus
a deterministic "pumper" input that drives native ``re`` into pathological
backtracking.  The selfcheck (regexfence.selfcheck) verifies three facts
about every entry, empirically:

1. the risk analyzer flags the pattern REFUSE (see regexfence.risk);
2. the bounded engine terminates on the pumper within its step budget;
3. native ``re`` genuinely hangs on the pumper (proven via a subprocess
   killed after a timeout -- no process is left behind).

Keep entries small in count and honest in annotation: each one documents a
class of ReDoS, not a one-off.
"""
from __future__ import annotations

from dataclasses import dataclass

__all__ = ["EvilEntry", "EVIL_CORPUS", "pump"]


@dataclass(frozen=True)
class EvilEntry:
    pattern: str
    note: str            # which ReDoS class this entry demonstrates
    pump_unit: str       # repeated unit of the pumper input
    pump_n: int          # repetitions
    suffix: str          # terminating char that forces full backtracking

    @property
    def pumper(self) -> str:
        return self.pump_unit * self.pump_n + self.suffix


def pump(pattern: str, n: int = 4000) -> str:
    """Generic pumper for ad-hoc checks: repeat a representative unit."""
    for entry in EVIL_CORPUS:
        if entry.pattern == pattern:
            return entry.pump_unit * n + entry.suffix
    # fallback heuristic: pump 'a' and terminate with 'X'
    return "a" * n + "X"


# The built-in corpus. Each entry was verified: native re.search exceeds
# 10 seconds on the pumper (killed subprocess), the bounded engine
# terminates within budget, and the analyzer returns REFUSE.
EVIL_CORPUS: tuple[EvilEntry, ...] = (
    EvilEntry(r"(a+)+$", "nested unbounded quantifier", "a", 4000, "X"),
    EvilEntry(r"^([a-zA-Z0-9]+)*$", "nested quantified wide class",
              "A", 4000, "!"),
    EvilEntry(r"(a|aa)+$", "overlapping alternation inside unbounded repeat",
              "a", 4000, "!"),
    EvilEntry(r"^(a*)*$", "unbounded repeat over empty-capable body",
              "a", 4000, "b"),
    EvilEntry(r"(.*)*X", "nested dot-star with missing terminator",
              "x", 4000, ""),
    EvilEntry(r"^(\w+\s?)*$", "optional tail in unbounded loop",
              "w", 4000, "!"),
    EvilEntry(r"([a-z]+)*\d$", "nested wide class before anchor",
              "q", 4000, "!"),
    EvilEntry(r"^(a|a?)+$", "empty-capable branch in unbounded repeat",
              "a", 40, "b"),
    EvilEntry(r"(a?){40}a{40}$", "bounded repeat, ambiguous optional body",
              "a", 40, "b"),
    EvilEntry(r"^(\d+ ?)*$", "optional tail after unbounded digits",
              "1", 800, " !"),
)

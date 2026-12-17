<p align="center">
  <img src="assets/banner.png" alt="Regex Fence" width="880">
</p>

# Regex Fence

**Untrusted regex can hang a process. The fence makes matching bounded.**

A zero-dependency toolkit that puts a fence around regular-expression
execution: it statically audits patterns for catastrophic-backtracking
(ReDoS) risk, ships a bounded regex engine that **terminates on any
pattern/input pair** — whatever the pattern looks like — and wraps native
`re` calls in a deadline guard for the constructs the bounded subset does
not cover.

[![CI](https://github.com/sg9215/regexfence/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/regexfence/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success)](#security-model)
[![Tests](https://img.shields.io/badge/tests-376-brightgreen)](tests/)

## The problem

Python's `re` engine backtracks without any timeout. One untrusted or
auto-generated pattern — `(a+)+$` against a 4,000-character input — freezes
the process for effectively forever. This is not exotic: ReDoS is a
recurring CVE class in web frameworks, log parsers and validators, and AI
agents now generate regexes constantly and run them against untrusted
strings. Existing tooling either detects the risk (regexploit-style
research tools), swaps the engine (google-re2, a native dependency), or
does nothing. Nothing in the pure-Python space combines **audit + enforce
+ gate**.

## Three layers of fence

**1. Audit** — `scan_pattern` parses the pattern (never executes it) and
returns a 0–100 risk score, a verdict band (CLEAR / WATCH / HIGH / REFUSE),
and finding codes with evidence and fix suggestions:

```python
from regexfence import scan_pattern

res = scan_pattern(r"(a+)+$")
res.band            # 'REFUSE'
res.score           # 100
res.findings        # RF101 nested-unbounded-quantifier (+80), ...
```

**2. Bound** — a bounded backtracking engine with a hard step budget:

```python
from regexfence import bounded_search

m = bounded_search(r"(a+)+$", "a" * 4000 + "X")
m.budget_exhausted  # True -- it refused to decide rather than hang
m.steps             # 200000 (the cap), in ~0.03 s wall time
```

The engine interprets the pattern AST with an explicit control stack and
full state snapshots at every choice point, so it is correct by
construction and cannot overflow the Python call stack. On non-pathological
patterns its verdicts (spans *and* group captures) match native `re` —
pinned by differential tests and a seeded comparison battery.

**3. Guard** — for constructs outside the bounded subset (lookarounds,
backreferences, inline flags, possessive quantifiers), run native `re`
under a deadline:

```python
from regexfence import guarded_search

res = guarded_search(r"(a|aa)+$", "a" * 4000 + "!", deadline_s=0.5)
res.exceeded        # True (SIGALRM raised inside the hung re call)
```

## CLI

```text
$ regexfence scan src/validators.py            # CI gate for regex literals
$ regexfence scan patterns.txt --json          # machine-readable report
$ regexfence match --pattern '(a+)+$' --input-file request.txt
VERDICT: BUDGET-EXHAUSTED after 200000 steps (the engine refused to decide rather than hang)
$ regexfence match --pattern '(a+)+$' --input-file request.txt --engine guard --deadline 0.5
VERDICT: TIMEOUT (deadline 0.50s, mechanism sigalrm, elapsed 500ms)
$ regexfence selfcheck                         # verify every claim empirically
$ regexfence demo --out examples
```

`scan` extracts regex literals from Python sources via the AST (`re.compile`
calls, f-strings without placeholders, module-level pattern constants) or
from one-pattern-per-line lists, and exits 1 when any pattern scores over
the gate threshold — a drop-in CI job.

## What makes it different

- **Bounded execution, not just detection.** The engine answers "does this
  match?" in bounded time on any input, evil or benign.
- **Honest budget semantics.** When the budget is exhausted the engine says
  `budget_exhausted=True` — it never fakes a non-match, and the steps
  reported never exceed the budget.
- **Self-verifying.** `selfcheck` proves the evil corpus is actually evil
  (subprocess isolation: native `re` is killed after a timeout), proves the
  bounded engine terminates on every pumper, and re-runs a seeded
  differential battery against `re` — every claim in this README is checked
  by the tool itself.
- **Zero dependencies.** Pure standard library; patterns and inputs are
  pure data (no eval, no exec, no network).

## Architecture

```text
regexfence/
  parser.py     strict syntax parser mirroring re.compile acceptance
                (including the quirks: []], a{}, a{,}, (?#...) comment
                binding, octal vs backref disambiguation, in-order
                backreference validation), position-accurate errors
  engine.py     bounded backtracking matcher: explicit control stack,
                choice-point snapshots, hard step budget, re-compatible
                semantics (greedy/lazy, zero-width break, $-before-newline)
  risk.py       static analyzer: 10 finding codes, 0-100 score, verdict
                bands; AST-based regex extraction from Python sources
  guard.py      deadline wrapper for native re (SIGALRM on POSIX main
                thread, best-effort thread fallback elsewhere)
  corpus.py     built-in evil-pattern corpus with deterministic pumpers
  selfcheck.py  the project verifying its own claims
  report.py     human and JSON rendering
  cli.py        scan / match / selfcheck / demo
```

Details on the engine's guarantees and their limits:
[references/engine-guarantees.md](references/engine-guarantees.md).
Finding-code reference: [references/finding-codes.md](references/finding-codes.md).

## Installation

```bash
git clone https://github.com/sg9215/regexfence.git
cd regexfence
python3 -m pip install .          # zero runtime dependencies
# dev: python3 -m pip install -r requirements-dev.txt
```

## Usage examples

Scan a codebase in CI:

```yaml
- run: regexfence scan src/ --fail-over 49
```

Fence a single untrusted pattern at runtime:

```python
from regexfence import bounded_search, PatternError, UnsupportedPatternError

try:
    m = bounded_search(user_pattern, user_input, max_steps=100_000)
except (PatternError, UnsupportedPatternError):
    m = None                        # invalid or outside the bounded subset
if m is not None and m.budget_exhausted:
    raise RuntimeError("pattern is too expensive to evaluate")
```

## Security model

- **No code execution.** Patterns, scanned sources and inputs are parsed as
  data. `eval`, `exec`, `pickle` and `shell=True` are absent from the
  package (asserted by a test that greps the shipped code).
- **No network.** Core operations and the selfcheck run with `socket`
  disabled (asserted by tests).
- **No arbitrary filesystem access.** The CLI reads only the files you
  point it at, refuses anything over 2 MB, and writes only where you ask
  (`--out`).
- **Resource caps everywhere:** pattern length 10,000, AST depth 100,
  input files 2 MB, step budget 200,000 by default, scan targets 2 MB.
- **Honest failure modes:** budget exhaustion and guard timeouts are
  reported as such — never silently treated as non-matches.

Known limitations are documented, not hidden:
[references/engine-guarantees.md](references/engine-guarantees.md) covers
the bounded subset, the thread-guard GIL caveat, and the scanner's
conservative bias (it prefers flagging a possible ReDoS over missing one).

## Testing

```bash
python3 -m pytest                 # 376 tests
python3 -m regexfence selfcheck   # 34 self-verification checks
python3 -m regexfence demo        # generates examples/demo-output.txt
```

The suite includes differential tests against `re`, adversarial pumping on
the evil corpus, hostile-input tests (null bytes, 1.5 MB inputs, deeply
nested patterns), offline assertions, and CLI exit-code contracts.

## Known limitations

- The bounded engine executes a deliberate subset (no lookarounds,
  backreferences, inline flags, possessive quantifiers, atomic groups);
  those patterns are detected and routed to the guard instead of silently
  mis-executing.
- The thread fallback of the deadline guard is best-effort: a GIL-bound C
  loop can delay the join (documented in `guard.py`; the SIGALRM path is
  precise on POSIX main threads).
- The risk scanner is intentionally conservative — a nested unbounded
  quantifier is flagged critical even if a specific instance might behave.
- Step budgets make worst-case latency predictable, not zero: an exhausted
  budget still costs the budgeted work (≈0.1–1 s at default settings).
- Caps are deliberate divergences from `re`: patterns over 10,000 chars
  and AST nesting over 100 deep are rejected (both documented in the
  parser and in `references/engine-guarantees.md`).
- On Python ≥ 3.11 quantified anchors (`^*`, `$+`) are rejected like that
  version's `re`; on 3.10 `re` accepts them and so does the parser
  (version-gated, tested).

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Issues and PRs welcome. Please include a failing case (pattern + input)
for engine changes — the differential battery is the arbiter of
correctness, and any new finding code must ship with a corpus entry the
selfcheck can prove evil. See [CONTRIBUTING.md](CONTRIBUTING.md).

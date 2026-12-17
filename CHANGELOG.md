# Changelog

All notable changes to regexfence are documented here. The format follows
Keep a Changelog; versioning is semver.

## [1.0.0] - 2026-12-17

Initial public release.

### Added

- `regexfence.parser` — strict regex syntax parser mirroring
  `re.compile` acceptance, including the documented quirks (`[]]`,
  `[]a]`, `a{}` as literal, `a{,}` as `{0,∞}`, three-digit octal escapes
  vs 1-2 digit group references, `(?#...)` comment-transparent quantifier
  binding, in-order backreference validation against closed groups),
  position-accurate `PatternError`s, and structural parsing of
  engine-unsupported constructs so the analyzer can still audit them.
- `regexfence.engine` — bounded backtracking matcher: explicit control
  stack, immutable frames, full state snapshots at choice points, hard
  step budget (default 200,000), CPython-compatible semantics (greedy and
  lazy quantifiers, zero-width-repeat break rule, `$` before a trailing
  newline, `\b`/`\B` boundaries including the empty-string case, `re`
  alternation order), leftmost scan with a conservative lead-character
  skip filter that honors the budget, `search`/`match`/`fullmatch`,
  group-span capture, `budget_exhausted` honesty flag.
- `regexfence.risk` — static ReDoS analyzer: 10 finding codes
  (RF001–RF109), 0–100 score, CLEAR/WATCH/HIGH/REFUSE bands, fix
  suggestions; AST-based extraction of regex literals from Python sources
  (re.compile/search/match/fullmatch/findall/finditer/sub/subn/split,
  f-strings without placeholders, module-level pattern constants) and
  one-pattern-per-line lists.
- `regexfence.guard` — deadline-bounded native `re` execution:
  SIGALRM mechanism on POSIX main threads (precise; verified to interrupt
  hung `re.search`), documented best-effort thread fallback elsewhere,
  handler/timer restoration guarantees, exception envelope.
- `regexfence.corpus` — 10-entry evil-pattern corpus with deterministic
  pumpers; every entry verified to hang native `re` (subprocess kill),
  terminate in the bounded engine, and be flagged REFUSE.
- `regexfence.selfcheck` — 34 self-verification checks: corpus discipline,
  seeded differential battery vs `re`, parser acceptance agreement, guard
  effectiveness.
- CLI: `scan` (CI gate with `--fail-over`, JSON reports, multi-target
  arrays), `match` (bounded/guard engines, budgets, deadlines),
  `selfcheck`, `demo`.
- Security tests: no network (socket-blocked runs), no eval/exec/pickle/
  shell=True in the package, scanned sources never executed, resource caps
  (pattern 10k, AST depth 100, files 2 MB), hostile-input battery.
- GitHub Actions CI: pytest + selfcheck + demo on Python 3.10–3.13.

### Review hardening (independent audit, same release)

- Possessive quantifiers (`a*+`) are refused by the bounded engine and
  flagged RF002 by the analyzer — previously they would have mis-executed
  as greedy with wrong verdicts.
- Quantified anchors (`^*`, `$+`, `\b{2}`) and leading quantifier braces
  (`{2}`) are rejected exactly like `re` (verified on 3.10 and 3.12).
- Class escapes completed: `[\x41-\x5A]`, `[\uXXXX]`, `[\UXXXXXXXX]`,
  `[\N{...}]`, `[\b]` (backspace), octal inside classes.
- Backreferences validate in-order against closed groups (`\1(a)`,
  `(a\1)`, `(?P<x>a(?P=x))` rejected exactly like `re`).
- `\b`/`\B` no longer match in the empty string (matches `re` 3.12).
- The lead-skip scan honors the step budget (steps ≤ max_steps holds
  unconditionally).
- Comment-transparent quantifier binding: `a(?#c)*` == `a*` exactly.
- Possessive/atomic *syntax* is gated to Python >= 3.11 (3.10's `re`
  predates it); on 3.10 the parser rejects it like that interpreter. The
  engine documents (and skips) CPython 3.10's buggy capture for
  `(a|ab)+?c`-shaped lazy alternations, implementing the fixed 3.11+
  semantics.
- Guard envelopes unexpected exceptions; multi-target `--json` emits one
  array; analyzer first-char descriptors look past zero-width anchors.

### Verified numbers at release

- 376 tests, all passing (≈100 s wall on the reference machine).
- 34 selfcheck checks, all passing.
- ~4,300 differential comparisons across the development batteries and an
  independent adversarial review (≈2,500 probes), 0 mismatches on the
  supported subset after hardening.
- 10 evil-corpus entries: analyzer REFUSE + bounded termination + native
  hang, each proven empirically.
- Runtime dependencies: 0.

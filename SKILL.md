---
name: regexfence
description: Audit, bound and fence regular expressions against catastrophic backtracking (ReDoS). Use when a regex is applied to untrusted or machine-generated input, when a pattern must be checked for nested-quantifier risk before shipping, when a match must be guaranteed to terminate, or when wrapping native re calls in a deadline. Provides static risk scoring with finding codes, a bounded regex engine with a hard step budget, a deadline guard for native re, and a CLI gate for CI.
---

# Regex Fence

Untrusted regex can hang a process. This skill puts a fence around it:
audit the pattern, bound the execution, guard what cannot be bounded.

## When to use

- A pattern from a user, a config file, an LLM, or the internet will run
  against input you do not control.
- CI should fail when someone adds `(a+)+$`-shaped patterns to the codebase.
- A match on a hot path must be guaranteed to terminate.
- A pattern uses lookarounds/backreferences/possessive quantifiers
  (outside the bounded subset) but still needs a deadline.

## Quick commands

```bash
# audit a pattern (static, never executes it)
python3 -m regexfence match --pattern '(a+)+$' --input-file input.txt

# scan a source file for regex literals and gate them (exit 1 on risk)
python3 -m regexfence scan src/validators.py --fail-over 49

# verify every claim the project makes (corpus, differential, guard)
python3 -m regexfence selfcheck
```

## Decision order (follow exactly)

1. **Audit first**: `scan_pattern(pattern)` → band + score + findings.
   - REFUSE → do not run it against untrusted input; rewrite the pattern
     using the finding's `suggestion` field.
   - CLEAR/WATCH → go to step 2 if the input is untrusted.
2. **Bound**: if `result.engine_compatible` is true, execute with
   `bounded_search(pattern, text, max_steps=...)`. Treat
   `budget_exhausted=True` as "too expensive", never as "no match".
3. **Guard**: if the pattern is not engine-compatible (check
   `result.findings` for RF002), execute with
   `guarded_search(pattern, text, deadline_s=...)`. On POSIX main threads
   the deadline is precise; in worker threads it is best-effort — prefer
   subprocess isolation for hard guarantees.
4. **Gate**: in CI, run `regexfence scan <targets> --fail-over 49` (any
   HIGH or REFUSE finding fails the build).

## Interpretation of finding codes

| Band | Meaning | Action |
|------|---------|--------|
| CLEAR (< 25) | no recognizable ReDoS shape | safe to bound-execute |
| WATCH (25–49) | mild ambiguity or bounded nesting | review; bound anyway |
| HIGH (50–74) | real ambiguity, bounded-but-large pumping | rewrite or isolate |
| REFUSE (≥ 75) | catastrophic shape / evil-corpus match | do not ship against untrusted input |

Full table with weights and suggestions:
`references/finding-codes.md`. Engine guarantees and limits:
`references/engine-guarantees.md`.

## Hard rules

- Never treat `budget_exhausted` or a guard timeout as a non-match: they
  mean "unknown outcome, bounded cost".
- Never `eval`/`exec` a pattern — patterns are data (this skill never does).
- The bounded engine rejects lookarounds, backreferences, inline flags and
  possessive quantifiers at compile time with `UnsupportedPatternError`;
  route those to the guard.
- Scan targets are capped at 2 MB and patterns at 10,000 chars; caps are
  security features, not bugs.

## Notes for agents

- All entry points are importable: `regexfence.scan_pattern`,
  `regexfence.bounded_search`, `regexfence.guarded_search`,
  `regexfence.run_selfcheck`.
- Zero dependencies; Python 3.10+; MIT.
- The selfcheck exits non-zero if any claim fails — run it after any local
  modification.

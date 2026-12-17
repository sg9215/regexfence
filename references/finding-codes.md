# Finding codes

Every finding carries a code, a severity, a human explanation, an evidence
snippet, a fix suggestion, and a weight. The score is
`min(100, sum(weights))`; the band is CLEAR < 25 ≤ WATCH < 50 ≤ HIGH < 75 ≤
REFUSE. An invalid pattern (RF001) is always REFUSE.

| Code | Title | Severity | Weight | Trigger shape |
|------|-------|----------|--------|---------------|
| RF001 | invalid-pattern | error | REFUSE outright | syntax `re.compile` rejects |
| RF002 | engine-unsupported | info | +2 | lookaround / backreference / inline flags / possessive quantifier / atomic group present; the bounded engine refuses these (a possessive quantifier mis-executed as greedy would produce wrong verdicts) — route to the guard |
| RF101 | nested-unbounded-quantifier | critical | +80 | unbounded repeat whose body is (or directly wraps) another unbounded repeat, e.g. `(a+)+` |
| RF102 | nested-bounded-quantifier | medium | +8 | nested quantifier with small bounded expansion |
| RF103 | ambiguous-alternation-in-repeat | critical | +80 (low: +6) | alternation with overlapping/empty-capable branches inside an unbounded repeat, e.g. `(a|aa)+` |
| RF104 | prefix-shadowed-branch | medium | +10 | one branch is a strict prefix of another, e.g. `(ab|a)` |
| RF105 | optional-tail-in-unbounded-loop | critical | +75 (high variant: +20) | unbounded repeat whose body ends in a min-0 element; critical when the body also has an unbounded consumer, e.g. `(\w+\s?)*` |
| RF106 | wide-unbounded-middle | low | +6 | wide unbounded match (`.*`, `\w*`) followed by required parts |
| RF108 | evil-corpus-match | critical | +80 | pattern identical (string equality) to a built-in evil-corpus entry |
| RF109 | huge-bounded-pumping | critical | +75 (medium: +10) | bounded repeat (≥ 20 iterations) with ambiguous body, e.g. `(a?){40}a{40}$` |

## Interpretation guidance

- REFUSE means "do not ship this against untrusted input without a rewrite
  or bounded execution". It is a risk verdict, not a proof of doom.
- WATCH on a hot path with attacker-controlled input deserves a second
  look; the same pattern on a 12-character internal config key does not.
- RF002 is informational: the pattern may be perfectly safe, but the
  bounded engine cannot vouch for it — use the guard.

## Design bias

The analyzer is deliberately conservative. Proving a pattern safe requires
the full worst-case analysis this tool replaces with bounded execution;
when in doubt it flags. If a rule produces a false positive for your case,
the correct remedy is the bounded engine (which cannot hang regardless),
not weakening the rule.

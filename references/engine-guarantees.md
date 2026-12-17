# Engine guarantees (and their honest limits)

## What the bounded engine guarantees

1. **Termination.** Every `search`/`match`/`fullmatch` call terminates
   after at most `max_steps` machine steps (default 200,000). There is no
   input, pattern, or interleaving that makes it run longer; when the cap
   is reached the result carries `budget_exhausted=True` and
   `matched=False` — an honest "no decision", never a silent non-match.
   The budget holds unconditionally: every loop in the driver, including
   the lead-character skip filter, is checked against it (steps ≤
   max_steps always).
2. **No stack overflow.** The matcher interprets the pattern AST with an
   explicit control stack of immutable frames. Nesting lives on the heap
   (frames are pushed and replaced, never deepened on the Python call
   stack). Patterns beyond the AST depth cap of 100 are rejected at
   compile time with `PatternError("pattern nesting too deep")`.
3. **Bounded memory.** The control stack is O(pattern nesting); the choice
   stack holds full state snapshots whose total size is bounded by the
   step budget. Default-budget worst cases run in well under a second.
4. **Semantics equal to `re` on the supported subset.** Leftmost search,
   greedy/lazy quantifiers, CPython's zero-width-repeat break rule (retry
   unconditionally while below the minimum; otherwise stop after an empty
   iteration), `$` matching before a trailing newline, `\b`/`\B` word
   boundaries with `\w` = `isalnum() or '_'` (matching CPython's
   `SRE_UNI_IS_WORD`), no `\b`/`\B` match in the empty string (matches
   `re` 3.12), alternation order, and capture spans are pinned by
   differential tests plus a seeded comparison battery.

## The supported subset

Literals, `.`, character classes with ranges/negation/shorthand/hex/
unicode/named escapes, anchors (`^`, `$`, `\A`, `\Z`, `\b`, `\B`), groups
(capturing, non-capturing, named), alternation, quantifiers (`*`, `+`,
`?`, `{m}`, `{m,}`, `{m,n}`, lazy variants), inline comments (`(?#...)`,
with re's quantifier-binding behavior), and `re.DOTALL` via the `flags`
argument.

Rejected at compile time with `UnsupportedPatternError`: lookaheads and
lookbehinds, backreferences (`\1`, `\g<n>`, `(?P=n)`), inline flags
(`(?i)`, ...), possessive quantifiers (`*+`) — running them as greedy
would silently produce wrong verdicts — atomic (`(?>...)`) groups, and
all flags other than `re.DOTALL`.  On Python 3.10 the possessive/atomic
*syntax* itself is rejected (that interpreter's `re` predates it).

The engine implements the FIXED (Python >= 3.11) capture semantics; the
one known interpreter divergence is CPython 3.10's buggy capture for
`(a|ab)+?c`-shaped lazy alternations (a 3.10 bug, fixed in 3.11), which
the test suite documents and skips on 3.10. The parser still *parses* these
constructs structurally so the risk analyzer can audit patterns
containing them.

## Parser-level caps (documented divergences from `re`)

- Patterns longer than 10,000 characters are rejected.
- AST nesting deeper than 100 is rejected.
- Quantified anchors (`^*`, `$+`, `\b{2}`) are rejected on every
  supported Python version (verified on CPython 3.10 and 3.12).

## Known limits (read before relying on the engine)

- **Budget exhaustion is not a verdict.** `budget_exhausted=True` means
  "the pattern is too expensive to evaluate within the budget". The right
  response is to treat the input as suspicious, not to lower the budget
  until it returns False.
- **Lazy-repeat efficiency.** Lazy quantifiers park their continuation
  alternatives as snapshots; some pathological lazy shapes re-explore
  body alternatives on backtrack, consuming budget without changing the
  outcome. Termination and correctness are unaffected; worst-case steps
  are wasted work. (The differential battery covers these shapes.)
- **Empty-match capture edge.** A zero-width iteration of a group is
  allowed exactly once per position (CPython's rule); captures therefore
  mirror `re`'s, but exotic lazy-plus-empty-body combinations beyond the
  corpus shapes have not been exhaustively explored.
- **The lead-skip filter** is conservative: it activates only when the
  root sequence starts with a mandatory single-character element. It can
  never skip a matchable position; patterns that can match empty at every
  position simply do not use it.

## Guard guarantees and limits

- **SIGALRM path** (POSIX, main thread): the deadline is precise; the
  timer and the previous handler are always restored, even when the
  deadline fires inside the hung `re` call. Verified on CPython
  3.10–3.13.
- **Thread fallback** (Windows, worker threads): BEST-EFFORT ONLY. A GIL-
  bound C loop can prevent the joining thread from regaining control on
  schedule; the deadline may effectively arrive when the native call
  finishes. The guard reports this honestly in `result.error` when it
  detects the overshoot. For hard guarantees: subprocess isolation (the
  selfcheck proves corpus hangs that way) or the bounded engine.

## Scanner honesty

The risk analyzer approximates first-character overlap over a fixed
representative alphabet plus symbolic literal checks. It is tuned to be
conservative: nested unbounded quantification and ambiguous alternation
inside unbounded loops are critical even when a specific instance might
behave, because the alternative is the exact bug class this project
exists to prevent. `RF108` uses exact string equality against the corpus —
a one-character change to an evil pattern still gets audited by the
structural rules (RF101/RF103/RF105), which is the point.

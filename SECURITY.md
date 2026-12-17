# Security Policy

## Scope

regexfence treats regular expressions, scanned source files, and match
inputs as **untrusted data**. Its own threat model:

- A hostile pattern must never hang the tool, corrupt state, or escape the
  resource caps.
- A hostile scanned file must never be executed (it is only parsed with
  Python's `ast` module).
- The tool must never open a network connection or touch files outside the
  paths the user explicitly named.

## What the project guarantees (and how it is tested)

| Guarantee | Enforced by | Tested by |
|-----------|-------------|-----------|
| Bounded execution | step budget in `engine.py` (honored by every loop, including the lead-skip scan) | corpus + budget + scan-contract tests |
| No stack overflow | iterative VM, heap-allocated depth | deep-nesting tests |
| No code execution of scanned files | AST parse only | "sneaky.py" test |
| No eval/exec/pickle/shell=True | not used anywhere | package grep test |
| No network access | no networking code | socket-blocked run tests |
| Input caps | 2 MB files, 10k patterns, 200k steps | cap tests |
| No secret leakage | no secrets handled at all | n/a (nothing to leak) |

## Known limitations (honest)

- The **thread fallback** of the deadline guard cannot reliably fire while
  a GIL-bound C loop runs; the result may arrive only when the native call
  finishes. Prefer the SIGALRM path (POSIX main thread), the bounded
  engine, or subprocess isolation.
- The risk scanner is **conservative by design**: it prefers false
  positives (flagging a possible ReDoS) over false negatives.
- A malicious pattern can still waste exactly the budgeted steps
  (≈0.1–1 s at default settings) per match call.
- Parser-level caps (patterns > 10,000 chars, AST depth > 100) reject
  inputs `re` would accept; they are deliberate, documented limits.

## Reporting a vulnerability

Open a GitHub issue with the label `security` including: the pattern and
input (or scanned file) that triggers the problem, expected vs actual
behavior, and — for hangs — the wall-clock time. Please do not include
credentials in reproductions. Fixes for budget escapes or execution-of-
scanned-content bugs are treated as high severity and prioritized.

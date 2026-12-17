# Contributing to Regex Fence

Thank you for considering a contribution. The project optimizes for
correctness first, bounded behavior second, features third.

## Ground rules

1. **The differential battery is the arbiter.** Any change to
   `parser.py` or `engine.py` must keep the differential tests green:
   engine verdicts (spans and group captures) must equal native `re` on
   the supported subset. If you change semantics intentionally, the
   battery and the affected tests must be updated in the same commit —
   never deleted or weakened to make a run pass.
2. **Every claim must be self-verified.** New guarantees belong in
   `selfcheck.py`; a feature the selfcheck cannot prove should not ship.
3. **New finding codes need corpus proof.** A new analyzer rule (RF1xx)
   must ship with at least one evil-corpus entry that the selfcheck can
   prove is (a) flagged REFUSE, (b) terminated by the bounded engine,
   (c) actually hangs native `re` at the pumper size. Rules without
   empirical backing will be rejected.
4. **Zero runtime dependencies.** Standard library only. Dev tooling
   (pytest) lives in `requirements-dev.txt`.
5. **Bounded everywhere.** Any new loop or recursive walk needs an
   explicit cap (steps, depth, bytes). The existing caps are documented in
   `references/engine-guarantees.md`; do not raise defaults silently.

## Development setup

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
python3 -m regexfence selfcheck
python3 -m regexfence demo --out examples
```

## Commit conventions

- `feat:` new capability, `fix:` bug fix, `test:` tests only,
  `docs:` documentation, `refactor:` no behavior change.
- One logical change per commit; the commit message states the behavior
  change, not just the file list.

## Reporting bugs

Include: the pattern, the input (or a generator for it), the command or
API call, expected vs actual behavior, and the `steps`/`budget_exhausted`
values from a bounded run. If native `re` also hangs on your case, say so
— it may belong in the evil corpus, which is the best kind of bug report.

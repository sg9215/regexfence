"""regexfence.cli -- command line interface.

Subcommands:
  scan       audit regexes in Python sources or pattern lists (CI gate)
  match      run one pattern against one input with a hard step budget
  selfcheck  verify the project's own claims (corpus, differential, guard)
  demo       generate a walkthrough report into a directory

Exit codes: 0 = clean / gate passed; 1 = gate failed / findings over
threshold / selfcheck failure; 2 = usage or runtime error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .engine import DEFAULT_MAX_STEPS
from .guard import guarded_search
from .parser import MAX_PATTERN_LENGTH
from .report import render_json, render_text
from .risk import MAX_SCAN_BYTES, scan_python_source, scan_source_text
from .selfcheck import run_selfcheck

__all__ = ["main"]

MAX_INPUT_BYTES = 2_000_000


def _read_capped(path: str, limit: int) -> str:
    size = os.path.getsize(path)
    if size > limit:
        print("error: %s is %d bytes; files over %d bytes are refused"
              % (path, size, limit), file=sys.stderr)
        raise SystemExit(2)
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        print("error: %s exceeds %d bytes" % (path, limit), file=sys.stderr)
        raise SystemExit(2)
    return data.decode("utf-8", errors="replace")


def cmd_scan(args) -> int:
    reports = []
    for target in args.targets:
        if not os.path.isfile(target):
            print("error: no such file: %s" % target, file=sys.stderr)
            return 2
        text = _read_capped(target, MAX_SCAN_BYTES)
        if target.endswith(".py"):
            report = scan_python_source(text, target=target)
        else:
            report = scan_source_text(text, target=target)
        reports.append(report)

    gate = args.fail_over
    failed = False
    if args.json:
        import json as _json
        docs = [_json.loads(render_json(r, gate_score=gate)) for r in reports]
        if len(docs) == 1:
            print(_json.dumps(docs[0], indent=2))
        else:
            print(_json.dumps(docs, indent=2))
    for report in reports:
        if not args.json:
            print(render_text(report))
        if report.parse_error or report.worst_score > gate:
            failed = True
    if not args.json and not failed:
        print("\ngate: PASS (fail-over %d)" % gate)
    elif not args.json:
        print("\ngate: FAIL (fail-over %d)" % gate)
    return 1 if failed else 0


def cmd_match(args) -> int:
    pattern = args.pattern
    if len(pattern) > MAX_PATTERN_LENGTH:
        print("error: pattern exceeds %d chars" % MAX_PATTERN_LENGTH,
              file=sys.stderr)
        return 2
    if args.input_file:
        text = _read_capped(args.input_file, MAX_INPUT_BYTES)
    elif args.input is not None:
        text = args.input
    else:
        text = sys.stdin.read(MAX_INPUT_BYTES + 1)
        if len(text) > MAX_INPUT_BYTES:
            print("error: stdin input exceeds %d characters"
                  % MAX_INPUT_BYTES, file=sys.stderr)
            return 2

    if args.engine == "guard":
        res = guarded_search(pattern, text, deadline_s=args.deadline)
        if res.error and not res.exceeded:
            print("error: %s" % res.error, file=sys.stderr)
            return 2
        if res.exceeded:
            print("VERDICT: TIMEOUT (deadline %.2fs, mechanism %s, "
                  "elapsed %.0fms)" % (args.deadline, res.mechanism,
                                       res.elapsed_ms))
        elif res.match:
            print("VERDICT: MATCH %r (native re under %s guard, "
                  "elapsed %.0fms)" % (res.match.span(), res.mechanism,
                                       res.elapsed_ms))
        else:
            print("VERDICT: NO-MATCH (native re under %s guard, "
                  "elapsed %.0fms)" % (res.mechanism, res.elapsed_ms))
        return 0

    # bounded engine
    from .engine import compile as bounded_compile
    from .parser import PatternError
    from .engine import UnsupportedPatternError
    try:
        compiled = bounded_compile(pattern)
    except UnsupportedPatternError as exc:
        print("error: %s; use --engine guard" % exc, file=sys.stderr)
        return 2
    except PatternError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    m = compiled.search(text, max_steps=args.budget)
    if m.budget_exhausted:
        print("VERDICT: BUDGET-EXHAUSTED after %d steps (the engine refused "
              "to decide rather than hang)" % m.steps)
        return 0
    if m.matched:
        sp = m.span(0)
        print("VERDICT: MATCH %r at steps=%d" % (sp, m.steps))
        groups = [m.groupstr(i + 1, text) for i in range(len(m._groups))]
        if any(g is not None for g in groups):
            print("groups: %s" % (tuple(groups),))
    else:
        print("VERDICT: NO-MATCH (steps=%d)" % m.steps)
    return 0


def cmd_selfcheck(args) -> int:
    rep = run_selfcheck(verbose=not args.json)
    if args.json:
        print(json.dumps({
            "ok": rep.failures == 0,
            "checks": len(rep.lines) - 1,
            "failures": rep.failures,
            "lines": rep.lines,
        }, indent=2))
    return 0 if rep.failures == 0 else 1


def cmd_demo(args) -> int:
    out_dir = args.out
    os.makedirs(out_dir, exist_ok=True)

    lines = ["regexfence demo -- what the fence catches", "=" * 52, ""]

    # 1. evil corpus scan
    from .risk import scan_pattern
    from .corpus import EVIL_CORPUS
    lines.append("1) Static audit of %d known-evil patterns:" % len(EVIL_CORPUS))
    bands = {}
    for entry in EVIL_CORPUS:
        res = scan_pattern(entry.pattern)
        bands[res.band] = bands.get(res.band, 0) + 1
        lines.append("   %-22r -> %s (score %3d, %s)" % (
            entry.pattern, res.band, res.score,
            ", ".join(f.code for f in res.findings) or "no findings"))
    lines.append("   verdict bands: %s" % bands)
    lines.append("")

    # 2. bounded engine on the worst pumper
    worst = EVIL_CORPUS[0]
    lines.append("2) Bounded engine vs %r on a %d-char pumper:"
                 % (worst.pattern, len(worst.pumper)))
    from .engine import compile as bounded_compile
    compiled = bounded_compile(worst.pattern)
    m = compiled.search(worst.pumper, max_steps=DEFAULT_MAX_STEPS)
    lines.append("   native re: hangs for years on this input")
    lines.append("   bounded engine: verdict=%s after %d steps "
                 "(budget=%d) -- terminated, no decision faked"
                 % ("BUDGET-EXHAUSTED" if m.budget_exhausted else
                    ("MATCH %r" % m.span(0) if m.matched else "NO-MATCH"),
                    m.steps, DEFAULT_MAX_STEPS))
    lines.append("")

    # 3. deadline guard
    lines.append("3) Deadline guard on the same evil pattern:")
    res = guarded_search(worst.pattern, worst.pumper, deadline_s=0.5)
    lines.append("   exceeded=%s via %s after %.0fms"
                 % (res.exceeded, res.mechanism, res.elapsed_ms))
    lines.append("")

    # 4. a benign pattern for contrast
    benign = r"\d{4}-\d{2}-\d{2}"
    lines.append("4) Contrast -- a benign pattern:")
    bres = scan_pattern(benign)
    lines.append("   %-22r -> %s (score %d, engine-compatible: %s)"
                 % (benign, bres.band, bres.score, bres.engine_compatible))

    report_text = "\n".join(lines) + "\n"
    out_path = os.path.join(out_dir, "demo-output.txt")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(report_text)
    print(report_text)
    print("written: %s" % out_path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="regexfence",
        description="Static ReDoS auditing, deadline-bounded matching, "
                    "and a bounded regex engine that cannot hang.")
    p.add_argument("--version", action="version",
                   version="regexfence " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="audit regexes in source files")
    sp.add_argument("targets", nargs="+",
                    help=".py sources or one-pattern-per-line lists")
    sp.add_argument("--json", action="store_true", help="JSON report")
    sp.add_argument("--fail-over", type=int, default=49, metavar="SCORE",
                    help="fail the gate when a pattern scores over this "
                         "(default 49: any HIGH or REFUSE fails)")
    sp.set_defaults(func=cmd_scan)

    mp = sub.add_parser("match", help="bounded match of one pattern")
    mp.add_argument("--pattern", required=True)
    src = mp.add_mutually_exclusive_group()
    src.add_argument("--input", help="input string")
    src.add_argument("--input-file", help="read input from a file")
    mp.add_argument("--budget", type=int, default=DEFAULT_MAX_STEPS,
                    help="engine step budget (default %d)"
                         % DEFAULT_MAX_STEPS)
    mp.add_argument("--engine", choices=("bounded", "guard"),
                    default="bounded")
    mp.add_argument("--deadline", type=float, default=1.0,
                    help="guard deadline seconds (guard engine only)")
    mp.set_defaults(func=cmd_match)

    cp = sub.add_parser("selfcheck", help="verify the project's claims")
    cp.add_argument("--json", action="store_true")
    cp.set_defaults(func=cmd_selfcheck)

    dp = sub.add_parser("demo", help="generate a walkthrough")
    dp.add_argument("--out", default="examples")
    dp.set_defaults(func=cmd_demo)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SystemExit as exc:
        return int(exc.code or 0) if isinstance(exc.code, int) else 2
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 2

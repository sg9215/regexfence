"""regexfence.report -- human and JSON rendering of scan results."""
from __future__ import annotations

import json

from .risk import BANDS, SourceReport
from . import __version__

__all__ = ["render_text", "render_json"]


def render_text(report: SourceReport) -> str:
    out = []
    title = "%s (%s)" % (report.target, report.kind)
    out.append("=" * min(len(title) + 4, 72))
    out.append(title)
    if report.parse_error:
        out.append("  PARSE ERROR: %s" % report.parse_error)
        out.append("  NOT SCANNED")
        return "\n".join(out)
    if not report.entries:
        out.append("  no regex literals found")
        return "\n".join(out)
    band_counts = {b: 0 for b in BANDS}
    for e in report.entries:
        band_counts[e.result.band] += 1
    out.append("  %d pattern(s): %s" % (
        len(report.entries),
        ", ".join("%s %d" % (b, band_counts[b]) for b in BANDS
                  if band_counts[b])))
    out.append("")
    for e in report.entries:
        r = e.result
        loc = "L%d:C%d" % (e.line, e.col)
        out.append("> %s | %s | %s (score %d)" % (
            e.result.band, loc, _short(r.pattern), r.score))
        if e.flags_note:
            out.append("    %s" % e.flags_note)
        if r.error:
            out.append("    error: %s" % r.error)
        for f in r.findings:
            out.append("    - %s [%s] %s" % (f.code, f.severity, f.message))
            if f.evidence and f.evidence != r.pattern:
                out.append("      evidence: %s" % f.evidence)
            if f.suggestion:
                out.append("      fix: %s" % f.suggestion)
        out.append("    engine-compatible: %s" % (
            "yes (bounded engine can execute it)" if r.engine_compatible
            else "no (use the deadline guard for native re)"))
    return "\n".join(out)


def render_json(report: SourceReport, gate_score: int | None = None) -> str:
    doc = {
        "tool": "regexfence",
        "version": __version__,
        "target": report.target,
        "kind": report.kind,
        "parse_error": report.parse_error,
        "summary": {
            "patterns": len(report.entries),
            "worst_score": report.worst_score,
            "worst_band": report.worst_band,
            "bands": {},
        },
        "patterns": [],
    }
    for e in report.entries:
        r = e.result
        doc["patterns"].append({
            "line": e.line,
            "col": e.col,
            "pattern": r.pattern,
            "flags_note": e.flags_note,
            "band": r.band,
            "score": r.score,
            "engine_compatible": r.engine_compatible,
            "error": r.error,
            "findings": [{
                "code": f.code,
                "title": f.title,
                "severity": f.severity,
                "message": f.message,
                "suggestion": f.suggestion,
                "evidence": f.evidence,
                "weight": f.weight,
            } for f in r.findings],
        })
    bands: dict[str, int] = {}
    for e in report.entries:
        bands[e.result.band] = bands.get(e.result.band, 0) + 1
    doc["summary"]["bands"] = bands
    if gate_score is not None:
        doc["gate"] = {
            "fail_over": gate_score,
            "worst_score": report.worst_score,
            "passed": report.worst_score <= gate_score
            and not report.parse_error,
        }
    return json.dumps(doc, indent=2)


def _short(text: str, limit: int = 72) -> str:
    if len(text) <= limit:
        return text
    return text[:limit - 3] + "..."

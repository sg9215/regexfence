"""regexfence.risk -- static ReDoS risk analysis with finding codes.

Analyzes a pattern's AST (never executes it) and returns a 0-100 risk
score, a verdict band, and human-readable findings with fix suggestions.
The analyzer is deliberately conservative: nested unbounded quantification
and ambiguous alternation inside unbounded loops are flagged critical even
when a specific instance might happen to behave, because proving safety
requires the very analysis this tool replaces with bounded execution.

Finding codes (see references/finding-codes.md for the full table):

  RF001 invalid-pattern            severity error     weight n/a (REFUSE)
  RF002 engine-unsupported         info               +2
  RF101 nested-unbounded-quant     critical           +80
  RF102 nested-bounded-quant       medium             +8
  RF103 ambiguous-alternation      critical in repeat +80 / low +6
  RF104 prefix-shadowed-branch     medium             +10
  RF105 optional-tail-loop         critical           +75 (high +20 variant)
  RF106 wide-unbounded-middle      low                +6
  RF108 evil-corpus-match          critical           +80
  RF109 huge-bounded-pumping       critical variant   +75 / medium +10

Bands: CLEAR < 25 <= WATCH < 50 <= HIGH < 75 <= REFUSE.
"""
from __future__ import annotations

from dataclasses import dataclass
import ast as _pyast

from .corpus import EVIL_CORPUS
from .parser import (
    Alt, Anchor, Class, Dot, EscapeClass, Group, Lit, PatternError, Repeat,
    Seq, Unsupported, parse, walk,
)

__all__ = [
    "Finding", "ScanResult", "PatternLocation", "SourceReport",
    "BANDS", "FINDING_CODES",
    "scan_pattern", "scan_source_text", "scan_python_source",
]

BANDS = ("CLEAR", "WATCH", "HIGH", "REFUSE")

FINDING_CODES = {
    "RF001": ("invalid-pattern", "error", None),
    "RF002": ("engine-unsupported", "info", 2),
    "RF101": ("nested-unbounded-quantifier", "critical", 80),
    "RF102": ("nested-bounded-quantifier", "medium", 8),
    "RF103": ("ambiguous-alternation-in-repeat", "critical", 80),
    "RF104": ("prefix-shadowed-branch", "medium", 10),
    "RF105": ("optional-tail-in-unbounded-loop", "critical", 75),
    "RF106": ("wide-unbounded-middle", "low", 6),
    "RF108": ("evil-corpus-match", "critical", 80),
    "RF109": ("huge-bounded-pumping", "critical", 75),
}


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    suggestion: str = ""
    evidence: str = ""
    weight: int = 0

    @property
    def severity(self) -> str:
        return FINDING_CODES[self.code][1]

    @property
    def title(self) -> str:
        return FINDING_CODES[self.code][0]


@dataclass
class ScanResult:
    pattern: str
    band: str
    score: int
    findings: list
    engine_compatible: bool
    error: str | None = None

    def has(self, code: str) -> bool:
        return any(f.code == code for f in self.findings)


@dataclass
class PatternLocation:
    line: int
    col: int
    pattern: str
    flags_note: str
    result: ScanResult


@dataclass
class SourceReport:
    target: str
    kind: str                      # "python" | "patterns"
    entries: list
    parse_error: str | None = None

    @property
    def worst_score(self) -> int:
        return max([e.result.score for e in self.entries], default=0)

    @property
    def worst_band(self) -> str:
        if not self.entries:
            return "CLEAR"
        order = {b: i for i, b in enumerate(BANDS)}
        return max((e.result.band for e in self.entries), key=lambda b: order[b])


# --------------------------------------------------------------------------
# first-character descriptors (approximate overlap analysis)
# --------------------------------------------------------------------------

def _first_descriptor(node):
    """Descriptor of what *node* can match first, or None if it can match
    the empty string without consuming."""
    if isinstance(node, Lit):
        return ("lit", node.chars[0]) if node.chars else None
    if isinstance(node, Dot):
        return ("any",)
    if isinstance(node, EscapeClass):
        return ("esc", node.kind)
    if isinstance(node, Class):
        return ("class", node)
    if isinstance(node, Anchor):
        return None                        # zero-width, look through
    if isinstance(node, Group):
        return _first_of_alt_like(node.child)
    if isinstance(node, Seq):
        for part in node.parts:
            d = _first_descriptor(part)
            if d == "":
                return ""               # empty-capable element reached
            if d is not None:
                return d                # consuming element found
            # None = zero-width (anchor): keep looking past it
        return None
    if isinstance(node, Alt):
        return _first_of_alt_like(node)
    if isinstance(node, Repeat):
        d = _first_descriptor(node.child)
        if d == "" or node.minimum == 0:
            return d if d == "" else ("opt", d)
        return d
    return ("other",)


def _first_of_alt_like(node):
    """Merge first descriptors of alternation branches / group children."""
    if isinstance(node, Alt):
        descs = [_first_descriptor(b) for b in node.branches]
    else:
        descs = [_first_descriptor(node)]
    if any(d == "" for d in descs):
        return ""
    if len(set(map(repr, descs))) == 1:
        return descs[0]
    return ("multi", tuple(d for d in descs if d is not None))


def _desc_chars_hit(desc, c) -> bool:
    """Can this descriptor match char *c*? (approximate, deterministic)"""
    if desc is None:
        return False
    kind = desc[0]
    if kind == "lit":
        return c == desc[1]
    if kind == "any":
        return True
    if kind == "esc":
        from .engine import _esc_class_match
        return _esc_class_match(desc[1], c)
    if kind == "class":
        from .engine import _class_match
        return _class_match(desc[1], c)
    if kind == "multi":
        return any(_desc_chars_hit(d, c) for d in desc[1])
    if kind == "opt":
        return _desc_chars_hit(desc[1], c)
    return True                             # unknown: assume overlap


def _descs_overlap(a, b) -> bool:
    if a is None or b is None:
        return False
    # probe a fixed sample of representative characters
    sample = ("a", "A", "0", "9", " ", "_", "-", ".", "x", "Z", "\n",
              "\t", "!", "/", ":", "\u00e9")
    hits = [c for c in sample if _desc_chars_hit(a, c) and _desc_chars_hit(b, c)]
    if hits:
        return True
    # symbolic quick checks for exact-literal pairs outside the sample
    if a[0] == "lit" and b[0] == "lit":
        return a[1] == b[1]
    return False


def _desc_empty_capable(node) -> bool:
    """Can *node* match the empty string?"""
    if isinstance(node, Lit):
        return node.chars == ""
    if isinstance(node, (Dot, Class, EscapeClass)):
        return False
    if isinstance(node, Anchor):
        return True                          # zero-width
    if isinstance(node, Group):
        return _desc_empty_capable(node.child)
    if isinstance(node, Seq):
        return all(_desc_empty_capable(p) for p in node.parts)
    if isinstance(node, Alt):
        return any(_desc_empty_capable(b) for b in node.branches)
    if isinstance(node, Repeat):
        return node.minimum == 0 or _desc_empty_capable(node.child)
    return False


# --------------------------------------------------------------------------
# the analyzer
# --------------------------------------------------------------------------

def scan_pattern(pattern: str) -> ScanResult:
    findings: list[Finding] = []
    engine_compatible = True

    if not isinstance(pattern, str):
        return ScanResult(str(pattern), "REFUSE", 100,
                          [Finding("RF001", "pattern is not a string")],
                          False, "non-string pattern")

    if pattern in {e.pattern for e in EVIL_CORPUS}:
        entry = next(e for e in EVIL_CORPUS if e.pattern == pattern)
        findings.append(Finding(
            "RF108",
            "matches the built-in evil corpus: %s" % entry.note,
            "replace with a linear-time construct or route matches through "
            "the bounded engine",
            evidence=pattern, weight=80))

    try:
        tree = parse(pattern)
    except PatternError as exc:
        findings.append(Finding(
            "RF001", "invalid regular expression: %s" % exc,
            "fix the syntax; invalid patterns fail at re.compile time",
            evidence="position %d" % exc.pos, weight=0))
        return ScanResult(pattern, "REFUSE", 100, findings, False,
                          error=str(exc))

    if any(isinstance(n, Unsupported) for n in walk(tree)):
        engine_compatible = False
        kinds = sorted({n.kind for n in walk(tree)
                        if isinstance(n, Unsupported)})
    else:
        kinds = []
    if any(isinstance(nd, Repeat) and nd.possessive for nd in walk(tree)):
        # possessive quantifiers would silently run as greedy in the
        # bounded engine -- same protection as lookarounds/backrefs
        engine_compatible = False
        kinds.append("possessive")
    if kinds:
        findings.append(Finding(
            "RF002",
            "construct outside the bounded subset: %s" % ", ".join(kinds),
            "the bounded engine cannot execute it; keep native re but run "
            "matches under a deadline (regexfence.guard)",
            evidence=", ".join(kinds), weight=2))

    _walk_risk(tree, findings, in_unbounded=False)

    score = min(100, sum(f.weight for f in findings))
    if any(f.code == "RF001" for f in findings):
        band = "REFUSE"
    elif score >= 75:
        band = "REFUSE"
    elif score >= 50:
        band = "HIGH"
    elif score >= 25:
        band = "WATCH"
    else:
        band = "CLEAR"
    # deterministic finding order
    findings.sort(key=lambda f: (f.code, f.message))
    return ScanResult(pattern, band, score, findings, engine_compatible)


def _unwraps_to_repeat(node):
    """True if *node* is (or directly unwraps to) a Repeat."""
    if isinstance(node, Repeat):
        return True
    if isinstance(node, Group):
        return _unwraps_to_repeat(node.child)
    if isinstance(node, Seq) and len(node.parts) == 1:
        return _unwraps_to_repeat(node.parts[0])
    return False


def _walk_risk(node, findings, in_unbounded: bool):
    """Collect findings from Repeat/Alt nodes, tracking nesting context."""
    if isinstance(node, Repeat):
        inner = _direct_repeat(node.child)
        unbounded = node.maximum is None
        if inner is not None:
            inner_unbounded = inner.maximum is None
            if unbounded and inner_unbounded and not inner.lazy:
                findings.append(Finding(
                    "RF101",
                    "nested unbounded quantifier: outer %s over inner %s"
                    % (_rep_str(node), _rep_str(inner)),
                    "bound the inner repeat, merge into one quantifier, or "
                    "execute under the bounded engine",
                    evidence=_rep_str(node), weight=80))
            elif unbounded and inner_unbounded:
                findings.append(Finding(
                    "RF101",
                    "nested unbounded quantifier (lazy): %s" % _rep_str(node),
                    "same catastrophic shape as greedy nesting",
                    evidence=_rep_str(node), weight=80))
            else:
                # bounded nesting: exponential only if the expansion is large
                expansion = _bounded_expansion(node)
                if expansion >= 20:
                    findings.append(Finding(
                        "RF109",
                        "bounded repeat with ambiguous body: expansion "
                        "~%d paths" % expansion,
                        "reduce the repetition count or de-duplicate the "
                        "body", evidence=_rep_str(node),
                        weight=75 if _ends_optional(node) else 10))
                else:
                    findings.append(Finding(
                        "RF102",
                        "nested quantifier with bounded expansion: %s"
                        % _rep_str(node),
                        "usually fine; verify the inner bound is intentional",
                        evidence=_rep_str(node), weight=8))
        alt = _direct_alt(node.child)
        if alt is not None and unbounded:
            if _branches_overlap(alt):
                findings.append(Finding(
                    "RF103",
                    "ambiguous alternation inside unbounded repeat: %s"
                    % _rep_str(node),
                    "make branches mutually exclusive or anchor each one; "
                    "ambiguity forces exponential re-splitting",
                    evidence=_rep_str(node), weight=80))
        if unbounded and _ends_optional(node.child):
            has_consumer = _has_unbounded_consumer(node.child)
            findings.append(Finding(
                "RF105",
                "optional tail inside unbounded repeat: %s" % _rep_str(node),
                "drop the optional tail or make it mandatory; pumping "
                "input forces exponential backtracking",
                evidence=_rep_str(node),
                weight=75 if has_consumer else 20))
        if not unbounded and node.maximum is not None and \
                node.maximum >= 20 and _body_ambiguous(node.child):
            findings.append(Finding(
                "RF109",
                "large bounded repeat over ambiguous body: %s" % _rep_str(node),
                "the ambiguity multiplies across %d iterations" % node.maximum,
                evidence=_rep_str(node),
                weight=75 if _ends_optional(node.child) else 10))
        _walk_risk(node.child, findings, in_unbounded or unbounded)
        return

    if isinstance(node, Alt):
        if _branches_overlap(node):
            findings.append(Finding(
                "RF103",
                "ambiguous alternation: %s" % _alt_str(node) if
                len(node.branches) <= 4 else "ambiguous alternation branches",
                "make branches mutually exclusive (order longest-first, or "
                "disjoint the first characters)",
                evidence=_alt_str(node),
                weight=6))
        if _prefix_shadowed(node):
            findings.append(Finding(
                "RF104",
                "a branch is a prefix of another: %s" % _alt_str(node),
                "order the longer branch first or make the shared prefix "
                "explicit", evidence=_alt_str(node), weight=10))
        for b in node.branches:
            _walk_risk(b, findings, in_unbounded)
        return

    if isinstance(node, Seq):
        for i, part in enumerate(node.parts):
            if isinstance(part, Repeat) and part.maximum is None and \
                    _looks_wide(part) and i + 1 < len(node.parts):
                findings.append(Finding(
                    "RF106",
                    "wide unbounded match in the middle: %s before more "
                    "required parts" % _rep_str(part),
                    "prefer narrow classes ([^x] or specific sets) over "
                    ".*/\\w* mid-pattern", evidence=_rep_str(part), weight=6))
            _walk_risk(part, findings, in_unbounded)
        return

    if isinstance(node, Group):
        _walk_risk(node.child, findings, in_unbounded)
    elif isinstance(node, Unsupported) and node.child is not None:
        _walk_risk(node.child, findings, in_unbounded)


def _direct_repeat(node):
    """The Repeat node if *node* directly wraps one (through groups/1-seqs)."""
    if isinstance(node, Repeat):
        return node
    if isinstance(node, Group):
        return _direct_repeat(node.child)
    if isinstance(node, Seq) and len(node.parts) == 1:
        return _direct_repeat(node.parts[0])
    return None


def _direct_alt(node):
    if isinstance(node, Alt):
        return node
    if isinstance(node, Group):
        return _direct_alt(node.child)
    if isinstance(node, Seq) and len(node.parts) == 1:
        return _direct_alt(node.parts[0])
    return None


def _branches_overlap(alt: Alt) -> bool:
    branches = alt.branches
    for i in range(len(branches)):
        for j in range(len(branches)):
            if i == j:
                continue
            di = _first_descriptor(branches[i])
            dj = _first_descriptor(branches[j])
            if di == "" and dj == "":
                return True                  # two empty-capable branches
            if di == "" and dj is not None:
                return True                  # empty branch overlaps all
            if di is not None and dj is not None and _descs_overlap(di, dj):
                return True
    return False


def _prefix_shadowed(alt: Alt) -> bool:
    branches = list(alt.branches)
    for i, a in enumerate(branches):
        for j, b in enumerate(branches):
            if i == j:
                continue
            da, db = _first_descriptor(a), _first_descriptor(b)
            if da is None or db is None:
                continue
            if _descs_overlap(da, db) and _is_shorter(a, b):
                return True
    return False


def _is_shorter(a, b) -> bool:
    try:
        return _min_width(a) < _min_width(b)
    except Exception:
        return False


def _min_width(node) -> int:
    if isinstance(node, Lit):
        return len(node.chars)
    if isinstance(node, (Dot, Class, EscapeClass)):
        return 1
    if isinstance(node, Anchor):
        return 0
    if isinstance(node, Group):
        return _min_width(node.child)
    if isinstance(node, Seq):
        return sum(_min_width(p) for p in node.parts)
    if isinstance(node, Alt):
        return min(_min_width(b) for b in node.branches)
    if isinstance(node, Repeat):
        return _min_width(node.child) * node.minimum
    return 1


def _ends_optional(node) -> bool:
    """Does the last mandatory-ish element of *node* have min == 0?"""
    if isinstance(node, Seq) and node.parts:
        last = node.parts[-1]
    else:
        last = node
    if isinstance(last, Repeat):
        return last.minimum == 0
    if isinstance(last, Group):
        return _ends_optional(last.child)
    return False


def _has_unbounded_consumer(node) -> bool:
    for sub in walk(node):
        if isinstance(sub, Repeat) and sub.maximum is None and sub is not node:
            return True
    return False


def _body_ambiguous(node) -> bool:
    return _direct_repeat(node) is not None or _direct_alt(node) is not None \
        or _ends_optional(node)


def _bounded_expansion(node: Repeat) -> int:
    """Rough path-count estimate for a bounded repeat with a repeat body."""
    inner = _direct_repeat(node.child)
    if inner is None:
        return 1
    outer_n = (node.maximum if node.maximum is not None else 0) - node.minimum
    inner_n = (inner.maximum if inner.maximum is not None else 0) - \
        inner.minimum
    if inner_n <= 0:
        inner_n = 1
    return max(1, outer_n) * max(1, inner_n)


def _looks_wide(rep: Repeat) -> bool:
    child = rep.child
    if isinstance(child, Dot):
        return True
    if isinstance(child, Class) and not child.negated and len(child.items) >= 4:
        return True
    if isinstance(child, EscapeClass) and child.kind in ("w", "d", "s"):
        return True
    if isinstance(child, Group):
        return _looks_wide(Group(None, None, child.child))
    return False


def _rep_str(rep: Repeat) -> str:
    from .parser import unparse
    try:
        return unparse(rep)
    except Exception:
        return "<repeat>"


def _alt_str(alt: Alt) -> str:
    from .parser import unparse
    try:
        body = "|".join(unparse(b) for b in alt.branches)
        return body if len(body) <= 60 else body[:57] + "..."
    except Exception:
        return "<alternation>"


# --------------------------------------------------------------------------
# source scanning (AST extraction -- never executes the scanned file)
# --------------------------------------------------------------------------

_RE_CALLS = {"compile", "match", "search", "fullmatch", "findall",
             "finditer", "sub", "subn", "split"}
_FLAG_NAMES = {"I": 2, "IGNORECASE": 2, "M": 8, "MULTILINE": 8,
               "S": 16, "DOTALL": 16, "X": 64, "VERBOSE": 64,
               "A": 256, "ASCII": 256, "U": 32, "UNICODE": 32}

MAX_SCAN_BYTES = 2_000_000


def scan_python_source(text: str, target: str = "<text>") -> SourceReport:
    """Extract regex literals from Python source via the AST and scan each.

    The source is parsed, never executed. Handles re.compile/match/search/
    fullmatch/findall/finditer/sub/subn/split calls whose pattern is a
    string literal, an f-string without placeholders, a concatenation of
    literals, or a module-level constant assignment.
    """
    entries: list[PatternLocation] = []
    parse_error = None
    try:
        tree = _pyast.parse(text)
    except SyntaxError as exc:
        return SourceReport(target, "python", [], parse_error=str(exc))

    aliases = {"re"}
    for node in _pyast.walk(tree):
        if isinstance(node, _pyast.Import):
            for a in node.names:
                if a.name == "re":
                    aliases.add(a.asname or "re")
        elif isinstance(node, _pyast.ImportFrom) and node.module == "re":
            for a in node.names:
                if a.name in ("compile", "match", "search", "fullmatch",
                              "findall", "finditer", "sub", "subn", "split"):
                    aliases.add(a.asname or a.name)

    # module-level string constants, for `PATTERN = r"..."` resolution
    constants: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, _pyast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, _pyast.Name):
                    val = _literal_str(node.value)
                    if val is not None:
                        constants[tgt.id] = val

    for node in _pyast.walk(tree):
        if not isinstance(node, _pyast.Call):
            continue
        fn = node.func
        if isinstance(fn, _pyast.Attribute) and \
                isinstance(fn.value, _pyast.Name) and \
                fn.value.id in aliases and fn.attr in _RE_CALLS:
            args = node.args
        elif isinstance(fn, _pyast.Name) and fn.id in aliases:
            args = node.args
        else:
            continue
        if not args:
            continue
        pattern = _literal_str(args[0])
        flags_note = ""
        if pattern is None and isinstance(args[0], _pyast.Name) and \
                args[0].id in constants:
            pattern = constants[args[0].id]
            flags_note = "resolved from %s" % args[0].id
        if pattern is None:
            continue
        if len(args) > 1:
            fl = _flags_value(args[1])
            flags_note = (flags_note + "; " if flags_note else "") + \
                ("flags resolved" if fl is not None else "flags unresolved")
        entries.append(PatternLocation(
            line=node.lineno, col=node.col_offset + 1, pattern=pattern,
            flags_note=flags_note, result=scan_pattern(pattern)))

    return SourceReport(target, "python", entries)


def scan_source_text(text: str, target: str = "<patterns>") -> SourceReport:
    """Scan a text file with one pattern per line (# comments allowed)."""
    entries = []
    for i, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entries.append(PatternLocation(
            line=i, col=1, pattern=stripped, flags_note="",
            result=scan_pattern(stripped)))
    return SourceReport(target, "patterns", entries)


def _literal_str(node):
    if isinstance(node, _pyast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, _pyast.JoinedStr) and not any(
            isinstance(v, _pyast.FormattedValue) for v in node.values):
        return "".join(v.value for v in node.values
                       if isinstance(v, _pyast.Constant))
    if isinstance(node, _pyast.BinOp) and isinstance(node.op, _pyast.Add):
        left = _literal_str(node.left)
        right = _literal_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _flags_value(node):
    if isinstance(node, _pyast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, _pyast.Attribute) and node.attr in _FLAG_NAMES:
        return _FLAG_NAMES[node.attr]
    if isinstance(node, _pyast.BinOp) and isinstance(node.op, _pyast.BitOr):
        left = _flags_value(node.left)
        right = _flags_value(node.right)
        if left is not None and right is not None:
            return left | right
    return None

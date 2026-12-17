"""regexfence.parser -- strict regex syntax parser with position-accurate errors.

Parses a regex pattern string into an AST that mirrors Python ``re``'s
acceptance behavior for the constructs it supports (verified against
``re.compile`` on a probe corpus, including the quirks: ``[]]`` starts the
class with a literal ``]``, ``a{}`` is literal braces, ``a{,5}`` means
``{0,5}``, and ``a*+`` is a possessive quantifier).

Constructs the bounded engine cannot execute (lookarounds, backreferences,
inline flags, possessive/atomic groups) are parsed structurally as
:class:`Unsupported` nodes so the risk analyzer can still inspect them;
``regexfence.engine.compile`` rejects any pattern that contains one.

This module never executes a pattern and never touches the filesystem or
the network -- patterns are pure data here.

Inline comments "(?#...)" are invisible exactly like ``re``: a quantifier
after a comment binds to the preceding atom ("a(?#c)*" == "a*", verified),
and a quantifier after a lone comment raises "nothing to repeat" (also
matching ``re``).

Deliberate, documented divergences from ``re`` (caps, not semantics):

* patterns longer than ``MAX_PATTERN_LENGTH`` (10,000) are rejected;
* AST nesting deeper than ``MAX_AST_DEPTH`` (100) is rejected.

Quantified anchors ("^*", "$+", "\\b{2}") raise "nothing to repeat",
matching ``re`` on every supported version (verified on 3.10 and 3.12).
Possessive quantifiers and atomic groups are gated to Python >= 3.11,
where ``re`` introduced them (3.10 rejects the syntax, and so does this
parser); their *semantics* are never executed by the bounded engine on
any version.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
import unicodedata

# Quantified anchors ("^*" -> "nothing to repeat") are rejected by re on
# every supported version (verified on CPython 3.10 and 3.12).
REJECT_ANCHOR_QUANTIFIERS = True
# Possessive quantifiers ("a*+") and atomic groups ("(?>...)") were added
# in Python 3.11; 3.10's re rejects the syntax outright.
SUPPORTS_ATOMIC = sys.version_info >= (3, 11)

__all__ = [
    "PatternError",
    "Lit", "Dot", "Class", "EscapeClass", "Anchor", "Group", "Alt",
    "Seq", "Repeat", "Unsupported",
    "parse", "total_groups", "walk", "unparse",
    "MAX_PATTERN_LENGTH", "MAX_AST_DEPTH",
]

MAX_PATTERN_LENGTH = 10_000          # refuse absurdly long patterns up front
MAX_AST_DEPTH = 100                  # nesting depth cap for the bounded engine


class PatternError(ValueError):
    """The pattern is not valid ``re`` syntax (mirrors ``re.error`` cases)."""

    def __init__(self, message: str, pos: int):
        super().__init__(f"{message} at position {pos}")
        self.pos = pos


# --------------------------------------------------------------------------
# AST nodes
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Lit:
    chars: str


@dataclass(frozen=True)
class Dot:
    pass


@dataclass(frozen=True)
class EscapeClass:
    kind: str                      # one of d D w W s S


@dataclass(frozen=True)
class Class:
    items: tuple                   # ("char", c) | ("range", lo, hi) | ("esc", kind)
    negated: bool


@dataclass(frozen=True)
class Anchor:
    kind: str                      # ^ $ A Z b B


@dataclass(frozen=True)
class Group:
    index: int | None              # capture number; None = non-capturing
    name: str | None
    child: object


@dataclass(frozen=True)
class Alt:
    branches: tuple


@dataclass(frozen=True)
class Seq:
    parts: tuple


@dataclass(frozen=True)
class Repeat:
    child: object
    minimum: int
    maximum: int | None            # None = unbounded
    lazy: bool = False
    possessive: bool = False


class _Comment:
    """Zero-width marker for an inline (?#...) comment; never quantifiable."""
    __slots__ = ()


@dataclass(frozen=True)
class Unsupported:
    kind: str                      # lookahead|lookahead-negative|lookbehind|
                                   # lookbehind-negative|atomic|backref|flags
    detail: str = ""
    child: object = None           # inner AST where applicable


# --------------------------------------------------------------------------
# traversal helpers
# --------------------------------------------------------------------------

def walk(node):
    """Yield every AST node in the tree, depth first."""
    yield node
    if isinstance(node, Group):
        yield from walk(node.child)
    elif isinstance(node, Seq):
        for part in node.parts:
            yield from walk(part)
    elif isinstance(node, Alt):
        for branch in node.branches:
            yield from walk(branch)
    elif isinstance(node, Repeat):
        yield from walk(node.child)
    elif isinstance(node, Unsupported) and node.child is not None:
        yield from walk(node.child)


def total_groups(node) -> int:
    """Number of capturing groups (Group nodes with index not None)."""
    n = 0
    for sub in walk(node):
        if isinstance(sub, Group) and sub.index is not None:
            n += 1
    return n


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------

_CLASS_SHORTHANDS = frozenset("dDwWsS")
_FLAG_CHARS = set("ailmsux")
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v",
                   "a": "\a", "0": "\0"}


def parse(pattern: str):
    """Parse *pattern* into an AST; raises PatternError for invalid syntax."""
    if not isinstance(pattern, str):
        raise PatternError("pattern must be a str", 0)
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise PatternError("pattern exceeds maximum length", 0)

    p = _Parser(pattern)
    root = p.parse_alternation(0)
    if p.pos < len(p.text):
        raise PatternError("unbalanced parenthesis", p.pos)
    p._finish(root)
    return root


class _Parser:
    def __init__(self, text: str):
        self.text = text
        self.pos = 0
        self.group_count = 0
        self.group_names: dict[str, int] = {}
        self.backrefs: list[tuple[int, int | str]] = []
        # position just after each group's closing ')' -- re rejects
        # references to groups that are not yet closed at the reference
        self.group_closes: dict[object, int] = {}

    # -- low-level helpers -------------------------------------------------

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def take(self) -> str:
        c = self.peek()
        if c:
            self.pos += 1
        return c

    def err(self, msg: str, pos: int | None = None):
        raise PatternError(msg, self.pos if pos is None else pos)

    def _finish(self, root):
        self._collect_names(root)
        for pos, ref in self.backrefs:
            if isinstance(ref, int):
                close = self.group_closes.get(ref)
                if close is None or close > pos:
                    raise PatternError("invalid group reference %d" % ref,
                                       pos)
            else:
                close = self.group_closes.get(ref)
                if close is None or close > pos:
                    raise PatternError("unknown group name '%s'" % ref, pos)

    def _collect_names(self, node):
        if isinstance(node, Group):
            if node.name is not None:
                if node.name in self.group_names:
                    raise PatternError(
                        "redefinition of group name '%s'" % node.name,
                        self.pos)
                self.group_names[node.name] = node.index
            self._collect_names(node.child)
        elif isinstance(node, (Seq, Alt)):
            for sub in (node.parts if isinstance(node, Seq) else node.branches):
                self._collect_names(sub)
        elif isinstance(node, Repeat):
            self._collect_names(node.child)
        elif isinstance(node, Unsupported) and node.child is not None:
            self._collect_names(node.child)

    # -- grammar -----------------------------------------------------------

    def parse_alternation(self, start_pos: int):
        branches = [self.parse_sequence()]
        while self.peek() == "|":
            self.take()
            branches.append(self.parse_sequence())
        if len(branches) == 1:
            return branches[0]
        return Alt(tuple(branches))

    def parse_sequence(self):
        parts = []
        while self.peek() not in ("", "|", ")"):
            atom = self.parse_atom()
            if isinstance(atom, _Comment):
                # a quantifier after a lone comment binds to the previous
                # atom (re semantics: "a(?#c)*" == "a*"); a lone comment
                # itself vanishes
                if self._quantifier_ahead():
                    if not parts:
                        self.err("nothing to repeat", self.pos)
                    last = parts.pop()
                    parts.append(self._bind_quantifier(last))
                continue
            if self._quantifier_ahead():
                parts.append(self._bind_quantifier(atom))
            else:
                parts.append(atom)
        if len(parts) == 1:
            return parts[0]
        return Seq(tuple(parts))

    def _quantifier_ahead(self) -> bool:
        c = self.peek()
        if c in ("*", "+", "?"):
            return True
        if c == "{":
            save = self.pos
            ahead = self._try_braces() is not None
            self.pos = save
            return ahead
        return False

    def _bind_quantifier(self, atom):
        c = self.peek()
        if c in ("*", "+", "?"):
            if isinstance(atom, Anchor) and REJECT_ANCHOR_QUANTIFIERS:
                self.err("nothing to repeat", self.pos)
            self.take()
            lo, hi = {"*": (0, None), "+": (1, None), "?": (0, 1)}[c]
            rep = self._maybe_lazy(Repeat(atom, lo, hi))
            self._check_double(rep)
            return rep
        # '{' with a parseable quantifier body
        quant = self._try_braces()
        if quant is not None:
            if isinstance(atom, Anchor) and REJECT_ANCHOR_QUANTIFIERS:
                self.err("nothing to repeat", self.pos)
            lo, hi = quant
            rep = self._maybe_lazy(Repeat(atom, lo, hi))
            self._check_double(rep)
            return rep
        return atom

    def _check_double(self, rep):
        """re rejects quantifying a quantifier: 'a{2}{3}' and 'a*?*'
        both raise 'multiple repeat' (possessive suffix handled earlier)."""
        c = self.peek()
        if c in ("*", "+", "?"):
            self.err("multiple repeat", self.pos)
        if c == "{":
            save = self.pos
            if self._try_braces() is not None:
                self.err("multiple repeat", save)

    def _maybe_lazy(self, rep: Repeat):
        c = self.peek()
        if c == "?":
            self.take()
            return Repeat(rep.child, rep.minimum, rep.maximum, lazy=True)
        if c == "+":
            if not SUPPORTS_ATOMIC:
                self.err("multiple repeat", self.pos)
            self.take()
            return Repeat(rep.child, rep.minimum, rep.maximum, possessive=True)
        return rep

    def _try_braces(self):
        """Parse ``{m}``, ``{m,n}``, ``{m,}``, ``{,n}`` at '{'.

        Returns (min, max) or None when the braces are literal characters.
        """
        start = self.pos
        text = self.text
        n = len(text)
        i = self.pos + 1
        lo_digits = ""
        while i < n and text[i].isdigit():
            lo_digits += text[i]
            i += 1
        hi_digits = ""
        has_comma = False
        if i < n and text[i] == ",":
            has_comma = True
            i += 1
            while i < n and text[i].isdigit():
                hi_digits += text[i]
                i += 1
        if i >= n or text[i] != "}":
            return None
        if not lo_digits and not hi_digits and not has_comma:
            return None                      # 'a{}' -> literal braces
        lo = int(lo_digits) if lo_digits else 0
        if has_comma:
            hi = int(hi_digits) if hi_digits else None
        else:
            hi = lo
        if hi is not None and hi < lo:
            self.err("min repeat greater than max repeat", start)
        self.pos = i + 1
        return (lo, hi)

    def parse_atom(self):
        c = self.peek()
        if c == "":
            self.err("nothing to repeat", self.pos)
        if c == "(":
            return self.parse_group()
        if c == "[":
            return self.parse_class()
        if c == "\\":
            return self.parse_escape_atom()
        if c in "*+?":
            self.err("nothing to repeat", self.pos)
        if c == "{":
            # a '{' that forms a valid quantifier at atom position has
            # nothing to repeat ('{2}' -> error, like re); unparseable
            # braces stay literal ('a{}' inside '{a}' etc.)
            save = self.pos
            if self._try_braces() is not None:
                self.err("nothing to repeat", save)
            self.take()
            return Lit("{")
        if c == ")":
            self.err("unbalanced parenthesis", self.pos)
        if c == "^":
            self.take()
            return Anchor("^")
        if c == "$":
            self.take()
            return Anchor("$")
        if c == ".":
            self.take()
            return Dot()
        self.take()
        return Lit(c)

    def parse_group(self):
        open_pos = self.pos
        if self._nest_depth(open_pos) > MAX_AST_DEPTH:
            raise PatternError("pattern nesting too deep", open_pos)
        assert self.take() == "("
        name: str | None = None
        index: int | None = None
        if self.peek() == "?":
            self.take()
            c2 = self.peek()
            if c2 == ":":
                self.take()
            elif c2 == "P":
                self.take()
                c3 = self.peek()
                if c3 == "<":
                    name = self._parse_group_name(open_pos)
                    self.group_count += 1
                    index = self.group_count
                elif c3 == "=":
                    self.take()
                    ref = self._parse_ref_name(open_pos)
                    self.backrefs.append((self.pos, ref))
                    return Unsupported("backref", "(?P=%s)" % ref)
                else:
                    self.err("unknown extension ?P%s" % (c3 or ""), open_pos)
            elif c2 == "=":
                self.take()
                return self._wrap_inner("lookahead", open_pos)
            elif c2 == "!":
                self.take()
                return self._wrap_inner("lookahead-negative", open_pos)
            elif c2 == "<":
                self.take()
                c3 = self.take()
                if c3 == "=":
                    return self._wrap_inner("lookbehind", open_pos)
                if c3 == "!":
                    return self._wrap_inner("lookbehind-negative", open_pos)
                self.err("unknown extension (?<%s" % (c3 or ""), open_pos)
            elif c2 == ">":
                if not SUPPORTS_ATOMIC:
                    self.err("unknown extension (?>", open_pos)
                self.take()
                return self._wrap_inner("atomic", open_pos)
            elif c2 == "#":
                # inline comment (?#...) -- invisible to matching, like re
                while self.peek() not in ("", ")"):
                    self.take()
                if self.peek() != ")":
                    self.err("missing ), unterminated comment", open_pos)
                self.take()
                return _Comment()
            elif c2 == "(":
                self.err("conditional groups are outside the fence", open_pos)
            elif c2 in _FLAG_CHARS:
                i = self.pos
                while i < len(self.text) and self.text[i] in _FLAG_CHARS:
                    i += 1
                if i >= len(self.text):
                    self.err("unterminated flags section", open_pos)
                nxt = self.text[i]
                flags_text = self.text[open_pos:i]
                if nxt == ")":
                    self.pos = i + 1
                    return Unsupported("flags", flags_text)
                if nxt == ":":
                    self.pos = i + 1
                    inner = self.parse_alternation(open_pos)
                    if self.peek() != ")":
                        self.err("missing ), unterminated subpattern", open_pos)
                    self.take()
                    return Group(None, None,
                                 Seq((Unsupported("flags", flags_text), inner)))
                self.err("unknown flag", i)
            else:
                self.err("unknown extension (?%s" % (c2 or ""), open_pos)
        else:
            self.group_count += 1
            index = self.group_count
        child = self.parse_alternation(open_pos)
        if self.peek() != ")":
            self.err("missing ), unterminated subpattern", open_pos)
        self.take()
        if index is not None:
            self.group_closes[index] = self.pos
        if name is not None:
            self.group_closes[name] = self.pos
        return Group(index, name, child)

    def _nest_depth(self, pos: int) -> int:
        depth = 0
        for ch in self.text[:pos]:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
        return depth

    def _wrap_inner(self, kind: str, open_pos: int):
        child = self.parse_alternation(open_pos)
        if self.peek() != ")":
            self.err("missing ), unterminated subpattern", open_pos)
        self.take()
        return Unsupported(kind, kind, child)

    def _parse_group_name(self, open_pos: int) -> str:
        if self.peek() != "<":
            self.err("missing < in group name", open_pos)
        self.take()
        start = self.pos
        buf = []
        while True:
            c = self.peek()
            if c == ">" or c == "":
                break
            if not (c.isalnum() or c == "_"):
                self.err("bad character in group name", self.pos)
            buf.append(self.take())
        if c != ">":
            self.err("missing >, unterminated name", open_pos)
        self.take()
        name = "".join(buf)
        if not name:
            self.err("missing group name", open_pos)
        if not (name[0].isalpha() or name[0] == "_"):
            self.err("bad character in group name", start)
        return name

    def _parse_ref_name(self, open_pos: int) -> str:
        start = self.pos
        buf = []
        while self.peek() not in ("", ")"):
            buf.append(self.take())
        if self.peek() != ")":
            self.err("missing ), unterminated name", open_pos)
        self.take()                              # consume the ')'
        name = "".join(buf)
        if not name or not all(ch.isalnum() or ch == "_" for ch in name):
            self.err("bad character in group name", start)
        return name

    # -- character classes --------------------------------------------------

    def parse_class(self):
        open_pos = self.pos
        assert self.take() == "["
        negated = False
        if self.peek() == "^":
            self.take()
            negated = True
        items = []
        first = True
        while True:
            c = self.peek()
            if c == "":
                self.err("unterminated character set", open_pos)
            if c == "]" and not first:
                self.take()
                break
            # Python re quirk: ']' as the first class item is a literal
            first = False
            if c == "]":
                self.take()
                items.append(("char", "]"))
                continue
            item = self._class_item(open_pos)
            items.append(item)
            if item[0] == "char" and self.peek() == "-" and \
                    self.pos + 1 < len(self.text) and \
                    self.text[self.pos + 1] != "]":
                self.take()                      # consume '-'
                hi_item = self._class_item(open_pos)
                if hi_item[0] != "char":
                    self.err("bad character range", open_pos)
                lo, hi = item[1], hi_item[1]
                if hi < lo:
                    self.err("bad character range %s-%s" % (lo, hi), open_pos)
                items[-1] = ("range", lo, hi)
        return Class(tuple(items), negated)

    def _class_item(self, open_pos: int):
        c = self.take()
        if c != "\\":
            return ("char", c)
        e = self.peek()
        if e == "":
            self.err("bad escape (end of pattern)", open_pos)
        self.take()
        if e in _CLASS_SHORTHANDS:
            return ("esc", e)
        if e == "b":
            return ("char", "\x08")         # inside a class \b is backspace
        if e in ("x", "u", "U"):
            width = {"x": 2, "u": 4, "U": 8}[e]
            return ("char", self._hex_escape(self.pos - 2, width))
        if e == "N":
            if self.peek() != "{":
                self.err("bad escape \\N", self.pos - 2)
            start = self.pos + 1
            while self.peek() not in ("", "}"):
                self.take()
            if self.peek() != "}":
                self.err("bad escape \\N - missing }", self.pos - 2)
            self.take()
            name = self.text[start:self.pos - 1]
            try:
                return ("char", unicodedata.lookup(name))
            except KeyError:
                self.err("undefined character name '%s'" % name,
                         self.pos - 2)
        if e == "0":
            digits = ""
            while len(digits) < 2 and self.peek() in ("0", "1", "2", "3",
                                                      "4", "5", "6", "7"):
                digits += self.take()
            return ("char", chr(int("0" + digits, 8)))
        ch = self._escape_char(e, self.pos - 2)
        if ch is None:
            self.err("bad escape \\%s" % e, self.pos - 2)
        return ("char", ch)

    # -- escapes ------------------------------------------------------------

    def parse_escape_atom(self):
        pos = self.pos
        self.take()                              # backslash
        e = self.take()
        if e == "":
            self.err("bad escape (end of pattern)", pos)
        if e in _CLASS_SHORTHANDS:
            return EscapeClass(e)
        if e in ("b", "B", "A", "Z"):
            return Anchor(e)
        if e.isdigit():
            if e == "0":
                # \0 + up to two octal digits
                digits = ""
                while len(digits) < 2 and self.peek() in ("0", "1", "2",
                                                          "3", "4", "5",
                                                          "6", "7"):
                    digits += self.take()
                return Lit(chr(int("0" + digits, 8)))
            num = e
            while self.peek().isdigit() and len(num) < 3:
                num += self.take()
            if len(num) == 3:
                # three digits: octal escape (\101 -> 'A'), like re
                val = int(num, 8)
                if val > 0o377:
                    self.err("octal escape value outside range", pos)
                return Lit(chr(val))
            # one or two digits: group reference (validated after parse,
            # exactly like re)
            self.backrefs.append((pos, int(num)))
            return Unsupported("backref", "\\%s" % num)  # pos kept
        if e == "g":
            if self.peek() != "<":
                self.err("bad escape \\g", pos)
            start = self.pos + 1
            while self.peek() not in ("", ">"):
                self.take()
            if self.peek() != ">":
                self.err("bad escape \\g - missing >", pos)
            self.take()
            ref = self.text[start:self.pos - 1]
            if not ref:
                self.err("bad escape \\g - empty reference", pos)
            self.backrefs.append((self.pos, ref))
            return Unsupported("backref", "\\g<%s>" % ref)
        if e == "x":
            return Lit(self._hex_escape(pos, 2))
        if e == "u":
            return Lit(self._hex_escape(pos, 4))
        if e == "U":
            return Lit(self._hex_escape(pos, 8))
        if e == "N":
            if self.peek() != "{":
                self.err("bad escape \\N", pos)
            start = self.pos + 1
            while self.peek() not in ("", "}"):
                self.take()
            if self.peek() != "}":
                self.err("bad escape \\N - missing }", pos)
            self.take()
            name = self.text[start:self.pos - 1]
            try:
                return Lit(unicodedata.lookup(name))
            except KeyError:
                self.err("undefined character name '%s'" % name, pos)
        ch = self._escape_char(e, pos)
        if ch is None:
            self.err("bad escape \\%s" % e, pos)
        return Lit(ch)

    def _hex_escape(self, pos: int, width: int) -> str:
        buf = []
        while len(buf) < width and self.peek():
            c = self.peek()
            if c.lower() in "0123456789abcdef":
                buf.append(self.take())
            else:
                break
        if len(buf) != width:
            name = {2: "x", 4: "u", 8: "U"}[width]
            self.err("incomplete escape \\%s" % name, pos)
        return chr(int("".join(buf), 16))

    def _escape_char(self, e: str, pos: int) -> str | None:
        if e in _SIMPLE_ESCAPES:
            return _SIMPLE_ESCAPES[e]
        if e.isalnum():
            return None                          # unknown alphanumeric escape
        return e                                 # escaped punctuation: literal


# --------------------------------------------------------------------------
# rendering (tests / reports)
# --------------------------------------------------------------------------

def unparse(node) -> str:
    """Render an AST back to pattern text."""
    if isinstance(node, Lit):
        return "".join(_char_out(c) for c in node.chars)
    if isinstance(node, Dot):
        return "."
    if isinstance(node, EscapeClass):
        return "\\" + node.kind
    if isinstance(node, Class):
        out = "["
        if node.negated:
            out += "^"
        for it in node.items:
            if it[0] == "char":
                out += _char_out(it[1], in_class=True)
            elif it[0] == "range":
                out += "%s-%s" % (_char_out(it[1], in_class=True),
                                  _char_out(it[2], in_class=True))
            else:
                out += "\\" + it[1]
        return out + "]"
    if isinstance(node, Anchor):
        return node.kind if node.kind in ("^", "$") else "\\" + node.kind
    if isinstance(node, Group):
        if node.index is None and node.name is None:
            return "(?:" + unparse(node.child) + ")"
        if node.name is not None:
            return "(?P<%s>%s)" % (node.name, unparse(node.child))
        return "(" + unparse(node.child) + ")"
    if isinstance(node, Alt):
        return "|".join(unparse(b) for b in node.branches)
    if isinstance(node, Seq):
        return "".join(unparse(p) for p in node.parts)
    if isinstance(node, Repeat):
        if node.minimum == node.maximum:
            q = "{%d}" % node.minimum
        elif (node.minimum, node.maximum) == (0, None):
            q = "*"
        elif (node.minimum, node.maximum) == (1, None):
            q = "+"
        elif (node.minimum, node.maximum) == (0, 1):
            q = "?"
        elif node.maximum is None:
            q = "{%d,}" % node.minimum
        else:
            q = "{%d,%d}" % (node.minimum, node.maximum)
        return unparse(node.child) + q + ("?" if node.lazy else "")
    if isinstance(node, Unsupported):
        return "<?%s>" % node.kind
    raise TypeError("unknown node %r" % (node,))


def _char_out(c: str, in_class: bool = False) -> str:
    special = "]\\^-" if in_class else "^$\\.*+?()[]{}|"
    if c in special:
        return "\\" + c
    return {"\n": "\\n", "\t": "\\t", "\r": "\\r"}.get(c, c)

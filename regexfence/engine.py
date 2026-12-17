"""regexfence.engine -- bounded backtracking matcher that cannot hang.

Architecture: an AST interpreter with an explicit control stack of
immutable frames and FULL STATE SNAPSHOTS at every choice point
(alternation branches, greedy loop-ends, lazy loop-continues).  A choice
snapshot is (pc, control-copy, groups-tuple); backtracking simply restores
it.  That makes the machine correct by construction -- no stale-frame or
lost-alternative bugs -- and, because every step is counted against a hard
budget, it terminates on any pattern/input pair:

* worst case ``max_steps`` machine steps (default 200k), then a clean
  ``budget_exhausted`` result instead of a hang;
* nesting lives on the heap (pop+push of immutable frames), so deep
  patterns cannot overflow the Python call stack;
* memory is bounded by live choice snapshots.

Semantics mirror ``re`` for the supported subset: leftmost match, greedy
and lazy quantifiers, CPython's zero-width-repeat break rule, ``$`` before
a trailing newline, ``\\b`` boundaries, ``re``'s alternation order.
tests/test_engine.py pins all of this with differential tests.
"""
from __future__ import annotations

import re as _re_module

from .parser import (
    Alt, Anchor, Class, Dot, EscapeClass, Group, Lit, Repeat, Seq,
    Unsupported, parse, walk,
)

__all__ = [
    "CompiledBounded", "BoundedMatch", "UnsupportedPatternError",
    "compile", "search", "match", "fullmatch", "DEFAULT_MAX_STEPS",
]

DEFAULT_MAX_STEPS = 200_000


class UnsupportedPatternError(ValueError):
    """Valid re syntax that the bounded subset cannot execute."""

    def __init__(self, kinds):
        self.kinds = sorted(set(kinds))
        super().__init__(
            "pattern uses constructs outside the bounded subset: "
            + ", ".join(self.kinds))


class BoundedMatch:
    """Result of a bounded match. Budget exhaustion is reported, never hung."""

    __slots__ = ("matched", "_span", "_groups", "steps", "budget_exhausted")

    def __init__(self, matched, span, groups, steps, budget_exhausted):
        self.matched = matched
        self._span = span
        self._groups = groups
        self.steps = steps
        self.budget_exhausted = budget_exhausted

    def __bool__(self):
        return self.matched

    def span(self, index=0):
        """(start, end) of group *index* (0 = whole match), or None."""
        if not self.matched:
            return None
        return self._span if index == 0 else self._groups[index - 1]

    def groupstr(self, index, text):
        """The matched text of group *index*, or None."""
        sp = self.span(index)
        return None if sp is None else text[sp[0]:sp[1]]

    def group(self, index, text):
        return self.groupstr(index, text)

    def __repr__(self):
        return ("BoundedMatch(matched=%r, span=%r, steps=%d, "
                "budget_exhausted=%r)" % (self.matched, self._span,
                                          self.steps, self.budget_exhausted))


class CompiledBounded:
    """A pattern compiled for bounded matching."""

    def __init__(self, ast, ngroups, dotall=False):
        self._ast = ast
        self._ngroups = ngroups
        self._dotall = dotall
        self._start_anchored = _root_start_anchored(ast)
        self._lead = _mandatory_lead(ast)

    def search(self, text, start=0, max_steps=DEFAULT_MAX_STEPS):
        return self._scan(text, start, "search", max_steps)

    def match(self, text, start=0, max_steps=DEFAULT_MAX_STEPS):
        return self._scan(text, start, "match", max_steps)

    def fullmatch(self, text, start=0, max_steps=DEFAULT_MAX_STEPS):
        return self._scan(text, start, "fullmatch", max_steps)

    # -- driver --------------------------------------------------------------

    def _scan(self, s, start, mode, max_steps):
        end = len(s)
        steps = [0]                       # shared, mutable
        if mode != "search":
            return self._attempt(s, start, end, mode, max_steps, steps)
        if self._start_anchored:
            if start > 0:
                return BoundedMatch(False, None, (), 0, False)
            return self._attempt(s, 0, end, mode, max_steps, steps)

        k = start
        while k <= end:
            if self._lead is not None:
                # skip positions where the mandatory lead char cannot match;
                # a mandatory lead implies nothing matches at `end` itself
                while k < end and not self._lead(s[k]):
                    k += 1
                    steps[0] += 1
                    if steps[0] >= max_steps:
                        return BoundedMatch(False, None, (), steps[0], True)
                if k >= end:
                    return BoundedMatch(False, None, (), steps[0], False)
            if steps[0] >= max_steps:
                return BoundedMatch(False, None, (), steps[0], True)
            res = self._attempt(s, k, end, mode, max_steps - steps[0], steps)
            if res.matched or res.budget_exhausted:
                return res
            k += 1
        return BoundedMatch(False, None, (), steps[0], False)

    def _attempt(self, s, start, end, mode, budget, steps):
        """One anchored attempt from *start*."""
        control = []                       # stack of immutable frames
        choices = []                       # LIFO full-state snapshots
        groups = [None] * self._ngroups
        pc = ("call", self._ast, start)

        def backtrack():
            """Restore the most recent choice. True if one existed."""
            if not choices:
                return False
            saved_pc, saved_control, saved_groups = choices.pop()
            control[:] = saved_control
            groups[:] = list(saved_groups)
            return saved_pc

        if budget <= 0:
            return BoundedMatch(False, None, (), steps[0], True)

        while True:
            steps[0] += 1
            if steps[0] > budget:
                return BoundedMatch(False, None, (), steps[0], True)

            op, val, pos = pc

            if op == "call":
                if isinstance(val, Lit):
                    chars = val.chars
                    if pos + len(chars) <= end and s.startswith(chars, pos):
                        pc = ("done", True, pos + len(chars))
                    else:
                        pc = ("done", False, pos)
                elif isinstance(val, Dot):
                    if pos < end and (self._dotall or s[pos] != "\n"):
                        pc = ("done", True, pos + 1)
                    else:
                        pc = ("done", False, pos)
                elif isinstance(val, EscapeClass):
                    if pos < end and _esc_class_match(val.kind, s[pos]):
                        pc = ("done", True, pos + 1)
                    else:
                        pc = ("done", False, pos)
                elif isinstance(val, Class):
                    if pos < end and _class_match(val, s[pos]):
                        pc = ("done", True, pos + 1)
                    else:
                        pc = ("done", False, pos)
                elif isinstance(val, Anchor):
                    pc = ("done", _anchor_match(val.kind, s, pos, end), pos)
                elif isinstance(val, Seq):
                    if not val.parts:
                        pc = ("done", True, pos)
                    else:
                        control.append(("seq", val, 0, pos))
                        pc = ("call", val.parts[0], pos)
                elif isinstance(val, Group):
                    control.append(("grp", val, pos))
                    pc = ("call", val.child, pos)
                elif isinstance(val, Alt):
                    for bi in range(len(val.branches) - 1, 0, -1):
                        choices.append((("call", val.branches[bi], pos),
                                        list(control), tuple(groups)))
                    pc = ("call", val.branches[0], pos)
                elif isinstance(val, Repeat):
                    if val.maximum == 0:
                        pc = ("done", True, pos)
                    else:
                        control.append(("rep", val, 0, pos))
                        if val.minimum == 0:
                            # the loop may legally end after 0 iterations.
                            # greedy parks the loop-end backup (body runs
                            # first anyway); lazy parks BOTH the expansion
                            # alternative and the loop-end, then goes
                            # tail-first (LIFO: tail retried before expand).
                            # Snapshots exclude the rep frame -- tails route
                            # to the parent continuation.
                            if not val.lazy:
                                choices.append((("tail_now", None, pos),
                                                list(control[:-1]),
                                                tuple(groups)))
                            else:
                                choices.append((("lazy_more",
                                                 (val, 0, pos), None),
                                                list(control[:-1]),
                                                tuple(groups)))
                                choices.append((("tail_now", None, pos),
                                                list(control[:-1]),
                                                tuple(groups)))
                        if val.minimum == 0 and val.lazy:
                            pc = ("done", True, pos)
                        else:
                            pc = ("call", val.child, pos)
                else:
                    raise AssertionError("unexpected node in engine: %r"
                                         % (val,))

            elif op == "done":
                ok, pos2 = val, pos
                if ok:
                    if not control:
                        if mode == "fullmatch" and pos2 != end:
                            restored = backtrack()
                            if restored is False:
                                return BoundedMatch(False, None, (),
                                                    steps[0], False)
                            pc = restored
                            continue
                        return BoundedMatch(True, (start, pos2),
                                            tuple(groups), steps[0], False)
                    frame = control[-1]
                    kind = frame[0]
                    if kind == "seq":
                        _, node, idx, _sp = frame
                        control.pop()
                        if idx + 1 < len(node.parts):
                            control.append(("seq", node, idx + 1, _sp))
                            pc = ("call", node.parts[idx + 1], pos2)
                        else:
                            pc = ("done", True, pos2)
                    elif kind == "grp":
                        _, node, sp = frame
                        control.pop()
                        if node.index is not None:
                            groups[node.index - 1] = (sp, pos2)
                        pc = ("done", True, pos2)
                    elif kind == "rep":
                        _, node, count, fpos = frame
                        new_count = count + 1
                        if new_count < node.minimum:
                            # forced iteration: CPython retries without any
                            # zero-width check while below the minimum
                            control[-1] = ("rep", node, new_count, pos2)
                            pc = ("call", node.child, pos2)
                        else:
                            zero_width = pos2 == fpos
                            may_continue = (not zero_width) and \
                                (node.maximum is None or
                                 new_count < node.maximum)
                            if node.lazy:
                                control.pop()
                                if may_continue:
                                    choices.append((
                                        ("lazy_more",
                                         (node, new_count, pos2), None),
                                        list(control), tuple(groups)))
                                pc = ("done", True, pos2)
                            else:
                                if may_continue:
                                    choices.append((("tail_now", None, pos2),
                                                    list(control[:-1]),
                                                    tuple(groups)))
                                    control[-1] = ("rep", node, new_count,
                                                   pos2)
                                    pc = ("call", node.child, pos2)
                                else:
                                    control.pop()
                                    pc = ("done", True, pos2)
                    else:
                        raise AssertionError(kind)
                else:
                    restored = backtrack()
                    if restored is False:
                        return BoundedMatch(False, None, (), steps[0], False)
                    pc = restored
            elif op == "tail_now":
                # the loop ended here; continue with the parent continuation
                pc = ("done", True, pos)
            elif op == "lazy_more":
                node, c2, p2 = val
                control.append(("rep", node, c2, p2))
                pc = ("call", node.child, p2)
            else:
                raise AssertionError(op)

        # unreachable
        return BoundedMatch(False, None, (), steps[0], False)


# --------------------------------------------------------------------------
# character / anchor primitives
# --------------------------------------------------------------------------

def _word_char(c):
    return c.isalnum() or c == "_"


def _anchor_match(kind, s, pos, end):
    if kind in ("^", "A"):
        return pos == 0
    if kind == "$":
        return pos == end or (pos == end - 1 and s[pos] == "\n")
    if kind == "Z":
        return pos == end
    if end == 0:
        # re finds neither \b nor \B in the empty string (verified 3.12)
        return False
    before = _word_char(s[pos - 1]) if pos > 0 else False
    after = _word_char(s[pos]) if pos < end else False
    if kind == "b":
        return before != after
    if kind == "B":
        return before == after
    raise AssertionError(kind)


def _class_match(node: Class, c):
    hit = False
    for it in node.items:
        if it[0] == "char":
            hit = c == it[1]
        elif it[0] == "range":
            hit = it[1] <= c <= it[2]
        else:
            hit = _esc_class_match(it[1], c)
        if hit:
            break
    return hit != node.negated


def _esc_class_match(kind, c):
    if kind == "d":
        return c.isdecimal()
    if kind == "D":
        return not c.isdecimal()
    if kind == "w":
        return _word_char(c)
    if kind == "W":
        return not _word_char(c)
    if kind == "s":
        return c.isspace()
    if kind == "S":
        return not c.isspace()
    raise AssertionError(kind)


# --------------------------------------------------------------------------
# scan optimizations
# --------------------------------------------------------------------------

def _root_start_anchored(ast):
    if isinstance(ast, Anchor) and ast.kind in ("^", "A"):
        return True
    if isinstance(ast, Seq) and ast.parts and \
            isinstance(ast.parts[0], Anchor) and \
            ast.parts[0].kind in ("^", "A"):
        return True
    return False


def _mandatory_lead(ast):
    """Predicate for the first mandatory char, or None.

    Returned only when the root sequence starts with an element that
    necessarily consumes exactly one char, which makes position skipping
    safe and implies nothing can match at the very end of the text.
    """
    root = ast
    first = root.parts[0] if isinstance(root, Seq) and root.parts else root
    if isinstance(first, Anchor):
        if isinstance(root, Seq) and len(root.parts) > 1:
            first = root.parts[1]
        else:
            return None
    if isinstance(first, Lit) and first.chars:
        c = first.chars[0]
        return lambda ch: ch == c
    if isinstance(first, Class):
        return lambda ch: _class_match(first, ch)
    if isinstance(first, EscapeClass):
        return lambda ch: _esc_class_match(first.kind, ch)
    if isinstance(first, Dot):
        return lambda ch: ch != "\n"
    if isinstance(first, Repeat) and first.minimum >= 1:
        child = first.child
        if isinstance(child, Lit) and child.chars:
            c = child.chars[0]
            return lambda ch: ch == c
        if isinstance(child, Class):
            return lambda ch: _class_match(child, ch)
        if isinstance(child, EscapeClass):
            return lambda ch: _esc_class_match(child.kind, ch)
        if isinstance(child, Dot):
            return lambda ch: ch != "\n"
    return None


# --------------------------------------------------------------------------
# compile API
# --------------------------------------------------------------------------

def compile(pattern: str, flags: int = 0):
    """Compile *pattern* for bounded matching.

    Only ``re.DOTALL`` is supported as a flag. Raises PatternError for
    invalid syntax, UnsupportedPatternError for unsupported flags or
    constructs (lookarounds, backreferences, possessive/atomic groups,
    inline flags).
    """
    if flags & ~_re_module.DOTALL:
        raise UnsupportedPatternError(["flags"])
    ast = parse(pattern)
    bad = [u.kind for u in walk(ast) if isinstance(u, Unsupported)]
    if any(isinstance(nd, Repeat) and nd.possessive for nd in walk(ast)):
        # possessive quantifiers must not silently run as greedy: verdicts
        # would diverge from re ("a*+a" matches nothing in re, "aaa" greedy)
        bad.append("possessive")
    if bad:
        raise UnsupportedPatternError(bad)
    ngroups = sum(1 for nd in walk(ast) if isinstance(nd, Group)
                  and nd.index is not None)
    return CompiledBounded(ast, ngroups, dotall=bool(flags & _re_module.DOTALL))


def search(pattern, text, start=0, max_steps=DEFAULT_MAX_STEPS):
    return compile(pattern).search(text, start=start, max_steps=max_steps)


def match(pattern, text, start=0, max_steps=DEFAULT_MAX_STEPS):
    return compile(pattern).match(text, start=start, max_steps=max_steps)


def fullmatch(pattern, text, start=0, max_steps=DEFAULT_MAX_STEPS):
    return compile(pattern).fullmatch(text, start=start, max_steps=max_steps)

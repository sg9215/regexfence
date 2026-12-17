"""Parser tests: acceptance agreement with re.compile, AST shape, errors."""
import re
import sys
import warnings

import pytest

from regexfence.parser import (
    Alt, Anchor, Class, Group, Lit, PatternError, Repeat, Seq, parse, unparse,
)


class TestAcceptanceAgreement:
    """Our parser accepts/rejects exactly what re.compile accepts/rejects."""

    ACCEPT = [
        "abc", "a+", "a*", "a?", "a{2,3}", "a{,2}", "a{2,}", "a{}", "a{5",
        "(a)(b)", "(?:a)", "(?P<n>a)", "[a-z]", "[^a-z]", "[]a]", "[]]",
        "[a-]", "[-a]", "[a\\-z]", "[\\d]", "\\d+", "\\w*", "\\s\\S",
        "\\b\\B", "\\A\\Z", "a|b|c", "(a|)*", "(?i)ab", "(?=a)", "(?!a)",
        "(?<=a)", "(?<!a)", "(?>a)", "(a)\\1", r"\x41", r"\u0041",
        r"\N{LATIN SMALL LETTER A}", "[[:alpha:]]", r"a\vb", r"(?#x)a",
        r"\01", r"\101", "(?:)*", "a{,}", "(a)\\1",
        # comment-transparent quantifier binding (re: a(?#c)* == a*)
        "a(?#c)*",
        # class escapes that re accepts
        "[\\x41-\\x5A]+", "[\\u00e9]", "[\\N{BULLET}]", "[\\b]",
        "(?P<n>a)(?P=n)",
    ]
    REJECT = [
        "*a", "+a", "?a", "(a", "a)", "[a-", "a{2,1}", r"\q", "a{2}{3}",
        "a**", "a*?*", r"(?P=)", r"\8", r"(?(1)y|n)",
        "[z-a]", "(()", r"(?P<1n>a)", r"\1", r"\g<1>", r"\10", r"(a)\10",
        "(a)(?P=x)", "(?#x)*",
        # leading quantifier braces: nothing to repeat
        "{2}", "{1,2}", "{,3}",
        # backrefs must reference closed groups (in-order, like re)
        r"\1(a)", "(a\\1)", r"(?P=x)(?P<x>a)", "(?P<x>a(?P=x))",
    ]
    if sys.version_info < (3, 11):
        # 3.10's re still accepts quantified anchors; so do we
        for _p in ("^*", "$+", r"\b{2}", r"\A{2}", r"\B*", "$?"):
            REJECT.remove(_p)
            ACCEPT.append(_p)
    else:
        REJECT.extend(["^*", "$+", r"\b{2}", r"\A{2}", r"\B*", "$?"])

    @pytest.mark.parametrize("pat", ACCEPT)
    def test_accept(self, pat):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            re.compile(pat)                 # sanity: re accepts
        parse(pat)                          # we must accept too

    @pytest.mark.parametrize("pat", REJECT)
    def test_reject(self, pat):
        with pytest.raises(re.error):
            re.compile(pat)                 # sanity: re rejects
        with pytest.raises(PatternError):   # we must reject too
            parse(pat)


class TestAstShape:
    def test_literal(self):
        assert parse("abc") == Seq((Lit("a"), Lit("b"), Lit("c")))

    def test_alternation(self):
        node = parse("a|b")
        assert isinstance(node, Alt) and len(node.branches) == 2

    def test_named_group(self):
        node = parse(r"(?P<year>\d{4})")
        assert isinstance(node, Group) and node.name == "year"
        assert node.index == 1

    def test_backref_is_unsupported(self):
        node = parse(r"(a)\1")
        kinds = set()
        from regexfence.parser import walk
        for sub in walk(node):
            from regexfence.parser import Unsupported
            if isinstance(sub, Unsupported):
                kinds.add(sub.kind)
        assert "backref" in kinds

    def test_positions_in_errors(self):
        with pytest.raises(PatternError) as exc:
            parse("ab*(")
        assert exc.value.pos == 3

    def test_group_count(self):
        from regexfence.parser import total_groups
        assert total_groups(parse("(a)(?:b)(?P<x>c)")) == 2

    def test_unparse_roundtrip(self):
        for pat in ["abc", r"a+", r"[a-z]+", r"(a|b)*c", r"(?P<x>a)\d{2}"]:
            node = parse(pat)
            rendered = unparse(node)
            assert re.compile(rendered) is not None


class TestQuirks:
    """The pinned re quirks the parser deliberately mirrors."""

    def test_class_leading_bracket_is_literal(self):
        node = parse("[]]")
        assert isinstance(node, Class)
        assert ("char", "]") in node.items

    def test_empty_braces_are_literal(self):
        node = parse("a{}")
        parts = node.parts
        assert isinstance(parts[1], Lit) and parts[1].chars == "{"
        assert isinstance(parts[2], Lit) and parts[2].chars == "}"

    def test_comma_only_braces_are_a_quantifier(self):
        node = parse("a{,}")
        assert isinstance(node, Repeat)
        assert (node.minimum, node.maximum) == (0, None)

    def test_three_digit_escape_is_octal(self):
        assert parse(r"\101") == Lit("A")

    def test_two_digit_escape_is_group_reference(self):
        # a bare \10 has no group 10 -> rejected by re and by us
        with pytest.raises(PatternError):
            parse(r"\10")
        # with the group present it is an unsupported (engine-level) backref
        from regexfence.parser import Unsupported, walk
        node = parse(r"(a)\1")
        assert any(isinstance(n, Unsupported) for n in walk(node))

    def test_open_brace_min(self):
        node = parse("a{,5}")
        assert isinstance(node, Repeat)
        assert (node.minimum, node.maximum) == (0, 5)

    def test_comment_is_invisible(self):
        node = parse("(?#note)d")
        assert node == Lit("d")



    def test_octal_escape(self):
        node = parse(r"\101")
        assert node == Lit("A")

    def test_unicode_named_escape(self):
        node = parse(r"\N{BULLET}")
        assert node == Lit("\u2022")

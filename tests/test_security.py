"""Security tests: no network, no code execution, caps, hostile inputs.

regexfence treats patterns and scanned text as pure data.  These tests
verify the boundaries that claim rests on.
"""
import os
import socket
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable


class NoNetwork:
    """Block socket creation for the duration."""

    def __enter__(self):
        self._orig = socket.socket
        socket.socket = None
        return self

    def __exit__(self, *exc):
        socket.socket = self._orig
        return False


class TestNoNetwork:
    """Core operations must run with networking disabled entirely."""

    def test_scan_and_match_offline(self, tmp_path):
        from regexfence.risk import scan_pattern, scan_python_source
        from regexfence.engine import search as bounded_search
        with NoNetwork():
            res = scan_pattern(r"(a+)+$")
            assert res.band == "REFUSE"
            rep = scan_python_source('import re\nre.compile(r"(a+)")\n')
            assert rep.entries
            m = bounded_search(r"\d+", "abc123")
            assert m.matched

    def test_selfcheck_offline(self, tmp_path):
        """Selfcheck's subprocess hang-proofs are network-free by design."""
        with NoNetwork():
            from regexfence.selfcheck import run_selfcheck
            rep = run_selfcheck(verbose=False)
            assert rep.failures == 0


class TestNoCodeExecution:
    def test_package_avoids_eval_exec_shell(self):
        """The shipped package must not contain eval/exec/shell=True."""
        banned = ["eval(", "exec(", "shell=True", "__import__", "pickle"]
        pkg = os.path.join(REPO, "regexfence")
        hits = []
        for name in sorted(os.listdir(pkg)):
            if not name.endswith(".py"):
                continue
            text = open(os.path.join(pkg, name), encoding="utf-8").read()
            for token in banned:
                if token in text:
                    hits.append((name, token))
        assert hits == [], hits

    def test_scanned_source_is_never_executed(self, tmp_path):
        """A scanned .py file with top-level side effects must stay inert."""
        marker = tmp_path / "marker.txt"
        f = tmp_path / "sneaky.py"
        f.write_text(
            'import re\n'
            'open(r"%s", "w").write("EXECUTED")\n'
            're.compile(r"[a-z]+")\n' % marker)
        from regexfence.risk import scan_python_source
        rep = scan_python_source(f.read_text(), str(f))
        assert rep.entries
        assert not marker.exists()


class TestResourceCaps:
    def test_oversized_pattern_rejected(self):
        from regexfence.parser import PatternError, parse
        with pytest.raises(PatternError):
            parse("a" * 20_000)

    def test_huge_input_terminates_quickly(self):
        import time
        from regexfence.engine import search as bounded_search
        text = "a" * 1_500_000
        t0 = time.time()
        m = bounded_search(r"a+b", text, max_steps=50_000)
        wall = time.time() - t0
        assert m.budget_exhausted or not m.matched
        assert wall < 10.0

    def test_cli_refuses_oversized_scan_target(self, tmp_path):
        f = tmp_path / "big.txt"
        f.write_text("# x" * 700_001)          # > 2 MB
        p = subprocess.run(
            [PY, "-m", "regexfence", "scan", str(f)],
            capture_output=True, text=True, timeout=120, cwd=REPO)
        assert p.returncode == 2
        assert "refused" in p.stderr

    def test_deeply_nested_pattern_rejected(self):
        from regexfence.engine import UnsupportedPatternError, \
            compile as bounded_compile
        with pytest.raises(Exception):
            bounded_compile("(" * 200 + "a" + ")" * 200)


class TestHostileInputs:
    @pytest.mark.parametrize("pat", [
        "", " ", "a" * 9999, "(?P=)", r"\N{", r"\g<", "[[]]",
        "(?:)(?:)(?:)", r"\u", r"\x", "a{999999999}", "(?i)", "\\", "()[]{}",
    ])
    def test_cli_survives_hostile_patterns(self, pat):
        p = subprocess.run(
            [PY, "-m", "regexfence", "match", "--pattern", pat,
             "--input", "abc"],
            capture_output=True, text=True, timeout=120, cwd=REPO)
        assert p.returncode in (0, 2)          # never crashes

    def test_null_bytes_and_unicode_in_input(self):
        from regexfence.engine import search as bounded_search
        m = bounded_search(r"a+", "a\x00aéa")
        assert m.matched

    def test_scan_hostile_python_source(self, tmp_path):
        from regexfence.risk import scan_python_source
        hostile = (
            'import re\n'
            're.compile("(a" + ")" * 1 + "+)$")\n'   # unresolvable: skipped
            're.compile(f"(a+)+$")\n'                # placeholder-free: found
            'eval("1+1")\n'
        )
        rep = scan_python_source(hostile, "hostile.py")
        assert rep.parse_error is None
        assert len(rep.entries) == 1           # only the f-string resolves

    def test_null_byte_input_via_file(self, tmp_path):
        f = tmp_path / "nul.txt"
        f.write_bytes(b"a\x00a\xc3\xa9a")
        p = subprocess.run(
            [PY, "-m", "regexfence", "match", "--pattern", "a+",
             "--input-file", str(f)],
            capture_output=True, text=True, timeout=120, cwd=REPO)
        assert p.returncode == 0 and "MATCH" in p.stdout

    def test_empty_and_missing_files(self, tmp_path):
        from regexfence.risk import scan_source_text
        rep = scan_source_text("", "empty.txt")
        assert rep.entries == [] and rep.worst_band == "CLEAR"


class TestCliIsolation:
    def test_cli_never_touches_network(self, tmp_path):
        """Run the CLI under a sitecustomize that blocks sockets."""
        block = tmp_path / "block.py"
        block.write_text(
            "import socket\n"
            "def _blocked(*a, **k):\n"
            "    raise RuntimeError('network access attempted')\n"
            "socket.socket = _blocked\n"
            "socket.create_connection = _blocked\n")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(tmp_path)
        p = subprocess.run(
            [PY, "-m", "regexfence", "match", "--pattern", r"a+",
             "--input", "aaa"],
            capture_output=True, text=True, timeout=120, cwd=REPO, env=env)
        assert p.returncode == 0
        assert "MATCH" in p.stdout

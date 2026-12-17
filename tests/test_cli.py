"""CLI tests: subprocess-driven, exit codes, JSON schema, gate behavior."""
import json
import subprocess
import sys
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable


def run_cli(*args, stdin=None, timeout=300):
    return subprocess.run(
        [PY, "-m", "regexfence", *args],
        input=stdin, capture_output=True, text=True, timeout=timeout,
        cwd=REPO)


class TestScan:
    def test_scan_patterns_file_refuse_exit_1(self, tmp_path):
        f = tmp_path / "evil.txt"
        f.write_text("(a+)+$\n")
        p = run_cli("scan", str(f))
        assert p.returncode == 1
        assert "REFUSE" in p.stdout and "gate: FAIL" in p.stdout

    def test_scan_clean_exit_0(self, tmp_path):
        f = tmp_path / "ok.txt"
        f.write_text("\\d{4}-\\d{2}\\n\\w+@\\w+\\n")
        p = run_cli("scan", str(f))
        assert p.returncode == 0
        assert "gate: PASS" in p.stdout

    def test_scan_python_source(self, tmp_path):
        f = tmp_path / "src.py"
        f.write_text('import re\nre.compile(r"(a+)+$")\n')
        p = run_cli("scan", str(f))
        assert p.returncode == 1
        assert "REFUSE" in p.stdout

    def test_scan_json_schema(self, tmp_path):
        f = tmp_path / "mixed.txt"
        f.write_text("(a+)+$\n\\d+\n")
        p = run_cli("scan", str(f), "--json")
        assert p.returncode == 1
        doc = json.loads(p.stdout)
        for key in ("tool", "version", "target", "kind", "summary",
                    "patterns", "gate"):
            assert key in doc
        assert doc["tool"] == "regexfence"
        assert doc["gate"]["passed"] is False
        assert doc["summary"]["patterns"] == 2
        codes = {f["code"] for e in doc["patterns"] for f in e["findings"]}
        assert "RF108" in codes

    def test_fail_over_threshold(self, tmp_path):
        f = tmp_path / "med.txt"
        f.write_text("(ab|a)+x\n")            # WATCH band, score ~30
        p = run_cli("scan", str(f), "--fail-over", "0")
        assert p.returncode == 1
        p2 = run_cli("scan", str(f), "--fail-over", "100")
        assert p2.returncode == 0

    def test_missing_file_exit_2(self):
        p = run_cli("scan", "/nope/does/not/exist.txt")
        assert p.returncode == 2


class TestMatch:
    def test_bounded_match(self):
        p = run_cli("match", "--pattern", r"a+", "--input", "aaab")
        assert p.returncode == 0
        assert "MATCH (0, 3)" in p.stdout

    def test_budget_exhaustion_reported(self):
        p = run_cli("match", "--pattern", r"(a+)+$",
                    "--input", "a" * 800 + "X")
        assert p.returncode == 0
        assert "BUDGET-EXHAUSTED" in p.stdout

    def test_guard_engine(self):
        p = run_cli("match", "--pattern", r"(a+)+$",
                    "--input", "a" * 800 + "X", "--engine", "guard",
                    "--deadline", "0.5")
        assert p.returncode == 0
        assert "TIMEOUT" in p.stdout

    def test_invalid_pattern_exit_2(self):
        p = run_cli("match", "--pattern", "(ab", "--input", "x")
        assert p.returncode == 2

    def test_input_file(self, tmp_path):
        f = tmp_path / "in.txt"
        f.write_text("hello 123 world")
        p = run_cli("match", "--pattern", r"\d+", "--input-file", str(f))
        assert p.returncode == 0
        assert "MATCH" in p.stdout


class TestSelfcheck:
    def test_selfcheck_passes(self):
        p = run_cli("selfcheck")
        assert p.returncode == 0
        assert "selfcheck:" in p.stdout and "FAIL" not in p.stdout

    def test_selfcheck_json(self):
        p = run_cli("selfcheck", "--json")
        assert p.returncode == 0
        doc = json.loads(p.stdout)
        assert doc["ok"] is True and doc["failures"] == 0


class TestDemo:
    def test_demo_writes_output(self, tmp_path):
        out = tmp_path / "demo-out"
        p = run_cli("demo", "--out", str(out))
        assert p.returncode == 0
        assert (out / "demo-output.txt").is_file()
        text = (out / "demo-output.txt").read_text()
        assert "REFUSE" in text and "BUDGET-EXHAUSTED" in text


class TestVersion:
    def test_version_flag(self):
        p = run_cli("--version")
        assert p.returncode == 0
        assert p.stdout.strip().startswith("regexfence ")

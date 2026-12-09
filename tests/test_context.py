from anzen.context import build_context
from anzen.models import Finding

SRC = """import os
import subprocess


def other():
    return 1


def run(cmd):
    x = cmd.strip()
    return subprocess.run(x, shell=True)
"""


def test_python_context_is_imports_plus_enclosing_function(tmp_path):
    (tmp_path / "m.py").write_text(SRC)
    ctx = build_context(str(tmp_path), Finding("r", "m.py", 11, 11, "high", "m"))
    assert "import subprocess" in ctx
    assert "def run(cmd):" in ctx and "def other" not in ctx
    assert ">>   11 |" in ctx


def test_non_python_falls_back_to_window(tmp_path):
    (tmp_path / "a.js").write_text("\n".join(f"line{i}" for i in range(1, 101)))
    ctx = build_context(str(tmp_path), Finding("r", "a.js", 50, 50, "high", "m"))
    assert "line20" in ctx and "line80" in ctx and "line81" not in ctx

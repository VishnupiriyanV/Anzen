import json
import os
import sys
import textwrap
from types import SimpleNamespace

import pytest

from anzen.models import TRUE_POSITIVE, Finding, Verdict
from anzen.prove import prove, sandbox_available
from anzen.report import comment_body

pytestmark = pytest.mark.skipif(not sandbox_available(), reason="needs bubblewrap")

APP = textwrap.dedent('''
    import subprocess

    def greet(name):
        cmd = "echo hello " + name
        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
''').lstrip("\n")

EXPLOIT = textwrap.dedent('''
    from app import greet

    def test_injection():
        assert "PWNED_42" in greet("x; echo PWNED_$((6*7))")
''')


class FakeModel:
    """An OpenAI-compatible client that returns a fixed test."""

    def __init__(self, test):
        self.model, self.temperature = "fake", None
        content = json.dumps({"test": test, "explanation": "injects a second command"})
        msg = SimpleNamespace(content=content)
        create = lambda **kw: SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)  # noqa: E731
        self.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))


def finding(root, fix):
    with open(os.path.join(root, "app.py"), "w") as f:
        f.write(APP)
    f = Finding("cmdi", "app.py", 4, 4, "high", "shell injection", code=APP.splitlines()[3])
    f.verdict = Verdict(TRUE_POSITIVE, 0.9, "name reaches a shell", fix=fix)
    return f


FIX = '    import shlex\n    cmd = "echo hello " + shlex.quote(name)'


def test_real_exploit_with_working_fix_is_proven(tmp_path):
    f = finding(tmp_path, FIX)
    proof = prove(FakeModel(EXPLOIT), str(tmp_path), f, python=sys.executable)
    assert proof.status == "proven", proof.detail
    f.proof = proof
    body = comment_body(f, with_suggestion=True)
    assert "Proven" in body and "PWNED_42" in body


def test_test_that_always_passes_is_not_proven(tmp_path):
    f = finding(tmp_path, FIX)
    proof = prove(FakeModel("def test_ok():\n    assert True\n"), str(tmp_path), f,
                  python=sys.executable)
    assert proof.status == "demonstrated"  # passes with the fix too: not a proof


def test_skipped_test_proves_nothing(tmp_path):
    f = finding(tmp_path, FIX)
    skipped = "import pytest\n\n@pytest.mark.skip(reason='other OS')\ndef test_x():\n    assert True\n"
    proof = prove(FakeModel(skipped), str(tmp_path), f, python=sys.executable)
    assert proof.status == "not_proven" and "skipped" in proof.detail


def test_exploit_that_does_not_work_is_not_proven(tmp_path):
    f = finding(tmp_path, FIX)
    bad = EXPLOIT.replace("PWNED_$((6*7))", "nothing")
    assert prove(FakeModel(bad), str(tmp_path), f, python=sys.executable).status == "not_proven"


def test_broken_fix_does_not_count_as_proof(tmp_path):
    f = finding(tmp_path, "    cmd = (")  # syntax error: the exploit "fails" for the wrong reason
    proof = prove(FakeModel(EXPLOIT), str(tmp_path), f, python=sys.executable)
    assert proof.status == "demonstrated"


def test_sandbox_hides_secrets_and_network(tmp_path, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_secret")
    f = finding(tmp_path, FIX)
    probe = textwrap.dedent('''
        import os, socket
        from app import greet

        def test_isolated():
            assert "PWNED_42" in greet("x; echo PWNED_$((6*7))")
            assert "GROQ_API_KEY" not in os.environ
            try:
                socket.create_connection(("1.1.1.1", 80), timeout=2)
                raise AssertionError("network reachable")
            except OSError:
                pass
    ''')
    assert prove(FakeModel(probe), str(tmp_path), f, python=sys.executable).status == "proven"


def test_relative_python_path_still_runs(tmp_path, monkeypatch):
    import os
    import sys

    from anzen.prove import resolve_python
    monkeypatch.chdir(os.path.dirname(sys.executable))
    rel = os.path.join(".", os.path.basename(sys.executable))
    assert resolve_python(rel) == os.path.abspath(sys.executable)
    assert os.path.isabs(resolve_python("python3"))

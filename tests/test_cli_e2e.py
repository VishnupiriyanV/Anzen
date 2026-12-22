import json
import os
import shutil
import subprocess

import pytest

from anzen.cli import main

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
pytestmark = pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep not installed")


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.email", "t@example.com")
    git(tmp_path, "config", "user.name", "t")
    shutil.copy(os.path.join(FIX, "app_base.py"), tmp_path / "app.py")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    shutil.copy(os.path.join(FIX, "app_head.py"), tmp_path / "app.py")
    git(tmp_path, "commit", "-qam", "add endpoints")
    return tmp_path


def test_pr_mode_reports_only_new_findings(repo, capsys):
    out = repo / "out.json"
    code = main(["scan", str(repo), "--base", "HEAD~1", "--provider", "fake",
                 "--config", os.path.join(FIX, "rules.yml"), "--json", str(out)])
    assert code == 0
    found = json.loads(out.read_text())
    # The constant `ls` call on the old line 7 is pre-existing, so it is not reported.
    assert sorted((f["rule_id"].rsplit(".", 1)[-1], f["start_line"]) for f in found) == [
        ("sql-string-format", 26), ("subprocess-shell-true", 20)]
    printed = capsys.readouterr().out
    assert "2 inline comment(s) would be posted" in printed


def test_full_scan_and_fail_on(repo):
    out = repo / "out.sarif"
    code = main(["scan", str(repo), "--provider", "off", "--fail-on", "high",
                 "--config", os.path.join(FIX, "rules.yml"), "--sarif", str(out)])
    assert code == 1  # untriaged high-severity findings block
    assert len(json.loads(out.read_text())["runs"][0]["results"]) == 3


def test_pr_cannot_ignore_its_own_code(repo):
    (repo / ".semgrepignore").write_text("app.py\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "sneaky ignore")
    out = repo / "out.json"
    main(["scan", str(repo), "--base", "HEAD~2", "--provider", "fake",
          "--config", os.path.join(FIX, "rules.yml"), "--json", str(out)])
    assert len(json.loads(out.read_text())) == 2

import json
import os
import stat

import pytest

from anzen.claude_code import ClaudeCodeError, ClaudeCodeTriager, claude_json
from anzen.models import Finding


def fake_claude(tmp_path, payload: str) -> str:
    exe = tmp_path / "claude"
    exe.write_text(f"#!/bin/sh\ncat > /dev/null\ncat <<'EOF'\n{payload}\nEOF\n")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    return str(exe)


def test_structured_output_is_parsed(tmp_path):
    exe = fake_claude(tmp_path, json.dumps({"structured_output": {"ok": True},
                                            "usage": {"input_tokens": 5}}))
    data, usage = claude_json("sys", "hi", {"type": "object"}, binary=exe)
    assert data == {"ok": True} and usage["input_tokens"] == 5


@pytest.mark.parametrize("result,status", [
    ("You've hit your usage limit · resets 3pm", 429),
    ("Not logged in · Please run /login", 401),
    ("Something else broke", 500),
])
def test_errors_map_to_status(tmp_path, result, status):
    exe = fake_claude(tmp_path, json.dumps({"is_error": True, "result": result}))
    with pytest.raises(ClaudeCodeError) as e:
        claude_json("sys", "hi", {"type": "object"}, binary=exe)
    assert e.value.status == status


def test_limit_becomes_retryable_failure(tmp_path, monkeypatch):
    exe = fake_claude(tmp_path, json.dumps({"is_error": True, "result": "usage limit reached"}))
    monkeypatch.setenv("PATH", f"{os.path.dirname(exe)}:{os.environ['PATH']}")
    v = ClaudeCodeTriager("haiku").triage(Finding("r", "a.py", 1, 1, "high", "m", context="x"))
    assert v.reasoning.startswith("Triage failed") and "429" in v.reasoning

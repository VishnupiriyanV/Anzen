"""Claude through a local Claude Code install (`claude -p`), using its login.

Meant for running Anzen or its benchmarks on a developer machine where Claude Code is
already signed in: no API key needed. Each call runs with no tools, no MCP servers, no
settings and an empty working directory, so nothing but Anzen's prompt reaches the model.
Claude Code has no temperature setting, so repeated runs can differ slightly."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile

from .models import UNCERTAIN, Verdict


class ClaudeCodeError(RuntimeError):
    """`status` is 429 for a usage limit (worth waiting for), else 500."""

    def __init__(self, message: str, status: int = 500):
        super().__init__(message)
        self.status = status


LIMIT_WORDS = ("usage limit", "rate limit", "limit reached", "overloaded", "429", "529")


def claude_json(system: str, prompt: str, schema: dict, model: str = "sonnet",
                timeout: int = 300, binary: str | None = None) -> tuple[dict, dict]:
    """One `claude -p` call with a JSON schema. Returns (structured output, usage)."""
    exe = binary or shutil.which("claude")
    if not exe:
        raise ClaudeCodeError("Claude Code (`claude`) is not installed or not on PATH")
    cmd = [exe, "-p", "--model", model, "--tools", "", "--strict-mcp-config",
           "--setting-sources", "", "--system-prompt", system, "--output-format", "json",
           "--no-session-persistence", "--json-schema", json.dumps(schema)]
    with tempfile.TemporaryDirectory(prefix="anzen-cc-") as cwd:
        try:
            run = subprocess.run(cmd, input=prompt, capture_output=True, text=True,
                                 timeout=timeout, cwd=cwd)
        except subprocess.TimeoutExpired:
            raise ClaudeCodeError("claude -p timed out")
    out = run.stdout.strip()
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        text = (out + " " + run.stderr).lower()
        raise ClaudeCodeError(f"claude -p failed: {(out or run.stderr)[:200]}",
                              429 if any(w in text for w in LIMIT_WORDS) else 500)
    if data.get("is_error") or data.get("structured_output") is None:
        text = str(data.get("result", "")).lower()
        status = 429 if any(w in text for w in LIMIT_WORDS) else 500
        if "not logged in" in text:
            status = 401
        raise ClaudeCodeError(f"claude -p error: {str(data.get('result'))[:200]}", status)
    return data["structured_output"], data.get("usage") or {}


class ClaudeCodeTriager:
    def __init__(self, model: str | None = None):
        self.model = model or "sonnet"
        self.name = f"claude-code:{self.model}"
        self.usage = {"input_tokens": 0, "output_tokens": 0, "requests": 0}

    def triage(self, finding) -> Verdict:
        from .triage import SYSTEM_PROMPT, VERDICT_SCHEMA, build_prompt, parse_verdict
        try:
            data, usage = claude_json(SYSTEM_PROMPT, build_prompt(finding), VERDICT_SCHEMA,
                                      self.model)
        except ClaudeCodeError as e:
            if e.status in (429, 500):
                return Verdict(UNCERTAIN, 0.0, f"Triage failed: API error {e.status}.")
            return Verdict(UNCERTAIN, 0.0, "Triage failed: request rejected.")
        self.usage["requests"] += 1
        self.usage["input_tokens"] += (usage.get("input_tokens") or 0) + \
            (usage.get("cache_read_input_tokens") or 0) + (usage.get("cache_creation_input_tokens") or 0)
        self.usage["output_tokens"] += usage.get("output_tokens") or 0
        return parse_verdict(json.dumps(data))

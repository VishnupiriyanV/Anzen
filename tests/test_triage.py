import json
from types import SimpleNamespace

from anzen.models import Finding
from anzen.triage import ClaudeTriager, build_prompt


class FakeMessages:
    def __init__(self, payload, stop="end_turn"):
        self.payload, self.stop, self.calls = payload, stop, []

    def create(self, **kw):
        self.calls.append(kw)
        return SimpleNamespace(
            stop_reason=self.stop,
            usage=SimpleNamespace(input_tokens=100, output_tokens=20),
            content=[SimpleNamespace(type="text", text=json.dumps(self.payload))])


def triager(payload, stop="end_turn"):
    msgs = FakeMessages(payload, stop)
    return ClaudeTriager(client=SimpleNamespace(beta=SimpleNamespace(messages=msgs))), msgs


F = Finding("r", "a.py", 3, 3, "high", "m", code="os.system(x)", context=">>    3 | os.system(x)")


def test_parses_structured_verdict_and_sends_schema():
    t, msgs = triager({"verdict": "true_positive", "confidence": 0.8,
                       "reasoning": "x from request", "fix": "subprocess.run([x])\n"})
    v = t.triage(F)
    assert (v.verdict, v.confidence, v.fix) == ("true_positive", 0.8, "subprocess.run([x])")
    call = msgs.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["output_config"]["format"]["type"] == "json_schema"
    assert t.usage == {"input_tokens": 100, "output_tokens": 20, "requests": 1}


def test_fix_dropped_unless_true_positive():
    t, _ = triager({"verdict": "false_positive", "confidence": 0.9, "reasoning": "const",
                    "fix": "whatever"})
    assert t.triage(F).fix == ""


def test_refusal_becomes_uncertain():
    t, _ = triager({}, stop="refusal")
    assert t.triage(F).verdict == "uncertain"


def test_code_is_wrapped_as_untrusted():
    assert "<untrusted_code>" in build_prompt(F)


# --- OpenAI-compatible providers (Groq, Gemini, OpenAI, Ollama) ---------------------------

import httpx2 as httpx  # noqa: E402  (installed with the openai SDK)
import openai  # noqa: E402
import pytest  # noqa: E402

from anzen.triage import OpenAICompatTriager, make_triager, resolve_provider  # noqa: E402


def bad_request():
    req = httpx.Request("POST", "https://example.test")
    return openai.BadRequestError("unsupported", response=httpx.Response(400, request=req), body=None)


class FakeChat:
    def __init__(self, payload, reject=()):
        self.payload, self.reject, self.calls = payload, set(reject), []

    def create(self, **kw):
        self.calls.append(kw)
        if "reasoning_effort" in kw and "effort" in self.reject:
            raise bad_request()
        if kw["response_format"]["type"] == "json_schema" and "schema" in self.reject:
            raise bad_request()
        msg = SimpleNamespace(content=json.dumps(self.payload), refusal=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")],
                               usage=SimpleNamespace(prompt_tokens=50, completion_tokens=10))


def compat(payload, reject=(), effort=None):
    chat = FakeChat(payload, reject)
    client = SimpleNamespace(chat=SimpleNamespace(completions=chat))
    return OpenAICompatTriager("groq", effort=effort, client=client), chat


def test_groq_default_model_and_strict_schema():
    t, chat = compat({"verdict": "false_positive", "confidence": 0.7, "reasoning": "const",
                      "fix": ""})
    assert t.triage(F).verdict == "false_positive"
    call = chat.calls[0]
    assert call["model"] == "openai/gpt-oss-120b"
    assert call["response_format"]["json_schema"]["strict"] is True
    assert t.usage["requests"] == 1


def test_unsupported_options_are_dropped_once():
    t, chat = compat({"verdict": "uncertain", "confidence": 0.5, "reasoning": "r", "fix": ""},
                     reject={"effort", "schema"}, effort="high")
    assert t.triage(F).verdict == "uncertain"
    assert t.triage(F).verdict == "uncertain"
    assert chat.calls[-1]["response_format"] == {"type": "json_object"}
    assert "reasoning_effort" not in chat.calls[-1]
    assert len(chat.calls) == 4  # 2 rejected, then 1 per finding


def test_garbage_output_is_uncertain():
    t, chat = compat({})
    chat.payload = ["not", "an", "object"]
    assert t.triage(F).verdict == "uncertain"


def test_auto_prefers_free_providers(monkeypatch):
    for k in ("GROQ_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    assert resolve_provider("auto") == "off"
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    assert resolve_provider("auto") == "gemini"
    monkeypatch.setenv("GROQ_API_KEY", "x")
    assert resolve_provider("auto") == "groq"


def test_missing_key_is_reported(monkeypatch):
    from anzen.triage import MissingCredentials
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("ANZEN_API_KEY", raising=False)
    with pytest.raises(MissingCredentials):
        make_triager("groq")


def test_json_generation_failure_is_retried_not_treated_as_unsupported():
    req = httpx.Request("POST", "https://example.test")
    gen_fail = openai.BadRequestError(
        "Failed to generate JSON", response=httpx.Response(400, request=req),
        body={"error": {"code": "json_validate_failed"}})
    t, chat = compat({"verdict": "true_positive", "confidence": 0.8, "reasoning": "r",
                      "fix": "", "evidence_lines": []})
    real_create, fails = chat.create, [gen_fail]

    def flaky(**kw):
        if fails:
            chat.calls.append(kw)
            raise fails.pop()
        return real_create(**kw)
    chat.create = flaky
    assert t.triage(F).verdict == "true_positive"
    assert t._strict_schema is True  # the schema option was kept

    fails[:] = [gen_fail] * 2  # third try uses plain JSON mode for this request
    assert t.triage(F).verdict == "true_positive"
    assert chat.calls[-1]["response_format"] == {"type": "json_object"}
    assert t._strict_schema is True

    fails[:] = [gen_fail] * 5
    v = t.triage(F)
    assert v.verdict == "uncertain" and v.reasoning.startswith("Triage failed")

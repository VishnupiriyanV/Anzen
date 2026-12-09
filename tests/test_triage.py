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

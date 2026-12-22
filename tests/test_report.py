from anzen.models import FALSE_POSITIVE, TRUE_POSITIVE, UNCERTAIN, Finding, Verdict
from anzen.report import inline_comments, sarif, summary_markdown


def make(line, end=None, verdict=TRUE_POSITIVE, fix="", sev="high", path="a.py"):
    f = Finding("r.cmd-injection", path, line, end or line, sev, "msg", code=f"code{line}")
    f.verdict = Verdict(verdict, 0.9, "because", fix=fix)
    return f


def test_comment_only_on_added_lines():
    changed = {"a.py": {10, 11}}
    comments = inline_comments([make(10), make(30)], changed)
    assert [c["line"] for c in comments] == [10]


def test_false_positive_gets_no_inline_comment_but_stays_in_summary():
    fp = make(10, verdict=FALSE_POSITIVE)
    assert inline_comments([fp], {"a.py": {10}}) == []
    md = summary_markdown([fp], triager="t", scope="s")
    assert "Likely false positive (1)" in md and "a.py:10" in md


def test_suggestion_only_when_every_flagged_line_was_added():
    whole = make(10, 12, fix="safe()")
    partial = make(20, 22, fix="safe()")
    c1, c2 = inline_comments([whole, partial], {"a.py": {10, 11, 12, 21}})
    assert "```suggestion" in c1["body"] and (c1["start_line"], c1["line"]) == (10, 12)
    assert "```suggestion" not in c2["body"] and "start_line" not in c2 and c2["line"] == 21


def test_uncertain_is_commented():
    assert len(inline_comments([make(5, verdict=UNCERTAIN)], {"a.py": {5}})) == 1


def test_sarif_downgrades_false_positive_without_suppressing():
    out = sarif([make(1, verdict=FALSE_POSITIVE), make(2)])
    results = out["runs"][0]["results"]
    assert [r["level"] for r in results] == ["note", "error"]
    assert all("suppressions" not in r for r in results)


def test_fence_survives_backticks_in_fix():
    c = inline_comments([make(1, fix="x = '```'")], {"a.py": {1}})[0]
    assert "````suggestion" in c["body"]


def test_summary_says_when_no_model_checked():
    f = make(10, verdict=UNCERTAIN)
    assert "Semgrep only" in summary_markdown([f], triager="off", scope="s")
    assert "could not be reached" in summary_markdown([f], triager="unavailable", scope="s")
    assert "Semgrep only" not in summary_markdown([f], triager="groq:m", scope="s")

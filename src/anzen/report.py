"""Turn triaged findings into a PR summary, inline review comments and SARIF."""

from __future__ import annotations

from . import __version__
from .models import FALSE_POSITIVE, TRUE_POSITIVE, UNCERTAIN, Finding

SUMMARY_MARKER = "<!-- anzen:summary -->"
SEVERITY_ICON = {"high": "🔴", "medium": "🟠", "low": "🟡"}
VERDICT_LABEL = {TRUE_POSITIVE: "Likely real", UNCERTAIN: "Needs a human look",
                 FALSE_POSITIVE: "Likely false positive"}


def finding_marker(f: Finding) -> str:
    return f"<!-- anzen:{f.fingerprint} -->"


def _verdict(f: Finding) -> str:
    return f.verdict.verdict if f.verdict else UNCERTAIN


def group(findings: list[Finding]) -> dict[str, list[Finding]]:
    out = {TRUE_POSITIVE: [], UNCERTAIN: [], FALSE_POSITIVE: []}
    for f in findings:
        out[_verdict(f)].append(f)
    for items in out.values():
        items.sort(key=lambda f: (-{"high": 3, "medium": 2, "low": 1}[f.severity], f.path, f.start_line))
    return out


def _fence(code: str, lang: str = "") -> str:
    ticks = "```"
    while ticks in code:
        ticks += "`"
    return f"{ticks}{lang}\n{code}\n{ticks}"


PROOF_LABEL = {
    "proven": "✅ **Proven:** an exploit test passes on this code and fails with the "
              "suggested fix.",
    "demonstrated": "⚠️ **Exploit test passes**, but it could not be checked against a fix",
}


def _proof_status(f: Finding) -> str:
    return getattr(f.proof, "status", "") if f.proof is not None else ""


def _row(f: Finding, link_base: str | None) -> str:
    loc = f"{f.path}:{f.start_line}"
    if link_base:
        loc = f"[{loc}]({link_base}/{f.path}#L{f.start_line})"
    conf = f" ({f.verdict.confidence:.0%})" if f.verdict and f.verdict.confidence else ""
    reason = (f.verdict.reasoning if f.verdict else "").replace("\n", " ").replace("|", "\\|")
    if _proof_status(f) == "proven":
        reason = "✅ **proven by an exploit test.** " + reason
    return f"| {SEVERITY_ICON[f.severity]} {f.severity} | `{f.short_rule}` | {loc} | {reason}{conf} |"


def summary_markdown(findings: list[Finding], *, triager: str, scope: str,
                     link_base: str | None = None) -> str:
    g = group(findings)
    real, unsure, fp = g[TRUE_POSITIVE], g[UNCERTAIN], g[FALSE_POSITIVE]
    lines = [SUMMARY_MARKER, "## Anzen security review", ""]
    if not findings:
        lines.append(f"No Semgrep findings in {scope}.")
    else:
        lines.append(f"Semgrep reported **{len(findings)}** finding(s) in {scope}. "
                     f"Triage ({triager}): **{len(real)} likely real**, "
                     f"**{len(unsure)} need a human look**, {len(fp)} likely false positive.")
        if triager == "off":
            lines += ["", "> **Semgrep only: no model checked these findings.** Add an `api-key` "
                      "to have a language model triage them."]
        elif triager == "unavailable":
            lines += ["", "> **Semgrep only: the model could not be reached** (check the API key "
                      "and provider), so these findings are not triaged."]
        header = ["", "| Severity | Rule | Location | Why |", "|---|---|---|---|"]
        for title, items in ((VERDICT_LABEL[TRUE_POSITIVE], real),
                             (VERDICT_LABEL[UNCERTAIN], unsure)):
            if items:
                lines += ["", f"### {title} ({len(items)})", *header[1:],
                          *(_row(f, link_base) for f in items)]
        if fp:
            lines += ["", f"<details><summary>{VERDICT_LABEL[FALSE_POSITIVE]} ({len(fp)}): "
                      "still listed, check if unsure</summary>", "", *header[1:],
                      *(_row(f, link_base) for f in fp), "", "</details>"]
    lines += ["", f"<sub>Anzen {__version__}. Verdicts come from a language model and can be "
              "wrong; nothing is hidden because of them.</sub>"]
    return "\n".join(lines)


def comment_body(f: Finding, with_suggestion: bool) -> str:
    v = f.verdict
    label = VERDICT_LABEL[_verdict(f)]
    conf = f", {v.confidence:.0%} confident" if v and v.confidence else ""
    parts = [f"**{SEVERITY_ICON[f.severity]} {label}{conf}: `{f.short_rule}`**", "",
             f"> {f.message}", ""]
    if v and v.reasoning:
        parts += [v.reasoning, ""]
    status = _proof_status(f)
    if status in PROOF_LABEL:
        detail = "" if status == "proven" else f" ({f.proof.detail})."
        parts += [PROOF_LABEL[status] + detail, "",
                  "<details><summary>Exploit test</summary>", "", _fence(f.proof.test, "python"),
                  "", "</details>", ""]
    if with_suggestion and v and v.fix:
        parts += [_fence(v.fix, "suggestion"), ""]
    elif v and v.fix:
        parts += ["Suggested fix:", _fence(v.fix), ""]
    if f.cwe:
        parts.append(f"<sub>{'; '.join(f.cwe)} · rule `{f.rule_id}`</sub>")
    parts.append(finding_marker(f))
    return "\n".join(parts)


def inline_comments(findings: list[Finding], changed: dict[str, set[int]]) -> list[dict]:
    """Review comments for findings worth a reviewer's attention, placed on added lines.

    GitHub rejects a review comment on a line outside the diff, so only findings whose
    lines were added get one; the rest stay in the summary. A ```suggestion block
    replaces exactly start_line..line, so it is offered only when every flagged
    line was added.
    """
    comments = []
    for f in findings:
        if _verdict(f) == FALSE_POSITIVE:
            continue
        added = changed.get(f.path, set())
        flagged = range(f.start_line, f.end_line + 1)
        touched = [n for n in flagged if n in added]
        if not touched:
            continue
        whole = len(touched) == len(flagged)
        c = {"path": f.path, "side": "RIGHT", "body": comment_body(f, with_suggestion=whole)}
        if whole and f.end_line > f.start_line:
            c.update(start_line=f.start_line, start_side="RIGHT", line=f.end_line)
        else:
            c["line"] = f.end_line if whole else touched[-1]
        comments.append(c)
    return comments


def sarif(findings: list[Finding]) -> dict:
    level = {"high": "error", "medium": "warning", "low": "note"}
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule_id, {"id": f.rule_id, "shortDescription": {"text": f.short_rule},
                                     "properties": {"tags": f.cwe}})
        v = f.verdict
        results.append({
            "ruleId": f.rule_id,
            # A likely false positive is downgraded, never suppressed.
            "level": "note" if v and v.is_false_positive else level[f.severity],
            "message": {"text": f.message + (f"\n\nAnzen: {VERDICT_LABEL[v.verdict]}. {v.reasoning}"
                                             if v else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": f.start_line, "endLine": f.end_line}}}],
            "partialFingerprints": {"anzen/v1": f.fingerprint},
            "properties": {"anzen": {"verdict": _verdict(f),
                                     "confidence": v.confidence if v else 0.0}},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Anzen", "version": __version__,
                                      "informationUri": "https://github.com/VishnupiriyanV/Anzen",
                                      "rules": list(rules.values())}},
                  "results": results}],
    }


def findings_json(findings: list[Finding]) -> list[dict]:
    out = []
    for f in findings:
        v = f.verdict
        out.append({"rule_id": f.rule_id, "path": f.path, "start_line": f.start_line,
                    "end_line": f.end_line, "severity": f.severity, "message": f.message,
                    "cwe": f.cwe, "fingerprint": f.fingerprint,
                    "verdict": _verdict(f), "confidence": v.confidence if v else 0.0,
                    "reasoning": v.reasoning if v else "", "fix": v.fix if v else "",
                    "proof": _proof_status(f) or None})
    return out

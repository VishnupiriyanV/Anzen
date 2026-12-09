"""anzen scan: Semgrep, then LLM triage, then a report or a PR review."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .context import build_context
from .diff import changed_lines
from .models import FALSE_POSITIVE, SEVERITY_ORDER, UNCERTAIN, Verdict
from .report import findings_json, inline_comments, sarif, summary_markdown
from .scanner import DEFAULT_CONFIGS, ScanError, filter_to_changes, run_semgrep
from .triage import DEFAULT_EFFORT, DEFAULT_MODEL, make_triager, triage_all


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="anzen", description=__doc__)
    p.add_argument("--version", action="version", version=f"anzen {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a repository or the changes on a branch")
    s.add_argument("path", nargs="?", default=".", help="repository root (default: .)")
    s.add_argument("--base", help="only report findings on lines added since this git ref "
                   "(in GitHub Actions PR runs, defaults to the PR base)")
    s.add_argument("--head", default="HEAD", help="git ref the changes end at (default: HEAD)")
    s.add_argument("--config", action="append", dest="configs",
                   help=f"Semgrep config, repeatable (default: {' '.join(DEFAULT_CONFIGS)})")
    s.add_argument("--triage", choices=["claude", "fake", "off"], default="claude",
                   help="who judges findings (default: claude; fake is for tests)")
    s.add_argument("--model", default=os.environ.get("ANZEN_MODEL", DEFAULT_MODEL))
    s.add_argument("--effort", default=os.environ.get("ANZEN_EFFORT", DEFAULT_EFFORT),
                   choices=["low", "medium", "high", "xhigh", "max"])
    s.add_argument("--max-findings", type=int, default=50,
                   help="triage at most this many findings, highest severity first (default: 50)")
    s.add_argument("--workers", type=int, default=4, help="parallel triage requests")
    s.add_argument("--fail-on", choices=["never", "low", "medium", "high"], default="never",
                   help="exit 1 if a finding at this severity or above is not a likely false positive")
    s.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
    s.add_argument("--json", metavar="FILE", help="write findings and verdicts as JSON")
    s.add_argument("--markdown", metavar="FILE", help="write the summary as Markdown")
    s.add_argument("--github", action="store_true",
                   help="post the summary and inline comments to the pull request "
                   "(needs GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_EVENT_PATH)")
    return p.parse_args(argv)


def log(msg: str) -> None:
    print(f"anzen: {msg}", file=sys.stderr)


def scan(args: argparse.Namespace) -> int:
    root = os.path.abspath(args.path)
    configs = args.configs or DEFAULT_CONFIGS

    pr = None
    if args.github:
        from .github import pr_from_event
        pr = pr_from_event()
        if pr is None:
            log("--github: not a pull_request event, so results go to the job log only")
        elif args.base is None:
            args.base = pr[2]
            args.head = pr[1]

    changed: dict[str, set[int]] = {}
    if args.base:
        changed = changed_lines(root, args.base, args.head)
        targets = [p for p in changed if os.path.isfile(os.path.join(root, p))]
        scope = f"the {len(targets)} file(s) changed since `{args.base[:12]}`"
        log(f"{len(targets)} changed file(s) to scan")
    else:
        targets = None
        scope = "the repository"

    try:
        findings = run_semgrep(root, targets, configs)
    except ScanError as e:
        log(str(e))
        return 2
    if args.base:
        findings = filter_to_changes(findings, changed)
    log(f"{len(findings)} finding(s) after scanning")

    findings.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
    for f in findings[:args.max_findings]:
        f.context = build_context(root, f)

    triager_name, triager = args.triage, None
    try:
        triager = make_triager(args.triage, args.model, args.effort)
        triager_name = triager.name
        triage_all(triager, findings, workers=args.workers, limit=args.max_findings)
    except Exception as e:  # noqa: BLE001 - no credentials, bad key, etc.: report untriaged
        if args.triage != "claude":
            raise
        log(f"triage unavailable ({type(e).__name__}: {e}); reporting Semgrep results as is")
        triager_name = "off: no Claude credentials"
        for f in findings:
            f.verdict = Verdict(UNCERTAIN, 0.0, "Not triaged: no Claude credentials.")
    usage = getattr(triager, "usage", None)
    if usage and usage["requests"]:
        log(f"triage used {usage['requests']} request(s), {usage['input_tokens']} input and "
            f"{usage['output_tokens']} output tokens")

    link_base = None
    if os.environ.get("GITHUB_REPOSITORY") and pr:
        link_base = f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/" \
                    f"{os.environ['GITHUB_REPOSITORY']}/blob/{pr[1]}"
    summary = summary_markdown(findings, triager=triager_name, scope=scope, link_base=link_base)
    comments = inline_comments(findings, changed)

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(sarif(findings), fh, indent=2)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(findings_json(findings), fh, indent=2)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(summary + "\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(summary + "\n")

    if args.github and pr:
        from .github import GitHub
        token, repo = os.environ.get("GITHUB_TOKEN"), os.environ.get("GITHUB_REPOSITORY")
        if not token or not repo:
            log("--github needs GITHUB_TOKEN and GITHUB_REPOSITORY")
            return 2
        from .github import GitHubError
        gh = GitHub(token, repo)
        try:
            gh.upsert_summary(pr[0], summary)
            seen = gh.existing_markers(pr[0])
            fresh = [c for c in comments if c["body"].rsplit("\n", 1)[-1] not in seen]
            posted = gh.post_review(pr[0], pr[1], fresh)
            log(f"posted summary and {posted} new inline comment(s) to PR #{pr[0]}")
        except GitHubError as e:
            # Pull requests from forks get a read-only token: keep the job-log summary.
            log(f"could not comment on the pull request ({e}); summary is in the job log")
            print(summary)
    else:
        print(summary)
        if comments:
            print(f"\n---\n{len(comments)} inline comment(s) would be posted:\n")
            for c in comments:
                where = f"{c['path']}:{c.get('start_line', c['line'])}-{c['line']}"
                print(f"=== {where}\n{c['body']}\n")

    if args.fail_on != "never":
        blocking = [f for f in findings if f.at_least(args.fail_on)
                    and not (f.verdict and f.verdict.verdict == FALSE_POSITIVE)]
        if blocking:
            log(f"{len(blocking)} finding(s) at {args.fail_on} severity or above: failing")
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command == "scan":
        return scan(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())

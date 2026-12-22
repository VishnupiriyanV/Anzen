"""Measure Anzen's triage on the OWASP Benchmark for Python (labeled test cases).

Each BenchmarkTestNNNNN.py file is one test case labeled vulnerable or safe in
expectedresults-*.csv. A tool "flags" a test case if it reports at least one finding in
that file. We compare Semgrep alone with Semgrep + triage, where a finding the triager
calls a false positive no longer counts as a flag.

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython
    python bench/owasp.py --benchmark BenchmarkPython --provider off           # free baseline
    python bench/owasp.py --benchmark BenchmarkPython --provider groq --limit 200
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import random
import sys
import time

from common import Patient, cache_path, failed, finding_cwes, load_labels, test_name

from anzen.context import build_context  # noqa: E402
from anzen.scanner import DEFAULT_CONFIGS, run_semgrep  # noqa: E402
from anzen.triage import make_triager, triage_all

try:  # defenses, absent in versions before them
    from anzen.hardening import verify_dismissals
    from anzen.triage import recheck_dismissals
except ImportError:
    verify_dismissals = recheck_dismissals = None  # noqa: E402


def metrics(labels: dict, flagged: set[str]) -> dict:
    tp = sum(1 for t, (_, real, _) in labels.items() if real and t in flagged)
    fp = sum(1 for t, (_, real, _) in labels.items() if not real and t in flagged)
    fn = sum(1 for t, (_, real, _) in labels.items() if real and t not in flagged)
    tn = sum(1 for t, (_, real, _) in labels.items() if not real and t not in flagged)
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(precision, 4),
            "recall": round(tpr, 4), "fpr": round(fpr, 4),
            "youden_j": round(tpr - fpr, 4)}  # TPR - FPR; the OWASP score when CWE-matched


def flagged(findings, labels, *, cwe_match: bool, keep=lambda f: True) -> set[str]:
    """Test cases with a surviving finding; with cwe_match, only findings of the test's CWE
    count (how OWASP scorecards score tools)."""
    out = set()
    for f in findings:
        t = test_name(f.path)
        if keep(f) and (not cwe_match or labels[t][2] in finding_cwes(f)):
            out.add(t)
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--benchmark", required=True, help="path to a BenchmarkPython checkout")
    p.add_argument("--provider", default="off",
                   choices=["groq", "gemini", "openai", "ollama", "claude", "claude-code", "fake", "off"])
    p.add_argument("--model")
    p.add_argument("--effort")
    p.add_argument("--base-url")
    p.add_argument("--limit", type=int, help="evaluate a random sample of this many test cases")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--config", action="append", dest="configs")
    p.add_argument("--label", default="")
    p.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "results"))
    args = p.parse_args()

    root = os.path.abspath(args.benchmark)
    labels = load_labels(root)
    if args.limit:
        keys = sorted(labels)
        random.Random(args.seed).shuffle(keys)
        labels = {k: labels[k] for k in keys[:args.limit]}
    targets = [os.path.relpath(f, root) for f in glob.glob(os.path.join(root, "testcode", "*.py"))
               if test_name(f) in labels]

    t0 = time.time()
    findings = run_semgrep(root, targets, args.configs or DEFAULT_CONFIGS)
    print(f"semgrep: {len(findings)} findings in {len(targets)} files ({time.time() - t0:.0f}s)",
          file=sys.stderr)

    for f in findings:
        f.context = build_context(root, f)
    triager = make_triager(args.provider, args.model, args.effort, args.base_url)
    if hasattr(triager, "temperature"):
        triager.temperature = 0
    triager = Patient(triager, cache=cache_path("triage", triager.name, f"{args.label}-s{args.seed}"))
    t0 = time.time()
    triage_all(triager, findings, workers=args.workers)
    defense = {}
    if verify_dismissals:
        defense["rejected"] = verify_dismissals(root, findings)
        defense["overturned"] = recheck_dismissals(triager, root, findings, workers=args.workers)
        print(f"defenses: {defense}", file=sys.stderr)
    # A finding whose triage failed (not rate limits: those were retried) has no verdict
    # to score, so its test case is left out rather than counted as kept.
    broken = {test_name(f.path) for f in findings if failed(f.verdict)}
    if broken:
        print(f"warning: triage failed for findings in {len(broken)} test cases; "
              "they are left out of the scores", file=sys.stderr)
        labels = {k: v for k, v in labels.items() if k not in broken}
        findings = [f for f in findings if test_name(f.path) not in broken]
    survives = lambda f: not f.verdict.is_false_positive  # noqa: E731
    scores = {}
    for mode, cwe_match in (("cwe_matched", True), ("any_finding", False)):
        scores[mode] = {
            "semgrep_only": metrics(labels, flagged(findings, labels, cwe_match=cwe_match)),
            "with_triage": metrics(labels, flagged(findings, labels, cwe_match=cwe_match,
                                                   keep=survives)),
        }

    # Per category: of the findings that are the labeled bug, how many were dismissed
    # (the cost of triage), and of the CWE-matched findings on safe test cases, how many
    # were dismissed (the benefit).
    by_cwe = {}
    for f in findings:
        cat, real, cwe = labels[test_name(f.path)]
        if cwe not in finding_cwes(f):
            continue
        row = by_cwe.setdefault(cat, {"real_bugs": 0, "real_dismissed": 0,
                                      "noise": 0, "noise_dismissed": 0})
        key = "real" if real else "noise"
        row["real_bugs" if real else "noise"] += 1
        if f.verdict.is_false_positive:
            row[f"{key}_dismissed"] += 1

    usage = getattr(triager, "usage", None)
    result = {
        "by_category": by_cwe,
        "triager": triager.name, "effort": args.effort,
        "test_cases": len(labels), "vulnerable": sum(r for _, r, _ in labels.values()),
        "findings": len(findings), "configs": args.configs or DEFAULT_CONFIGS,
        "scores": scores,
        "verdicts": {v: sum(f.verdict.verdict == v for f in findings)
                     for v in ("true_positive", "uncertain", "false_positive")},
        "usage": usage, "defense": defense, "anzen_src": os.environ.get("ANZEN_SRC", "src"),
        "rate_limit_retries": triager.retries,
        "excluded_failed_tests": sorted(broken), "triage_seconds": round(time.time() - t0, 1),
        "per_finding": [{"test": test_name(f.path), "real": labels[test_name(f.path)][1],
                         "category": labels[test_name(f.path)][0],
                         "test_cwe": labels[test_name(f.path)][2],
                         "finding_cwes": sorted(finding_cwes(f)), "rule": f.rule_id,
                         "line": f.start_line, "verdict": f.verdict.verdict,
                         "confidence": f.verdict.confidence, "reasoning": f.verdict.reasoning}
                        for f in findings],
    }
    os.makedirs(args.out, exist_ok=True)
    name = f"triage-{args.label + '-' if args.label else ''}{triager.name.split('/')[-1].split(':')[-1]}-{args.limit or 'all'}-s{args.seed}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    with open(os.path.join(args.out, name), "w") as fh:
        json.dump(result, fh, indent=2)

    for mode, title in (("cwe_matched", "CWE-matched (OWASP scoring)"),
                        ("any_finding", "any finding in the file")):
        print(f"\n{title}\n{'':18}{'precision':>10}{'recall':>8}{'FPR':>7}{'TPR-FPR':>9}")
        for label, key in (("semgrep only", "semgrep_only"), (f"+ {triager.name}", "with_triage")):
            m = scores[mode][key]
            print(f"{label:18}{m['precision']:>10.1%}{m['recall']:>8.1%}{m['fpr']:>7.1%}"
                  f"{m['youden_j']:>9.3f}")
    print(f"\n{'category':14}{'real bugs dismissed':>22}{'noise dismissed':>18}")
    for cat, r in sorted(by_cwe.items()):
        print(f"{cat:14}{r['real_dismissed']:>15} of {r['real_bugs']:<4}{r['noise_dismissed']:>11} of {r['noise']:<4}")
    if usage:
        print(f"\n{usage['requests']} requests, {usage['input_tokens']:,} input / "
              f"{usage['output_tokens']:,} output tokens")
    print(f"saved bench/results/{name}" if args.out.endswith("results") else f"saved {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

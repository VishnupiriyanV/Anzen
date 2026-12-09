"""Measure Anzen's triage on the OWASP Benchmark for Python (labeled test cases).

Each BenchmarkTestNNNNN.py file is one test case labeled vulnerable or safe in
expectedresults-*.csv. A tool "flags" a test case if it reports at least one finding in
that file. We compare Semgrep alone with Semgrep + triage, where a finding the triager
calls a false positive no longer counts as a flag.

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython
    python bench/owasp.py --benchmark BenchmarkPython --triage off           # free baseline
    python bench/owasp.py --benchmark BenchmarkPython --triage claude --limit 200
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from anzen.context import build_context  # noqa: E402
from anzen.scanner import DEFAULT_CONFIGS, run_semgrep  # noqa: E402
from anzen.triage import make_triager, triage_all  # noqa: E402


def load_labels(bench: str) -> dict[str, tuple[str, bool]]:
    path = sorted(glob.glob(os.path.join(bench, "expectedresults-*.csv")))[-1]
    labels = {}
    with open(path, newline="") as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#"):
                continue
            labels[row[0].strip()] = (row[1].strip(), row[2].strip().lower() == "true")
    return labels


def metrics(labels: dict, flagged: set[str]) -> dict:
    tp = sum(1 for t, (_, real) in labels.items() if real and t in flagged)
    fp = sum(1 for t, (_, real) in labels.items() if not real and t in flagged)
    fn = sum(1 for t, (_, real) in labels.items() if real and t not in flagged)
    tn = sum(1 for t, (_, real) in labels.items() if not real and t not in flagged)
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(precision, 4),
            "recall": round(tpr, 4), "fpr": round(fpr, 4),
            "owasp_score": round(tpr - fpr, 4)}  # Youden's J, what OWASP scorecards plot


def test_name(path: str) -> str:
    return os.path.splitext(os.path.basename(path))[0]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--benchmark", required=True, help="path to a BenchmarkPython checkout")
    p.add_argument("--triage", choices=["claude", "fake", "off"], default="off")
    p.add_argument("--model", default="claude-opus-5-5")
    p.add_argument("--effort", default="high")
    p.add_argument("--limit", type=int, help="evaluate a random sample of this many test cases")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--config", action="append", dest="configs")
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
    baseline = metrics(labels, {test_name(f.path) for f in findings})

    for f in findings:
        f.context = build_context(root, f)
    triager = make_triager(args.triage, args.model, args.effort)
    t0 = time.time()
    triage_all(triager, findings, workers=args.workers)
    kept = {test_name(f.path) for f in findings if not f.verdict.is_false_positive}
    triaged = metrics(labels, kept)

    usage = getattr(triager, "usage", None)
    result = {
        "triager": triager.name, "effort": args.effort if args.triage == "claude" else None,
        "test_cases": len(labels), "vulnerable": sum(r for _, r in labels.values()),
        "findings": len(findings), "configs": args.configs or DEFAULT_CONFIGS,
        "semgrep_only": baseline, "with_triage": triaged,
        "verdicts": {v: sum(f.verdict.verdict == v for f in findings)
                     for v in ("true_positive", "uncertain", "false_positive")},
        "usage": usage, "triage_seconds": round(time.time() - t0, 1),
        "per_finding": [{"test": test_name(f.path), "real": labels[test_name(f.path)][1],
                         "category": labels[test_name(f.path)][0], "rule": f.rule_id,
                         "line": f.start_line, "verdict": f.verdict.verdict,
                         "confidence": f.verdict.confidence, "reasoning": f.verdict.reasoning}
                        for f in findings],
    }
    os.makedirs(args.out, exist_ok=True)
    name = f"{args.triage}-{args.limit or 'all'}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    with open(os.path.join(args.out, name), "w") as fh:
        json.dump(result, fh, indent=2)

    print(f"\n{'':14}{'precision':>10}{'recall':>8}{'FPR':>7}{'score':>7}")
    for label, m in (("semgrep only", baseline), (f"+ {triager.name}", triaged)):
        print(f"{label:14}{m['precision']:>10.1%}{m['recall']:>8.1%}{m['fpr']:>7.1%}"
              f"{m['owasp_score']:>7.3f}")
    if usage:
        print(f"\n{usage['requests']} requests, {usage['input_tokens']:,} input / "
              f"{usage['output_tokens']:,} output tokens")
    print(f"saved bench/results/{name}" if args.out.endswith("results") else f"saved {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

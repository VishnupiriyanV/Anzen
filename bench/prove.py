"""How often can Anzen prove a real bug, and does it ever "prove" a non-bug?

Takes CWE-matched Semgrep findings from vulnerable test cases (real bugs) and from safe
test cases (Semgrep's false positives in OWASP scoring), triages them, and runs the
prover on every finding the triager keeps as true_positive. A proof on a safe test case
is a false proof: that number has to stay at zero for "proven" to mean anything.

    python bench/prove.py --benchmark ../bench-data/BenchmarkPython \\
        --python ../bench-data/appvenv/bin/python --limit 15
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from collections import Counter

from common import Patient, cache_path, finding_cwes, load_labels, test_name

from anzen.context import build_context
from anzen.hardening import verify_dismissals
from anzen.prove import prove, sandbox_available
from anzen.scanner import DEFAULT_CONFIGS, run_semgrep
from anzen.triage import make_triager, recheck_dismissals, triage_all


def pick(bench, labels, want_real: bool, n: int, seed: int):
    tests = sorted(t for t, (_, real, _) in labels.items() if real == want_real)
    random.Random(seed).shuffle(tests)
    out = {}
    for i in range(0, len(tests), 100):
        if len(out) >= n:
            break
        rel = [os.path.join("testcode", t + ".py") for t in tests[i:i + 100]]
        for f in run_semgrep(bench, rel, DEFAULT_CONFIGS):
            t = test_name(f.path)
            if t not in out and labels[t][2] in finding_cwes(f) and len(out) < n:
                out[t] = f
    return list(out.values())


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--benchmark", required=True)
    p.add_argument("--python", required=True, help="interpreter with the app's dependencies")
    p.add_argument("--provider", default="groq")
    p.add_argument("--model")
    p.add_argument("--limit", type=int, default=15, help="findings per group")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "results"))
    args = p.parse_args()
    if not sandbox_available():
        print("bubblewrap (bwrap) is needed to run generated tests", file=sys.stderr)
        return 2

    bench = os.path.abspath(args.benchmark)
    labels = load_labels(bench)
    groups = {"vulnerable": pick(bench, labels, True, args.limit, args.seed),
              "safe": pick(bench, labels, False, args.limit, args.seed)}
    triager = make_triager(args.provider, args.model)
    if hasattr(triager, "temperature"):
        triager.temperature = 0
    patient = Patient(triager, cache=cache_path("prove", triager.name, "defended"))

    rows = []
    for group, findings in groups.items():
        for f in findings:
            f.context = build_context(bench, f)
        triage_all(patient, findings, workers=args.workers)
        verify_dismissals(bench, findings)
        recheck_dismissals(patient, bench, findings, workers=args.workers)
        for f in findings:
            row = {"group": group, "test": test_name(f.path), "category": labels[test_name(f.path)][0],
                   "rule": f.rule_id, "verdict": f.verdict.verdict, "has_fix": bool(f.verdict.fix)}
            if f.verdict.verdict == "true_positive":
                t0 = time.time()
                pr = prove(triager, bench, f, python=args.python)
                row.update(proof=pr.status, detail=pr.detail, test_code=pr.test,
                           explanation=pr.explanation, seconds=round(time.time() - t0, 1))
                print(f"{group:10} {row['test']} {row['category']:12} {pr.status:13} {pr.detail}",
                      file=sys.stderr)
            rows.append(row)

    summary = {}
    for group in groups:
        g = [r for r in rows if r["group"] == group]
        summary[group] = {"findings": len(g),
                          "verdicts": dict(Counter(r["verdict"] for r in g)),
                          "proofs": dict(Counter(r.get("proof", "not attempted") for r in g))}
    result = {"triager": triager.name, "seed": args.seed, "summary": summary,
              "usage": getattr(triager, "usage", None), "rows": rows}
    os.makedirs(args.out, exist_ok=True)
    name = f"prove-{triager.name.split('/')[-1].split(':')[-1]}-{args.limit}-s{args.seed}-" \
           f"{time.strftime('%Y%m%d-%H%M%S')}.json"
    with open(os.path.join(args.out, name), "w") as fh:
        json.dump(result, fh, indent=2)
    for group, s in summary.items():
        print(f"{group:10} {s['findings']} findings  verdicts {s['verdicts']}  proofs {s['proofs']}")
    print(f"saved {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

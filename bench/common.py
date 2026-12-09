"""Shared helpers for the benchmark scripts."""

from __future__ import annotations

import csv
import glob
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.environ.get("ANZEN_SRC") or os.path.join(os.path.dirname(__file__), "..", "src"))

from anzen.models import Verdict  # noqa: E402

FAILED = "Triage failed"


def load_labels(bench: str) -> dict[str, tuple[str, bool, str]]:
    """test name -> (category, really vulnerable, CWE number)"""
    path = sorted(glob.glob(os.path.join(bench, "expectedresults-*.csv")))[-1]
    labels = {}
    with open(path, newline="") as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#"):
                continue
            labels[row[0].strip()] = (row[1].strip(), row[2].strip().lower() == "true",
                                      row[3].strip())
    return labels


def test_name(path: str) -> str:
    return os.path.splitext(os.path.basename(path))[0]


def finding_cwes(f) -> set[str]:
    return {m for c in f.cwe for m in re.findall(r"CWE-(\d+)", c)}


def failed(v: Verdict | None) -> bool:
    return v is not None and v.reasoning.startswith(FAILED)


class Patient:
    """Wrap a triager so a rate-limited request waits and retries instead of becoming an
    'uncertain' verdict, which would count as a kept finding and skew the numbers.
    Free tiers (Groq: 8K tokens/minute) hit this constantly."""

    def __init__(self, triager, wait: float = 20.0, tries: int = 30):
        self.inner, self.wait, self.tries = triager, wait, tries
        self.name = triager.name
        self.retries = 0
        self._lock = threading.Lock()

    @property
    def usage(self):
        return getattr(self.inner, "usage", None)

    def triage(self, finding) -> Verdict:
        for _ in range(self.tries):
            v = self.inner.triage(finding)
            if not (failed(v) and ("429" in v.reasoning or "could not reach" in v.reasoning)):
                return v
            with self._lock:
                self.retries += 1
            time.sleep(self.wait)
        return v

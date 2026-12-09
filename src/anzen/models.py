from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

TRUE_POSITIVE = "true_positive"
FALSE_POSITIVE = "false_positive"
UNCERTAIN = "uncertain"
VERDICTS = (TRUE_POSITIVE, FALSE_POSITIVE, UNCERTAIN)


@dataclass
class Verdict:
    verdict: str  # one of VERDICTS
    confidence: float  # 0..1, the model's confidence in `verdict`
    reasoning: str
    fix: str = ""  # replacement for lines start_line..end_line, "" when none
    evidence: list[int] = field(default_factory=list)  # lines cited for a false_positive

    @property
    def is_false_positive(self) -> bool:
        return self.verdict == FALSE_POSITIVE


@dataclass
class Finding:
    rule_id: str
    path: str  # relative to the scanned repository root, "/" separated
    start_line: int
    end_line: int
    severity: str  # low | medium | high
    message: str
    code: str = ""  # the flagged lines, verbatim
    cwe: list[str] = field(default_factory=list)
    context: str = ""  # numbered source around the finding, sent to the model
    verdict: Verdict | None = None
    proof: object | None = None  # anzen.prove.Proof, when --prove ran on this finding

    @property
    def fingerprint(self) -> str:
        key = f"{self.rule_id}|{self.path}|{self.code.strip()}"
        return hashlib.sha256(key.encode()).hexdigest()[:12]

    @property
    def short_rule(self) -> str:
        return self.rule_id.rsplit(".", 1)[-1]

    def at_least(self, severity: str) -> bool:
        return SEVERITY_ORDER[self.severity] >= SEVERITY_ORDER[severity]

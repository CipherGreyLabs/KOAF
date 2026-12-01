from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class CheckOutcome(str, Enum):
    """Assessment state, independent from a finding's impact severity."""

    PASS = "PASS"  # nosec B105 - assessment outcome label, never a password
    REVIEW = "REVIEW"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    INFO = "INFO"


class ExecutionState(str, Enum):
    COMPLETED = "COMPLETED"
    SKIPPED = "SKIPPED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


@dataclass(frozen=True)
class Finding:
    category: str
    title: str
    status: str
    severity: Severity
    details: str
    evidence: str = ""
    sensitive: bool = False
    sensitive_evidence: bool = False
    outcome: CheckOutcome = CheckOutcome.INFO
    control_id: str = ""
    execution: ExecutionState = ExecutionState.COMPLETED
    selected: bool = True

    def redacted(self) -> Finding:
        if not self.sensitive and not self.sensitive_evidence:
            return self

        return replace(
            self,
            status="REDACTED" if self.sensitive else self.status,
            evidence=(
                "REDACTED"
                if self.evidence and (self.sensitive or self.sensitive_evidence)
                else self.evidence
            ),
        )

    def to_dict(self, redact: bool = False) -> dict[str, Any]:
        finding = self.redacted() if redact else self

        return {
            "category": finding.category,
            "title": finding.title,
            "status": finding.status,
            "severity": finding.severity.value,
            "outcome": finding.outcome.value,
            "control_id": finding.control_id,
            "execution": finding.execution.value,
            "selected": finding.selected,
            "details": finding.details,
            "evidence": finding.evidence,
        }

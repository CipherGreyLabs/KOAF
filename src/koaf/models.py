from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

# Protect known identifier-bearing fields even if a collector omits a flag.
_IDENTIFIER_STATUS = frozenset({"HST-001", "BRW-001", "EXT-001", "EXT-003"})
_PRIVATE_EVIDENCE = frozenset({
    "NET-001", "NET-002", "NET-003", "DNS-001", "DNS-002", "DNS-003", "DNS-004",
    "EXT-001", "EXT-002", "EXT-003", "HST-001", "BRW-001",
    "WIN-001", "WIN-002", "WIN-003",
})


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

    def __post_init__(self) -> None:
        if self.execution == ExecutionState.NOT_APPLICABLE:
            object.__setattr__(self, "selected", False)
        if not self.selected or self.execution != ExecutionState.COMPLETED:
            object.__setattr__(self, "outcome", CheckOutcome.UNKNOWN)

    def redacted(self) -> Finding:
        hide_status = self.sensitive or self.category == "Engine" or (
            self.control_id in _IDENTIFIER_STATUS
            and self.execution == ExecutionState.COMPLETED
            and self.outcome != CheckOutcome.UNKNOWN
        )
        hide_evidence = hide_status or self.sensitive_evidence or (
            self.control_id in _PRIVATE_EVIDENCE or self.category == "Engine"
        )
        if not hide_status and not hide_evidence:
            return self
        return replace(
            self,
            status="REDACTED" if hide_status else self.status,
            evidence="REDACTED" if self.evidence and hide_evidence else self.evidence,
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

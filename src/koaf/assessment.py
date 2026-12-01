"""Transparent audit coverage derived only from primary checks, never correlations."""

from __future__ import annotations

from collections import Counter

from koaf.models import CheckOutcome, ExecutionState, Finding

_OUTCOMES = tuple(CheckOutcome)


def primary_controls(findings: list[Finding]) -> list[Finding]:
    """Return applicable controls, excluding diagnostic and correlation rows."""
    seen: set[str] = set()
    result = []
    for finding in findings:
        if finding.category in {"Summary", "Correlation", "Engine"}:
            continue
        if finding.execution == ExecutionState.NOT_APPLICABLE:
            continue
        if finding.control_id:
            if finding.control_id in seen:
                continue
            seen.add(finding.control_id)
        result.append(finding)
    return result


def effective_outcome(finding: Finding) -> CheckOutcome:
    if not finding.selected or finding.execution != ExecutionState.COMPLETED:
        return CheckOutcome.UNKNOWN
    return finding.outcome


def summarize_coverage(findings: list[Finding]) -> dict:
    """Describe coverage of reported checks, without an invented anonymity score."""
    controls = primary_controls(findings)
    counts = Counter(effective_outcome(f) for f in controls)
    registered = {f.control_id: f for f in reversed(findings) if f.control_id}
    execution = Counter(f.execution for f in registered.values())
    category_totals: dict[str, Counter] = {}
    for finding in controls:
        category_totals.setdefault(finding.category, Counter())[effective_outcome(finding)] += 1

    selected = [finding for finding in controls if finding.selected]
    selected_counts = Counter(effective_outcome(f) for f in selected)
    observed = len(selected) - selected_counts[CheckOutcome.UNKNOWN]
    evaluated = sum(selected_counts[o] for o in (CheckOutcome.PASS, CheckOutcome.REVIEW,
                                                 CheckOutcome.FAIL))
    unknown = counts[CheckOutcome.UNKNOWN]
    assessed = len(controls) - unknown
    if not controls:
        status = "NO_DATA"
    elif not assessed:
        status = "NOT_ASSESSED"
    elif unknown:
        status = "PARTIAL"
    else:
        status = "ASSESSED"

    return {
        "status": status,
        "total_controls": len(controls),
        "assessed_controls": assessed,
        "unknown_controls": unknown,
        "execution": {state.value: execution[state] for state in ExecutionState},
        "selection": {
            "selected_controls": len(selected),
            "not_selected_controls": len(controls) - len(selected),
            "attempted_controls": sum(
                f.execution in {ExecutionState.COMPLETED, ExecutionState.ERROR}
                for f in selected
            ),
            "observed_controls": observed,
            "evaluated_controls": evaluated,
            "informational_controls": selected_counts[CheckOutcome.INFO],
            "unknown_controls": selected_counts[CheckOutcome.UNKNOWN],
        },
        "outcomes": {outcome.value: counts[outcome] for outcome in _OUTCOMES},
        "categories": {
            category: {
                "total": sum(totals.values()),
                "unknown": totals[CheckOutcome.UNKNOWN],
                "outcomes": {outcome.value: totals[outcome] for outcome in _OUTCOMES},
            }
            for category, totals in sorted(category_totals.items())
        },
    }

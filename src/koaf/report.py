"""Single versioned report contract for CLI and GUI."""

import platform

from koaf import __version__
from koaf.assessment import effective_outcome, primary_controls, summarize_coverage
from koaf.controls import resolve_observations
from koaf.models import CheckOutcome, Finding, Severity


def build_report(
    findings: list[Finding], alerts: list[Finding], *, redact: bool,
) -> dict:
    findings = resolve_observations(findings)
    controls = primary_controls(findings)
    actionable = [
        f for f in controls if effective_outcome(f) in {CheckOutcome.REVIEW, CheckOutcome.FAIL}
    ]
    return {
        "tool": "SCOPE",
        "schema_version": "1.0",
        "version": __version__,
        "mode": "audit",
        "scope": {
            "platform": platform.system(),
            "external_enabled": any(
                f.control_id.startswith("EXT-") and f.selected for f in controls
            ),
        },
        "redacted": redact,
        "assessment": summarize_coverage(findings),
        "risk_counts": {severity.value: sum(f.severity == severity for f in actionable)
                        for severity in Severity},
        "findings": [item.to_dict(redact=redact) for item in findings],
        "correlation_alerts": [item.to_dict(redact=redact) for item in alerts],
    }

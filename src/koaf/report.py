"""Single versioned report contract for CLI and GUI."""

from koaf import __version__
from koaf.assessment import summarize_coverage
from koaf.models import Finding


def build_report(
    findings: list[Finding], alerts: list[Finding], *, redact: bool,
) -> dict:
    return {
        "tool": "SCOPE",
        "schema_version": "1.0",
        "version": __version__,
        "mode": "audit",
        "redacted": redact,
        "assessment": summarize_coverage(findings),
        "findings": [item.to_dict(redact=redact) for item in findings],
        "correlation_alerts": [item.to_dict(redact=redact) for item in alerts],
    }

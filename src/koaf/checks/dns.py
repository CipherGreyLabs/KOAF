"""Local DNS resolver checks."""

import ipaddress
from pathlib import Path

from koaf.models import CheckOutcome, Finding, Severity
from koaf.shell import run_cmd


def check_dns() -> list[Finding]:
    """Inspect local resolver configuration without modifying it."""
    resolv = Path("/etc/resolv.conf")
    if not resolv.exists():
        return [
            Finding(
                category="DNS",
                title="Resolver configuration",
                status="Missing /etc/resolv.conf",
                severity=Severity.HIGH,
                outcome=CheckOutcome.REVIEW,
                details="The system resolver configuration file could not be found.",
            )
        ]

    text = resolv.read_text(errors="ignore")
    resolvers = []
    for line in text.splitlines():
        line = line.strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                resolvers.append(str(ipaddress.ip_address(parts[1])))
            except ValueError:
                continue

    if not resolvers:
        return [
            Finding(
                category="DNS",
                title="Configured resolvers",
                status="No resolvers detected",
                severity=Severity.HIGH,
                outcome=CheckOutcome.REVIEW,
                details="No nameserver entries were found in /etc/resolv.conf.",
            )
        ]

    findings = [
        Finding(
            category="DNS",
            title="Configured resolvers",
            status=", ".join(resolvers),
            severity=Severity.LOW,
            outcome=CheckOutcome.INFO,
            details="Parses /etc/resolv.conf to identify configured DNS resolvers.",
            sensitive=True,
        )
    ]

    if any(ipaddress.ip_address(resolver).is_loopback for resolver in resolvers):
        resolved = run_cmd(["resolvectl", "status"], timeout=3)
        if resolved.returncode == 0 and resolved.stdout:
            details = (
                "A local DNS stub resolver was detected. KOAF captured resolvectl status so "
                "users can inspect the real upstream DNS servers."
            )
            evidence = resolved.stdout[:1200]
        else:
            details = "A local DNS stub resolver was detected. Upstream DNS was not collected."
            evidence = resolved.stderr

        findings.append(
            Finding(
                category="DNS",
                title="Local DNS stub resolver",
                status=(
                    "Detected" if resolved.returncode == 0 and resolved.stdout
                    else "Detected, upstream unknown"
                ),
                severity=Severity.INFO,
                outcome=(
                    CheckOutcome.INFO if resolved.returncode == 0 and resolved.stdout
                    else CheckOutcome.UNKNOWN
                ),
                details=details,
                evidence=evidence,
                sensitive_evidence=bool(evidence),
            )
        )

    return findings

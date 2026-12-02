"""Read local DNS configuration. No DNS queries are sent."""

import ipaddress
import os
import stat
from pathlib import Path

from koaf.models import CheckOutcome, ExecutionState, Finding, Severity
from koaf.shell import run_cmd


def check_dns() -> list[Finding]:
    resolv = Path("/etc/resolv.conf")
    try:
        # resolv.conf is often a systemd-managed symlink. Follow only to a regular file.
        fd = os.open(resolv, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, encoding="utf-8", errors="replace") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("Resolver configuration is not a regular file")
            text = stream.read(262_145)
        if len(text) > 262_144:
            raise ValueError("Resolver file exceeds size limit")
    except (OSError, ValueError):
        return [Finding(
            "DNS", "Configured resolvers", "Resolver file unavailable", Severity.INFO,
            "The local resolver configuration could not be read.",
            control_id="DNS-001", outcome=CheckOutcome.UNKNOWN,
            execution=ExecutionState.ERROR,
        )]

    resolvers = []
    invalid = 0
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if not parts or parts[0] != "nameserver":
            continue
        try:
            address = ipaddress.ip_address(parts[1])
            if address.is_unspecified or address.is_multicast:
                raise ValueError("Not a unicast resolver")
            resolvers.append(address)
        except (IndexError, ValueError):
            invalid += 1

    findings = [Finding(
        "DNS", "Configured resolvers",
        f"{len(resolvers)} valid nameserver entries; {invalid} invalid",
        Severity.MEDIUM if invalid or not resolvers else Severity.INFO,
        "Nameserver entries in resolv.conf; actual query paths are not established.",
        evidence=", ".join(str(address) for address in resolvers),
        sensitive_evidence=True, control_id="DNS-001",
        outcome=CheckOutcome.REVIEW if invalid or not resolvers else CheckOutcome.INFO,
    )]
    if not any(address.is_loopback for address in resolvers):
        complete = bool(resolvers) and not invalid
        findings.append(Finding(
            "DNS", "Local DNS stub resolver",
            "No loopback resolver configured" if complete else "Resolver status unknown",
            Severity.INFO, "Upstream stub inspection requires a valid loopback resolver.",
            control_id="DNS-002", outcome=CheckOutcome.UNKNOWN,
            execution=ExecutionState.NOT_APPLICABLE if complete else ExecutionState.SKIPPED,
        ))
        return findings

    result = run_cmd(["resolvectl", "status"], timeout=3)
    available = result.returncode == 0 and bool(result.stdout)
    findings.append(Finding(
        "DNS", "Local DNS stub resolver",
        "Detected" if available else "Detected, upstream unknown", Severity.INFO,
        "Local resolver status, not proof of actual DNS query routing.",
        evidence=result.stdout[:4096] if available else "",
        sensitive_evidence=True, control_id="DNS-002",
        outcome=CheckOutcome.INFO if available else CheckOutcome.UNKNOWN,
        execution=ExecutionState.COMPLETED if available else ExecutionState.ERROR,
    ))
    return findings


def check_dns_policy() -> list[Finding]:
    """Inventory systemd-resolved routing and DNS-over-TLS settings."""
    findings = []
    for cid, title, command in (
        ("DNS-003", "Resolver routing policy", "domain"),
        ("DNS-004", "Encrypted DNS configuration", "dnsovertls"),
    ):
        result = run_cmd(["resolvectl", command], timeout=3)
        available = result.returncode == 0 and bool(result.stdout.strip())
        findings.append(Finding(
            "DNS", title, "Configuration observed" if available else "Unavailable",
            Severity.INFO,
            "Configured resolver settings only; no DNS queries or traffic inspection.",
            evidence=result.stdout[:4096] if available else "",
            sensitive_evidence=True, control_id=cid,
            outcome=CheckOutcome.INFO if available else CheckOutcome.UNKNOWN,
            execution=ExecutionState.COMPLETED if available else ExecutionState.ERROR,
        ))
    return findings

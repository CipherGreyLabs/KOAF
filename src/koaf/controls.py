"""Versioned inventory of SCOPE controls, including checks without observations."""

from dataclasses import dataclass, replace

from koaf.models import CheckOutcome, ExecutionState, Finding, Severity


@dataclass(frozen=True)
class Control:
    id: str
    category: str
    title: str


CATALOG = {
    "network": (
        Control("NET-001", "Network", "Network interface inventory"),
        Control("NET-002", "Network", "Default route"),
        Control("NET-003", "Network", "IPv6 exposure"),
    ),
    "dns": (
        Control("DNS-001", "DNS", "Configured resolvers"),
        Control("DNS-002", "DNS", "Local DNS stub resolver"),
    ),
    "dns_policy": (
        Control("DNS-003", "DNS", "Resolver routing policy"),
        Control("DNS-004", "DNS", "Encrypted DNS configuration"),
    ),
    "browser_policy": (
        Control("BRW-010", "Browser", "Chrome managed policy"),
        Control("BRW-011", "Browser", "Edge managed policy"),
        Control("BRW-012", "Browser", "Firefox enterprise policy"),
    ),
    "external": (
        Control("EXT-001", "External", "Public IPv4"),
        Control("EXT-002", "External", "External provider classification"),
        Control("EXT-003", "External", "Public IPv6"),
    ),
    "host": (
        Control("HST-001", "Host", "Hostname"),
        Control("HST-002", "Host", "Machine ID presence"),
    ),
    "firefox": (
        Control("BRW-001", "Browser", "Firefox profile"),
        Control("BRW-002", "Browser", "Firefox fingerprinting resistance"),
        Control("BRW-003", "Browser", "Firefox WebRTC exposure"),
        Control("BRW-004", "Browser", "Firefox telemetry"),
        Control("BRW-005", "Browser", "Firefox DNS-over-HTTPS mode"),
        Control("BRW-006", "Browser", "Firefox tracking protection"),
        Control("BRW-007", "Browser", "Firefox HTTPS-Only mode"),
        Control("BRW-008", "Browser", "Firefox WebGL exposure"),
        Control("BRW-009", "Browser", "Firefox media device enumeration"),
    ),
    "linux_security": (
        Control("LNX-001", "Endpoint", "Address space randomization"),
        Control("LNX-002", "Endpoint", "Kernel log access"),
        Control("LNX-003", "Endpoint", "Kernel pointer disclosure"),
        Control("LNX-004", "Endpoint", "Protected symbolic links"),
        Control("LNX-005", "Endpoint", "Protected hard links"),
    ),
    "windows_security": (
        Control("WIN-004", "Endpoint", "User Account Control"),
        Control("WIN-005", "Endpoint", "SMBv1 server configuration"),
        Control("WIN-006", "Endpoint", "Secure Boot"),
    ),
    "windows": (
        Control("WIN-001", "Endpoint", "Windows firewall profiles"),
        Control("WIN-002", "Endpoint", "Microsoft Defender status"),
        Control("WIN-003", "Endpoint", "BitLocker protection"),
    ),
}

# Legacy collector labels are normalized at the boundary, not by the renderer.
_ALIASES = {
    "Resolver configuration": "DNS-001",
    "Local VPN interface inside Kali": "NET-001",
    "Hostname entropy": "HST-001",
}

_CONTROLS = {control.id: control for group in CATALOG.values() for control in group}


def resolve_observations(findings: list[Finding]) -> list[Finding]:
    """Keep identical duplicates once and discard evidence from conflicting rows."""
    result: list[Finding] = []
    positions: dict[str, int] = {}
    for finding in findings:
        key = finding.control_id
        if not key:
            result.append(finding)
            continue
        if key not in positions:
            positions[key] = len(result)
            result.append(finding)
            continue
        index = positions[key]
        if result[index] != finding:
            control = _CONTROLS.get(key, Control(key, "Engine", "Unrecognized control"))
            selected = result[index].selected or finding.selected
            result[index] = Finding(
                control.category, control.title, "Conflicting collector results", Severity.INFO,
                "The collector returned inconsistent observations for this control.",
                outcome=CheckOutcome.UNKNOWN, control_id=key, selected=selected,
                execution=ExecutionState.ERROR if selected else ExecutionState.SKIPPED,
            )
    return result


def normalize_group(
    group: str, findings: list[Finding], *,
    skipped: bool = False, failed: bool = False, applicable: bool = True,
) -> list[Finding]:
    controls = CATALOG[group]
    by_title = {item.title: item.id for item in controls}
    valid = {item.id for item in controls}
    observations: list[Finding] = []
    diagnostics = []
    for finding in findings:
        key = finding.control_id or by_title.get(finding.title) or _ALIASES.get(finding.title)
        if key in valid:
            selected = applicable and not skipped and finding.selected
            observations.append(replace(
                finding, control_id=key, selected=selected,
                execution=ExecutionState.SKIPPED if skipped else finding.execution,
            ))
        else:
            diagnostics.append(replace(
                finding, category="Engine", control_id="", severity=Severity.INFO,
                title="Unexpected collector result", status="Unrecognized control",
                details="The collector returned a result outside its control catalog.",
                evidence="", outcome=CheckOutcome.UNKNOWN, execution=ExecutionState.ERROR,
                selected=False,
            ))
    found = {finding.control_id: finding for finding in resolve_observations(observations)}
    result = []
    for control in controls:
        if control.id in found:
            result.append(found[control.id])
            continue
        execution = (
            ExecutionState.NOT_APPLICABLE if not applicable else
            ExecutionState.ERROR if failed else ExecutionState.SKIPPED
        )
        reason = (
            "Not applicable on this platform" if not applicable else
            "Collector failed" if failed else
            "Not selected" if skipped else "No observation returned"
        )
        result.append(Finding(
            control.category, control.title, reason, Severity.INFO,
            "No conclusion can be drawn from an unassessed control.",
            outcome=CheckOutcome.UNKNOWN, control_id=control.id, execution=execution,
            selected=applicable and not skipped,
        ))
    return result + diagnostics

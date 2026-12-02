from __future__ import annotations

import platform
from collections import Counter
from collections.abc import Callable

from koaf import windows
from koaf.assessment import effective_outcome, primary_controls, summarize_coverage
from koaf.checks import (
    check_dns,
    check_external,
    check_firefox,
    check_host,
    check_network,
    linux_security,
)
from koaf.checks.browser_policy import check_browser_policy
from koaf.checks.dns import check_dns_policy
from koaf.controls import normalize_group
from koaf.models import CheckOutcome, ExecutionState, Finding, Severity


class AuditEngine:
    def __init__(self, logger, external_enabled: bool = False):
        self.logger = logger
        self.external_enabled = external_enabled

    def run(
        self, progress: Callable[[int, int], None] | None = None,
    ) -> tuple[list[Finding], list[Finding]]:
        self.logger.info("Starting SCOPE audit")

        findings: list[Finding] = []

        system = platform.system()
        native = system in {"Linux", "Windows"}
        win = system == "Windows"
        checks = [
            ("network", windows.check_network if win else check_network, native),
            ("dns", windows.check_dns if win else check_dns, native),
            ("external", lambda: check_external(enabled=self.external_enabled), True),
            ("host", windows.check_host if win else check_host, native),
            ("firefox", check_firefox, native),
            ("browser_policy", check_browser_policy, native),
            ("dns_policy", windows.check_dns_policy if win else check_dns_policy, native),
            ("windows", windows.check_endpoint, win),
            ("windows_security", windows.check_platform_security, win),
            ("linux_security", linux_security.check_endpoint, system == "Linux"),
        ]

        if progress:
            progress(0, len(checks))
        for index, (group, check, applicable) in enumerate(checks, start=1):
            if not applicable:
                findings.extend(normalize_group(group, [], applicable=False))
                if progress:
                    progress(index, len(checks))
                continue
            try:
                findings.extend(normalize_group(
                    group, check(),
                    skipped=group == "external" and not self.external_enabled,
                ))
            except Exception as exc:
                findings.extend(normalize_group(group, [], failed=True))
                findings.append(Finding(
                    category="Engine", title=f"{group} collector failed",
                    status=str(exc), severity=Severity.INFO,
                    outcome=CheckOutcome.UNKNOWN, execution=ExecutionState.ERROR,
                    details="Collector failed; its planned controls remain unassessed.",
                    sensitive=True,
                ))
            if progress:
                progress(index, len(checks))

        correlation = self.correlate(findings)
        correlation.extend(self.score(findings, correlation))
        return findings, correlation

    def correlate(self, findings: list[Finding]) -> list[Finding]:
        alerts: list[Finding] = []

        def control(cid: str, legacy_title: str) -> Finding | None:
            return next((
                f for f in findings
                if (f.control_id == cid or (not f.control_id and f.title == legacy_title))
                and f.execution == ExecutionState.COMPLETED and f.selected
            ), None)

        vpn = control("NET-001", "Local VPN interface inside Kali")
        ipv6 = control("NET-003", "IPv6 exposure")
        external = control("EXT-001", "Public IPv4")
        public_ipv6 = control("EXT-003", "Public IPv6")
        provider = control("EXT-002", "External provider classification")
        dns_stub = control("DNS-002", "Local DNS stub resolver")

        if vpn and vpn.status in {"Not detected inside Kali", "No tunnel type observed"}:
            alerts.append(
                Finding(
                    category="Correlation",
                    title="No tunnel-type interface observed",
                    status="Review routing model",
                    severity=Severity.MEDIUM,
                    details=(
                        "No local tunnel-type interface was observed. This does not prove "
                        "that your host VPN is inactive. Compare the external IP results "
                        "with your expected VPN or ISP exit."
                    ),
                )
            )

        global_ipv6_statuses = {
            "Global IPv6 with default route",
            "Global IPv6 address present",
        }
        if ipv6 and (
            ipv6.status in global_ipv6_statuses
            or (ipv6.control_id == "NET-003" and ipv6.outcome == CheckOutcome.REVIEW)
        ):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="Local IPv6 correlation surface",
                    status="Review IPv6 network context",
                    severity=Severity.MEDIUM,
                    details=(
                        "IPv6 may create a separate identity surface if it is not routed "
                        "consistently with IPv4. This matters especially when privacy "
                        "assumptions are based only on IPv4 VPN routing."
                    ),
                )
            )

        if (
            public_ipv6 and public_ipv6.outcome != CheckOutcome.UNKNOWN
            and public_ipv6.status not in {"Not detected or unavailable", "Unable to retrieve"}
        ):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="Public IPv6 visible externally",
                    status="Verify IPv6 route consistency",
                    severity=Severity.MEDIUM,
                    details=(
                        "A public IPv6 address is visible externally. Compare IPv4 and IPv6 "
                        "exit paths to detect split routing or IPv6 leak surfaces."
                    ),
                )
            )

        if dns_stub and dns_stub.status in {"Detected", "Detected, upstream unknown"}:
            alerts.append(
                Finding(
                    category="Correlation",
                    title="DNS stub resolver requires interpretation",
                    status="Inspect upstream DNS",
                    severity=Severity.INFO,
                    details=(
                        "A loopback resolver is configured. An address such as "
                        "127.0.0.53 is not the upstream provider; it typically "
                        "forwards requests upstream through systemd-resolved."
                    ),
                )
            )

        if provider and "Datacenter" in provider.status:
            alerts.append(
                Finding(
                    category="Correlation",
                    title="External provider looks datacenter-like",
                    status="Review expected exit provider",
                    severity=Severity.INFO,
                    details=(
                        "The visible external provider looks like hosting or datacenter "
                        "infrastructure. This may be expected for some VPNs, but it is not "
                        "the same as residential ISP traffic."
                    ),
                )
            )

        if any(f.control_id == "EXT-001" and not f.selected for f in findings):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="External route check skipped",
                    status="Reduced confidence",
                    severity=Severity.INFO,
                    details=(
                        "External IP lookup was disabled. This is privacy friendly, but "
                        "SCOPE cannot compare the visible internet-facing IP with the local "
                        "routing model."
                    ),
                )
            )
        elif (
            external
            and external.outcome != CheckOutcome.UNKNOWN
            and external.status != "Unable to retrieve"
            and vpn
            and vpn.status in {"Not detected inside Kali", "No tunnel type observed"}
        ):
            alerts.append(
                Finding(
                    category="Correlation",
                    title="External IP available without guest VPN interface",
                    status="Host routing may be involved",
                    severity=Severity.INFO,
                    details=(
                        "An external IPv4 address was observed without a local tunnel interface. "
                        "Host routing may explain this; it does not establish a leak."
                    ),
                )
            )

        return alerts

    def score(self, findings: list[Finding], alerts: list[Finding]) -> list[Finding]:
        """Summarize *primary* review items; correlation alerts cannot inflate risk."""
        # Keep the public method signature stable; alerts are explanatory, not primary checks.
        del alerts
        controls = primary_controls(findings)
        needs_attention = [
            f for f in controls if effective_outcome(f) in {CheckOutcome.REVIEW, CheckOutcome.FAIL}
        ]
        counts = Counter(item.severity for item in needs_attention)
        coverage = summarize_coverage(controls)
        selection = coverage["selection"]

        if counts[Severity.HIGH] > 0:
            status = "High-priority findings require review"
            severity = Severity.HIGH
            outcome = CheckOutcome.REVIEW
        elif counts[Severity.MEDIUM] > 0:
            status = "Some findings require review"
            severity = Severity.MEDIUM
            outcome = CheckOutcome.REVIEW
        elif counts[Severity.LOW] > 0 or counts[Severity.INFO] > 0:
            status = "Low-priority findings require review"
            severity = Severity.LOW
            outcome = CheckOutcome.REVIEW
        elif selection["observed_controls"] == 0:
            status = "Insufficient information to assess posture"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        elif selection["evaluated_controls"] == 0:
            status = "Informational observations only; no controls evaluated"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        elif selection["unknown_controls"] > 0:
            status = "No prioritized issues in assessed checks; coverage is partial"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        else:
            status = "No prioritized issues found in reported checks"
            severity = Severity.INFO
            outcome = CheckOutcome.INFO

        details = (
            "Only primary controls with REVIEW or FAIL outcomes contribute to this "
            "severity-based overview; correlation alerts are excluded. "
            f"Actionable: HIGH={counts[Severity.HIGH]}, MEDIUM={counts[Severity.MEDIUM]}, "
            f"LOW={counts[Severity.LOW]}, INFO={counts[Severity.INFO]}. "
            f"Selected: {selection['observed_controls']}/{selection['selected_controls']} "
            "observed; "
            f"{selection['evaluated_controls']} evaluated; "
            f"{selection['not_selected_controls']} opted out. "
            "This is not an anonymity score or a proof of safe routing."
        )

        return [
            Finding(
                category="Summary",
                title="Overall privacy surface",
                status=status,
                severity=severity,
                outcome=outcome,
                details=details,
            )
        ]

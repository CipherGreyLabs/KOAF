"""Local network and route checks."""

from __future__ import annotations

import ipaddress
import json
import re

from koaf.models import CheckOutcome, Finding, Severity
from koaf.shell import run_cmd


def _extract_ipv6_addresses(ip_output: str) -> tuple[list[str], list[str]]:
    """Return link-local and global IPv6 addresses from ``ip a`` output."""
    link_local: list[str] = []
    global_addrs: list[str] = []

    for line in ip_output.splitlines():
        line = line.strip()
        if not line.startswith("inet6 "):
            continue

        parts = line.split()
        if len(parts) < 2:
            continue
        raw = parts[1].split("/")[0]
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue

        if addr.version != 6 or addr.is_loopback:
            continue
        if addr.is_link_local:
            link_local.append(raw)
        elif addr.is_global and not addr.is_multicast:
            global_addrs.append(raw)

    return link_local, global_addrs


def _vpn_interface_seen(ip_output: str) -> bool:
    """Match actual interface headers, not incidental text in addresses or descriptions."""
    for line in ip_output.splitlines():
        match = re.match(r"^\d+:\s+([^:@\s]+)", line)
        if match and match.group(1).startswith(("tun", "tap", "wg", "ppp")):
            return True
    return False


def _check_network_text() -> list[Finding]:
    """Inspect local interfaces and routes without changing network state."""
    findings: list[Finding] = []

    ip_addr = run_cmd(["ip", "a"])
    ip_route = run_cmd(["ip", "route"])
    ip6_route = run_cmd(["ip", "-6", "route"])

    vpn_detected = _vpn_interface_seen(ip_addr.stdout) if ip_addr.returncode == 0 else None

    findings.append(
        Finding(
            category="Network",
            title="Local VPN interface inside Kali",
            status=(
                "Unable to inspect interfaces" if vpn_detected is None
                else "Detected" if vpn_detected else "Not detected inside Kali"
            ),
            severity=(
                Severity.INFO if vpn_detected is None
                else Severity.LOW if vpn_detected else Severity.MEDIUM
            ),
            outcome=(
                CheckOutcome.UNKNOWN if vpn_detected is None
                else CheckOutcome.INFO if vpn_detected else CheckOutcome.REVIEW
            ),
            details=(
                "Checks for tun, tap, wg, or ppp interfaces inside the Kali guest. "
                "If your VPN runs on the host machine, this may still show as not detected."
            ),
        )
    )

    link_local_v6, global_v6 = _extract_ipv6_addresses(ip_addr.stdout)
    ipv6_default = any(line.startswith("default") for line in ip6_route.stdout.splitlines())

    if ip_addr.returncode != 0:
        ipv6_status = "Unable to inspect IPv6 addresses"
        ipv6_severity = Severity.INFO
        ipv6_details = "The local ip address command failed; IPv6 posture is unknown."
        ipv6_evidence = ""
    elif global_v6 and ip6_route.returncode != 0:
        ipv6_status = "Global IPv6 observed; routes unknown"
        ipv6_severity = Severity.INFO
        ipv6_details = "IPv6 address observed, but routing could not be inspected."
        ipv6_evidence = ", ".join(global_v6)
    elif global_v6 and ipv6_default:
        ipv6_status = "Global IPv6 with default route"
        ipv6_severity = Severity.MEDIUM
        ipv6_details = (
            "A global IPv6 address and IPv6 default route are present. This can create a "
            "separate identity surface if IPv6 is not routed like IPv4."
        )
        ipv6_evidence = ip6_route.stdout
    elif global_v6:
        ipv6_status = "Global IPv6 address present"
        ipv6_severity = Severity.MEDIUM
        ipv6_details = "A global IPv6 address is present. Verify IPv6 application routing."
        ipv6_evidence = ", ".join(global_v6)
    elif link_local_v6:
        ipv6_status = "Link-local IPv6 observed"
        ipv6_severity = Severity.LOW
        ipv6_details = (
            "Link-local IPv6 addresses were detected without global candidates. "
            "This is common on Linux and usually "
            "does not indicate public IPv6 exposure by itself."
        )
        ipv6_evidence = ", ".join(link_local_v6)
    else:
        ipv6_status = "No global or link-local IPv6 observed"
        ipv6_severity = Severity.LOW
        ipv6_details = (
            "No global or link-local IPv6 addresses were detected; other scopes may exist."
        )
        ipv6_evidence = ""

    findings.append(
        Finding(
            category="Network",
            title="IPv6 exposure",
            status=ipv6_status,
            severity=ipv6_severity,
            details=ipv6_details,
            evidence=ipv6_evidence,
            sensitive_evidence=bool(ipv6_evidence),
            outcome=(
                CheckOutcome.UNKNOWN if ip_addr.returncode != 0 or (
                    bool(global_v6) and ip6_route.returncode != 0
                ) else CheckOutcome.REVIEW if global_v6 else CheckOutcome.INFO
            ),
        )
    )

    if ip_route.returncode != 0:
        default_route = "Unable to inspect IPv4 routes"
    else:
        default_route = next(
            (line for line in ip_route.stdout.splitlines() if line.startswith("default ")),
            "No default route detected",
        )
    findings.append(
        Finding(
            category="Network",
            title="Default route",
            status=default_route,
            severity=Severity.INFO,
            details="Shows the primary IPv4 route used by the Kali guest.",
            sensitive=True,
            outcome=(
                CheckOutcome.UNKNOWN if ip_route.returncode != 0
                else CheckOutcome.REVIEW if default_route == "No default route detected"
                else CheckOutcome.INFO
            ),
        )
    )

    return findings



def _json_rows(argv: list[str]) -> list[dict] | None:
    result = run_cmd(argv)
    if result.returncode or len(result.stdout) > 2_000_000:
        return None
    try:
        data = json.loads(result.stdout)
    except ValueError:
        return None
    return data if isinstance(data, list) and all(isinstance(x, dict) for x in data) else None


def check_network() -> list[Finding]:
    """Prefer structured iproute2 observations, with a legacy text fallback."""
    interfaces = _json_rows(["ip", "-j", "-d", "address", "show"])
    if interfaces is None:
        return _check_network_text()

    ipv4_routes = _json_rows(["ip", "-j", "route", "show", "table", "all"])
    ipv6_routes = _json_rows(["ip", "-j", "-6", "route", "show", "table", "all"])
    kinds = {"tun", "tap", "wireguard", "ppp"}
    observed_tunnel = any(
        item.get("linkinfo", {}).get("info_kind") in kinds
        for item in interfaces if isinstance(item.get("linkinfo"), dict)
    )
    candidates = []
    for interface in interfaces:
        for record in interface.get("addr_info", []):
            if not isinstance(record, dict) or record.get("family") != "inet6":
                continue
            try:
                address = ipaddress.IPv6Address(record.get("local", ""))
            except (TypeError, ValueError):
                continue
            if address.is_global and not address.is_multicast:
                candidates.append(str(address))

    def defaults(routes: list[dict] | None) -> list[dict] | None:
        if routes is None:
            return None
        return [r for r in routes if r.get("dst") == "default"]

    v4, v6 = defaults(ipv4_routes), defaults(ipv6_routes)
    return [
        Finding(
            "Network", "Local VPN interface inside Kali",
            "Tunnel-type interface observed" if observed_tunnel else "No tunnel type observed",
            Severity.INFO,
            "Interface type is an observation, not proof of tunnel operation.",
            control_id="NET-001",
        ),
        Finding(
            "Network", "Default route",
            "Routes unavailable" if v4 is None else f"{len(v4)} IPv4 default route(s)",
            Severity.INFO,
            "Default route inventory across tables; not a per-application path assessment.",
            evidence=json.dumps(v4) if v4 is not None else "",
            sensitive_evidence=True, control_id="NET-002",
            outcome=CheckOutcome.UNKNOWN if v4 is None else CheckOutcome.INFO,
        ),
        Finding(
            "Network", "IPv6 exposure",
            f"{len(candidates)} global address candidate(s); "
            + ("routing unavailable" if v6 is None else f"{len(v6)} default route(s)"),
            Severity.MEDIUM if candidates and v6 is not None else Severity.INFO,
            "Global address classification does not establish external reachability.",
            evidence=json.dumps({"addresses": candidates, "routes": v6}),
            sensitive_evidence=True, control_id="NET-003",
            outcome=(
                CheckOutcome.UNKNOWN if v6 is None else
                CheckOutcome.REVIEW if candidates else CheckOutcome.INFO
            ),
        ),
    ]

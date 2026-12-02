"""Read-only Windows collectors using fixed, noninteractive PowerShell queries."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
from pathlib import Path

from koaf.models import CheckOutcome, ExecutionState, Finding, Severity
from koaf.shell import run_cmd


def _system_directories() -> tuple[Path, Path]:
    """Get system paths from Windows, not the caller's environment."""
    if os.name != "nt":
        # Only used by offline unit tests on other platforms.
        return Path("C:/Windows"), Path("C:/Windows/System32")
    import ctypes
    from ctypes import wintypes

    api = ctypes.WinDLL("kernel32", use_last_error=True)
    paths = []
    for name in ("GetSystemWindowsDirectoryW", "GetSystemDirectoryW"):
        function = getattr(api, name)
        function.argtypes = [wintypes.LPWSTR, wintypes.UINT]
        function.restype = wintypes.UINT
        buffer = ctypes.create_unicode_buffer(32768)
        size = function(buffer, len(buffer))
        if not 0 < size < len(buffer):
            raise OSError("Windows system directory unavailable")
        path = Path(buffer.value)
        if not path.is_absolute():
            raise OSError("Invalid Windows system directory")
        paths.append(path)
    return paths[0], paths[1]


def _query(expression: str) -> list[dict] | None:
    # Expressions are fixed source literals; no user-controlled interpolation.
    try:
        root, system = _system_directories()
    except OSError:
        return None
    powershell = system / "WindowsPowerShell/v1.0"
    exe = powershell / "powershell.exe"
    env = {
        "SystemRoot": str(root),
        "WINDIR": str(root),
        "PATH": os.pathsep.join(map(str, (system, root, powershell))),
        "PSModulePath": str(powershell / "Modules"),
    }
    script = (
        "$ErrorActionPreference='Stop'; "
        '$env:PSModulePath="$PSHOME\\Modules"; '
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); "
        f"ConvertTo-Json -InputObject @({expression}) -Depth 5 -Compress"
    )
    result = run_cmd(
        [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=15, env=env, cwd=str(system),
    )
    if result.returncode or len(result.stdout) > 2_000_000:
        return None
    try:
        data = json.loads(result.stdout)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        return None
    return data


def _observed(
    cid: str, category: str, title: str, rows: list[dict] | None,
    details: str, *, review: bool = False, empty_ok: bool = False,
    required: tuple[str, ...] = (),
) -> Finding:
    if rows is None or (not rows and not empty_ok) or any(
        row.get(field) is None for row in rows for field in required
    ):
        return Finding(
            category, title, "Unavailable or no data", Severity.INFO, details,
            outcome=CheckOutcome.UNKNOWN, control_id=cid, execution=ExecutionState.ERROR,
        )
    return Finding(
        category, title, "Configuration observed" if rows else "No entries returned",
        Severity.MEDIUM if review else Severity.INFO, details,
        evidence=json.dumps(rows, ensure_ascii=True), sensitive_evidence=True,
        outcome=CheckOutcome.REVIEW if review else CheckOutcome.INFO, control_id=cid,
    )


def check_network() -> list[Finding]:
    adapters = _query(
        "Get-NetAdapter | Select-Object Name,Status,InterfaceDescription,ifIndex"
    )
    routes = _query(
        "Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '0.0.0.0/0' "
        "| Select-Object InterfaceIndex,NextHop,RouteMetric"
    )
    addresses = _query(
        "Get-NetIPAddress -AddressFamily IPv6 | Select-Object IPAddress,InterfaceIndex,"
        "AddressState"
    )
    global_count = 0
    if addresses is not None:
        for row in addresses:
            try:
                raw = row.get("IPAddress")
                if not isinstance(raw, str):
                    raise ValueError("Invalid address type")
                address = ipaddress.IPv6Address(raw)
                global_count += int(address.is_global and not address.is_multicast)
            except ValueError:
                addresses = None
                break
    return [
        _observed(
            "NET-001", "Network", "Network adapter inventory", adapters,
            "Adapter inventory only; does not establish VPN operation or traffic paths.",
            required=("Name", "Status", "ifIndex"),
        ),
        _observed(
            "NET-002", "Network", "IPv4 default routes", routes,
            "Observed default routes; per-application routing is not established.",
            empty_ok=True, required=("InterfaceIndex", "NextHop", "RouteMetric"),
        ),
        _observed(
            "NET-003", "Network", "IPv6 address inventory", addresses,
            ("IPv6 inventory unavailable or malformed. " if addresses is None else
             f"Globally scoped address candidates: {global_count}. ")
            + "Address presence does not establish external reachability.",
            review=global_count > 0, empty_ok=True,
        ),
    ]


def check_dns() -> list[Finding]:
    rows = _query(
        "Get-DnsClientServerAddress | Select-Object InterfaceIndex,AddressFamily,ServerAddresses"
    )
    return [
        _observed(
            "DNS-001", "DNS", "Configured DNS servers", rows,
            "Per-interface DNS configuration; not proof of actual DNS query routing.",
            required=("InterfaceIndex", "AddressFamily", "ServerAddresses"),
        ),
        Finding(
            "DNS", "Linux stub resolver", "Not applicable on Windows", Severity.INFO,
            "Windows uses its own DNS client architecture.",
            outcome=CheckOutcome.UNKNOWN, control_id="DNS-002",
            execution=ExecutionState.NOT_APPLICABLE,
        ),
    ]


def check_host() -> list[Finding]:
    return [
        Finding(
            "Host", "Hostname", socket.gethostname(), Severity.INFO,
            "Local hostname observation, not an identifiability score.",
            sensitive=True, control_id="HST-001",
        ),
        Finding(
            "Host", "Linux machine-ID", "Not applicable on Windows", Severity.INFO,
            "No Windows machine identifiers are collected.",
            outcome=CheckOutcome.UNKNOWN, control_id="HST-002",
            execution=ExecutionState.NOT_APPLICABLE,
        ),
    ]


def _disabled(value: object) -> bool:
    # Windows cmdlets may serialize their Boolean/enum fields as numbers or strings.
    return value is False or str(value).strip().lower() in {"false", "0", "off"}


def _known_state(value: object) -> bool:
    return str(value).strip().lower() in {"true", "false", "0", "1", "on", "off"}


def _security_rows(rows: list[dict] | None, fields: tuple[str, ...]) -> list[dict] | None:
    if rows is None or any(
        not _known_state(row.get(field)) for row in rows for field in fields
    ):
        return None
    return rows


def check_endpoint() -> list[Finding]:
    firewall = _query("Get-NetFirewallProfile | Select-Object Name,Enabled")
    defender = _query(
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled"
    )
    bitlocker = _query(
        "Get-BitLockerVolume | Select-Object MountPoint,ProtectionStatus,VolumeStatus"
    )
    firewall = _security_rows(firewall, ("Enabled",))
    defender = _security_rows(defender, ("AntivirusEnabled", "RealTimeProtectionEnabled"))
    bitlocker = _security_rows(bitlocker, ("ProtectionStatus",))
    return [
        _observed(
            "WIN-001", "Endpoint", "Windows firewall profiles", firewall,
            "Configured profile state; not a firewall effectiveness test.",
            review=bool(firewall and any(_disabled(row.get("Enabled")) for row in firewall)),
        ),
        _observed(
            "WIN-002", "Endpoint", "Microsoft Defender status", defender,
            "Observed Defender status; another security product may be active.",
            review=bool(defender and any(
                _disabled(row.get("RealTimeProtectionEnabled"))
                or _disabled(row.get("AntivirusEnabled")) for row in defender
            )),
        ),
        _observed(
            "WIN-003", "Endpoint", "BitLocker protection", bitlocker,
            "Observed volume protection status; availability depends on edition and rights.",
            review=bool(bitlocker and any(
                _disabled(row.get("ProtectionStatus")) for row in bitlocker
            )),
        ),
    ]


def _configured_switch(
    cid: str, title: str, rows: list[dict] | None, field: str,
    expected: bool, details: str,
) -> Finding:
    if rows is None or len(rows) != 1 or not _known_state(rows[0].get(field)):
        return Finding(
            "Endpoint", title, "Unavailable or unrecognized", Severity.INFO, details,
            control_id=cid, outcome=CheckOutcome.UNKNOWN, execution=ExecutionState.ERROR,
        )
    enabled = not _disabled(rows[0][field])
    matches = enabled == expected
    return Finding(
        "Endpoint", title, "Enabled" if enabled else "Disabled",
        Severity.INFO if matches else Severity.MEDIUM, details,
        control_id=cid, outcome=CheckOutcome.PASS if matches else CheckOutcome.REVIEW,
    )


def check_platform_security() -> list[Finding]:
    uac = _query(
        "Get-ItemProperty -LiteralPath "
        "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
        "-Name EnableLUA | Select-Object EnableLUA"
    )
    smb = _query("Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol")
    boot = _query("[pscustomobject]@{Enabled=(Confirm-SecureBootUEFI)}")
    return [
        _configured_switch(
            "WIN-004", "User Account Control", uac, "EnableLUA", True,
            "The EnableLUA policy is recorded; individual elevation policies are not assessed.",
        ),
        _configured_switch(
            "WIN-005", "SMBv1 server configuration", smb, "EnableSMB1Protocol", False,
            "Server protocol configuration only, not client support or remote reachability.",
        ),
        _configured_switch(
            "WIN-006", "Secure Boot", boot, "Enabled", True,
            "Firmware status requires supported UEFI and sufficient permissions.",
        ),
    ]


def check_dns_policy() -> list[Finding]:
    rules = _query(
        "Get-DnsClientNrptPolicy -Effective | Select-Object Namespace,NameServers"
    )
    doh = _query(
        "Get-DnsClientDohServerAddress | Select-Object ServerAddress,AllowFallbackToUdp,"
        "AutoUpgrade"
    )
    return [
        _observed(
            "DNS-003", "DNS", "Resolver routing policy", rules,
            "Effective NRPT inventory, not proof of actual DNS query routing.", empty_ok=True,
            required=("Namespace",),
        ),
        _observed(
            "DNS-004", "DNS", "Encrypted DNS configuration", doh,
            "Configured DoH server mappings, not proof of encrypted DNS use.", empty_ok=True,
            required=("ServerAddress", "AllowFallbackToUdp", "AutoUpgrade"),
        ),
    ]

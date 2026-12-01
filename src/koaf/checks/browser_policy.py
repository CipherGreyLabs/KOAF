"""Inspect selected local enterprise policy sources, not effective browser policy."""

import json
import os
import platform
from pathlib import Path

from koaf.checks.firefox import _local_path, _read_prefs
from koaf.models import CheckOutcome, ExecutionState, Finding, Severity

_SOURCES = (
    ("BRW-010", "Chrome managed policy", r"SOFTWARE\Policies\Google\Chrome",
     ("/etc/opt/chrome/policies/managed",), ("DnsOverHttpsMode", "SafeBrowsingProtectionLevel")),
    ("BRW-011", "Edge managed policy", r"SOFTWARE\Policies\Microsoft\Edge",
     ("/etc/opt/edge/policies/managed",), ("DnsOverHttpsMode", "SmartScreenEnabled")),
    ("BRW-012", "Firefox enterprise policy", r"SOFTWARE\Policies\Mozilla\Firefox",
     ("/etc/firefox/policies/policies.json", "/usr/lib/firefox/distribution/policies.json",
      "/usr/lib/firefox-esr/distribution/policies.json"), ("DisableTelemetry", "DNSOverHTTPS")),
)


def _windows_values(key: str, names: tuple[str, ...]) -> set[str]:
    import winreg

    found = set()
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(hive, key) as handle:
                for name in names:
                    try:
                        winreg.QueryValueEx(handle, name)
                        found.add(name)
                    except FileNotFoundError:
                        try:
                            with winreg.OpenKey(handle, name):
                                found.add(name)
                        except FileNotFoundError:
                            pass
        except FileNotFoundError:
            continue
    return found


def _linux_values(paths: tuple[str, ...], names: tuple[str, ...]) -> set[str]:
    found = set()
    count = 0
    for raw in paths:
        path = Path(raw)
        if not _local_path(path):
            continue
        if path.is_dir():
            candidates = path.glob("*.json")
        elif path.is_file():
            candidates = (path,)
        else:
            continue
        for candidate in candidates:
            count += 1
            if count > 64:
                raise ValueError("Too many policy files")
            data = json.loads(_read_prefs(candidate))
            if not isinstance(data, dict):
                raise ValueError("Invalid policy document")
            if candidate.name == "policies.json" and "policies" in data:
                data = data["policies"]
            if not isinstance(data, dict):
                raise ValueError("Invalid policy object")
            found.update(name for name in names if name in data)
    return found


def check_browser_policy() -> list[Finding]:
    findings = []
    for cid, title, key, paths, names in _SOURCES:
        try:
            if platform.system() == "Windows":
                found = _windows_values(key, names)
                if cid == "BRW-012":
                    for variable in ("ProgramFiles", "ProgramFiles(x86)"):
                        root = os.environ.get(variable)
                        if root:
                            path = Path(root) / "Mozilla Firefox/distribution/policies.json"
                            found.update(_linux_values((str(path),), names))
            else:
                found = _linux_values(paths, names)
        except (OSError, ValueError, UnicodeError):
            findings.append(Finding(
                "Browser", title, "Policy source unreadable", Severity.INFO,
                "The local policy source could not be inspected.",
                control_id=cid, outcome=CheckOutcome.UNKNOWN, execution=ExecutionState.ERROR,
            ))
            continue
        findings.append(Finding(
            "Browser", title,
            "Selected policy keys present" if found else "No selected policy keys found",
            Severity.INFO,
            "Local mandatory policy inventory only. Browser installation, policy precedence, "
            "cloud policy and effective settings are not established.",
            evidence=", ".join(sorted(found)), control_id=cid,
            outcome=CheckOutcome.INFO if found else CheckOutcome.UNKNOWN,
        ))
    return findings

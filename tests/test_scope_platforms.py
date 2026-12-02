"""Cross-platform contract tests; no live external services."""

import json

from koaf import engine, windows
from koaf.checks.firefox import _parse_prefs, _select_profile
from koaf.checks.network import _extract_ipv6_addresses
from koaf.controls import CATALOG, normalize_group
from koaf.models import CheckOutcome, ExecutionState
from koaf.shell import CmdResult


class Logger:
    def info(self, *_args):
        pass


def test_registry_materializes_absent_controls():
    results = normalize_group("firefox", [], failed=True)
    assert len(results) == 9
    assert {f.control_id for f in results} == {c.id for c in CATALOG["firefox"]}
    assert all(f.execution == ExecutionState.ERROR for f in results)
    assert all(f.outcome == CheckOutcome.UNKNOWN for f in results)


def test_windows_dispatch_and_registry(monkeypatch):
    monkeypatch.setattr(engine.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows, "_query", lambda _: None)
    monkeypatch.setattr(engine, "check_firefox", lambda: [])
    monkeypatch.setattr(engine, "check_browser_policy", lambda: [])
    findings, _alerts = engine.AuditEngine(Logger()).run()
    indexed = {f.control_id: f for f in findings if f.control_id}
    assert set(indexed) == {c.id for group in CATALOG.values() for c in group}
    assert indexed["WIN-001"].outcome == CheckOutcome.UNKNOWN
    assert indexed["DNS-002"].execution == ExecutionState.NOT_APPLICABLE
    assert indexed["EXT-003"].execution == ExecutionState.SKIPPED
    assert all(f.category != "Engine" for f in findings)


def test_windows_powershell_json_parsing(monkeypatch):
    monkeypatch.setattr(
        windows, "run_cmd",
        lambda *_a, **_kw: CmdResult(0, json.dumps([{"Name": "Public", "Enabled": False}]), ""),
    )
    assert windows._query("Get-NetFirewallProfile") == [
        {"Name": "Public", "Enabled": False}
    ]


def test_windows_firewall_observation(monkeypatch):
    monkeypatch.setattr(
        windows, "_query",
        lambda expression: [{"Enabled": False}] if "Firewall" in expression else None,
    )
    firewall, defender, disk = windows.check_endpoint()
    assert firewall.outcome == CheckOutcome.REVIEW
    assert defender.outcome == CheckOutcome.UNKNOWN
    assert disk.outcome == CheckOutcome.UNKNOWN
    assert firewall.to_dict(redact=True)["evidence"] == "REDACTED"


def test_ipv6_special_ranges_are_not_global():
    _, addresses = _extract_ipv6_addresses(
        "inet6 fd00::1/64\ninet6 2001:db8::1/64\ninet6 ff02::1/64\n"
    )
    assert addresses == []


def test_firefox_block_comments_not_evaluated():
    assert not _parse_prefs('/*\nuser_pref("webgl.disabled", true);\n*/')


def test_firefox_configured_default_profile(tmp_path):
    profile = tmp_path / "Profiles" / "actual"
    profile.mkdir(parents=True)
    (profile / "prefs.js").write_text("", encoding="utf-8")
    (tmp_path / "profiles.ini").write_text(
        "[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/actual\nDefault=1\n",
        encoding="utf-8",
    )
    assert _select_profile(tmp_path, []) == profile


def test_firefox_install_defaults_take_precedence_and_must_agree(tmp_path):
    legacy = tmp_path / "legacy"
    current = tmp_path / "current"
    for profile in (legacy, current):
        profile.mkdir()
        (profile / "prefs.js").write_text("", encoding="utf-8")
    config = tmp_path / "profiles.ini"
    lines = "[Profile0]\nIsRelative=1\nPath=legacy\nDefault=1\n[InstallA]\nDefault=current\n"
    config.write_text(lines, encoding="utf-8")
    assert _select_profile(tmp_path, [legacy, current]) == current
    config.write_text(lines + "[InstallB]\nDefault=legacy\n", encoding="utf-8")
    assert _select_profile(tmp_path, [legacy, current]) is None



def test_windows_numeric_status_values(monkeypatch):
    def query(expression):
        if "Firewall" in expression:
            return [{"Enabled": 0}]
        if "MpComputerStatus" in expression:
            return [{"AntivirusEnabled": False, "RealTimeProtectionEnabled": True}]
        return [{"ProtectionStatus": 0}]

    monkeypatch.setattr(windows, "_query", query)
    assert all(f.outcome == CheckOutcome.REVIEW for f in windows.check_endpoint())


def test_empty_windows_route_inventory_is_observed(monkeypatch):
    monkeypatch.setattr(windows, "_query", lambda _: [])
    assert windows.check_network()[1].outcome == CheckOutcome.INFO


def test_windows_missing_security_fields_are_unknown(monkeypatch):
    monkeypatch.setattr(windows, "_query", lambda _: [{"Unexpected": True}])
    assert all(f.outcome == CheckOutcome.UNKNOWN for f in windows.check_endpoint())


def test_windows_missing_network_and_dns_fields_are_unknown(monkeypatch):
    monkeypatch.setattr(windows, "_query", lambda _: [{"Unexpected": True}])
    findings = windows.check_network() + windows.check_dns() + windows.check_dns_policy()
    assert all(f.outcome == CheckOutcome.UNKNOWN for f in findings)
    assert all(f.execution == ExecutionState.ERROR for f in findings
               if f.execution != ExecutionState.NOT_APPLICABLE)


def test_windows_access_denied_is_unknown(monkeypatch):
    monkeypatch.setattr(
        windows, "run_cmd",
        lambda *_a, **_kw: CmdResult(1, "", "Access denied"),
    )
    assert all(f.outcome == CheckOutcome.UNKNOWN for f in windows.check_endpoint())

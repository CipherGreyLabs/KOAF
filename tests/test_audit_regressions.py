"""Regression tests for privacy-first audit behavior and correctness."""

from urllib.request import Request

import pytest

from koaf.checks import external as external_checks
from koaf.checks import firefox as firefox_checks
from koaf.checks import host as host_checks
from koaf.checks import network as network_checks
from koaf.shell import CmdResult


def _mock_network_command(argv, timeout=3):
    if argv == ["ip", "a"]:
        return CmdResult(
            0,
            "2: eth0: <BROADCAST,UP> mtu 1500\n"
            "    inet 192.0.2.10/24 scope global eth0\n"
            "    inet6 fe80::10/64 scope link\n"
            "    alternative name wiggle-wg-marker",
            "",
        )
    if argv == ["ip", "route"]:
        return CmdResult(0, "192.0.2.0/24 dev eth0\ndefault via 192.0.2.1 dev eth0", "")
    return CmdResult(0, "", "")


def test_vpn_check_matches_interfaces_not_arbitrary_output(monkeypatch):
    monkeypatch.setattr(network_checks, "run_cmd", _mock_network_command)
    findings = network_checks.check_network()
    vpn = next(f for f in findings if f.control_id == "NET-001")
    route = next(f for f in findings if f.title == "Default route")
    assert vpn.status == "No tunnel type observed"
    assert route.status == "default via 192.0.2.1 dev eth0"


def test_network_reports_unknown_when_ip_tool_fails(monkeypatch):
    monkeypatch.setattr(
        network_checks, "run_cmd", lambda _argv, timeout=3: CmdResult(127, "", "missing")
    )
    findings = network_checks.check_network()
    assert next(f for f in findings if f.control_id == "NET-001").status == (
        "Unable to inspect interfaces"
    )
    assert next(f for f in findings if f.title == "IPv6 exposure").status == (
        "Unable to inspect IPv6 addresses"
    )


def test_link_local_observation_does_not_hide_unavailable_ipv6_routes(monkeypatch):
    def command(argv, timeout=3):
        if argv == ["ip", "-6", "route"]:
            return CmdResult(1, "", "unavailable")
        return _mock_network_command(argv, timeout)

    monkeypatch.setattr(network_checks, "run_cmd", command)
    findings = network_checks.check_network()
    ipv6 = next(f for f in findings if f.control_id == "NET-003")
    assert ipv6.status == "IPv6 routes unavailable"
    assert ipv6.outcome.value == "UNKNOWN"
    assert ipv6.execution.value == "ERROR"


def test_machine_id_contents_are_never_read(tmp_path, monkeypatch):
    machine_id = tmp_path / "machine-id"
    machine_id.write_text("super-secret-stable-identifier")
    monkeypatch.setattr(host_checks, "Path", lambda _path: machine_id)
    finding = next(
        f for f in host_checks.check_host() if f.title == "Machine ID presence"
    )
    assert finding.status == "Present"
    assert finding.evidence == ""
    assert "super-secret" not in str(finding.to_dict())


def test_firefox_parser_ignores_comments_and_uses_last_assignment():
    settings = firefox_checks._parse_prefs(
        '// user_pref("media.peerconnection.enabled", false);\n'
        'user_pref("media.peerconnection.enabled", true);\n'
        'user_pref("media.peerconnection.enabled", false);\n'
    )
    assert settings["media.peerconnection.enabled"] == "false"


def test_firefox_startup_override_is_not_live_policy(tmp_path, monkeypatch):
    profile = tmp_path / ".mozilla" / "firefox" / "test.default-release"
    profile.mkdir(parents=True)
    (profile / "prefs.js").write_text(
        'user_pref("media.peerconnection.enabled", true);\n'
    )
    (profile / "user.js").write_text(
        'user_pref("media.peerconnection.enabled", false);\n'
    )
    monkeypatch.setattr(firefox_checks.platform, "system", lambda: "Linux")
    monkeypatch.setattr(firefox_checks.Path, "home", lambda: tmp_path)
    finding = next(
        f for f in firefox_checks.check_firefox() if f.title == "Firefox WebRTC exposure"
    )
    assert finding.status == "Startup override differs from stored preference"
    assert finding.outcome.value == "UNKNOWN"


@pytest.mark.parametrize(("mode", "status", "outcome"), [
    ("2", "DoH first", "INFO"),
    ("5", "Explicitly off", "INFO"),
    ("99", "Stored DoH mode unrecognized", "UNKNOWN"),
])
def test_firefox_doh_mode_is_an_observation(tmp_path, monkeypatch, mode, status, outcome):
    profile = tmp_path / ".mozilla" / "firefox" / "fixture.default-release"
    profile.mkdir(parents=True)
    (profile / "prefs.js").write_text(f'user_pref("network.trr.mode", {mode});\n', encoding="utf-8")
    monkeypatch.setattr(firefox_checks.platform, "system", lambda: "Linux")
    monkeypatch.setattr(firefox_checks.Path, "home", lambda: tmp_path)
    finding = next(f for f in firefox_checks.check_firefox() if f.control_id == "BRW-005")
    assert (finding.status, finding.outcome.value) == (status, outcome)


def test_redirect_to_unapproved_host_is_rejected_before_request():
    handler = external_checks._AllowlistedRedirectHandler()
    original = Request("https://api.ipify.org")
    with pytest.raises(ValueError, match="not permitted"):
        handler.redirect_request(original, None, 302, "Found", {}, "https://evil.example/")

    allowed = handler.redirect_request(
        original, None, 302, "Found", {}, "https://api6.ipify.org/"
    )
    assert allowed.full_url == "https://api6.ipify.org/"


def test_external_ipv4_response_is_validated_before_provider_lookup(monkeypatch):
    monkeypatch.setattr(external_checks, "_http_text", lambda *_a, **_kw: "not-an-ip")

    calls = []

    def unexpected_provider_lookup(*_a, **_kw):
        calls.append(True)
        raise AssertionError("Provider lookup must not occur for an invalid IP")

    monkeypatch.setattr(external_checks, "_http_json", unexpected_provider_lookup)
    findings = external_checks.check_external(enabled=True)
    assert len(findings) == 3
    assert findings[0].status == "Unable to retrieve"
    assert not calls
    assert findings[1].execution.value == "SKIPPED"
    assert findings[2].outcome.value == "UNKNOWN"

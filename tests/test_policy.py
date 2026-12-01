import json

from koaf import windows
from koaf.checks import browser_policy, dns
from koaf.models import CheckOutcome, ExecutionState
from koaf.shell import CmdResult


def test_policy_inventory_does_not_collect_values(tmp_path):
    (tmp_path / "policy.json").write_text(json.dumps({
        "DnsOverHttpsMode": "secure", "PrivateExample": "fixture.local",
    }), encoding="utf-8")
    assert browser_policy._linux_values(
        (str(tmp_path),), ("DnsOverHttpsMode",)
    ) == {"DnsOverHttpsMode"}


def test_browser_policy_missing_is_unknown(monkeypatch):
    monkeypatch.setattr(browser_policy.platform, "system", lambda: "Linux")
    monkeypatch.setattr(browser_policy, "_linux_values", lambda *_: set())
    assert all(f.outcome == CheckOutcome.UNKNOWN
               for f in browser_policy.check_browser_policy())


def test_browser_policy_error_is_unknown(monkeypatch):
    def fail(*_args):
        raise ValueError("fixture")

    monkeypatch.setattr(browser_policy.platform, "system", lambda: "Linux")
    monkeypatch.setattr(browser_policy, "_linux_values", fail)
    assert all(f.execution == ExecutionState.ERROR
               for f in browser_policy.check_browser_policy())


def test_linux_dns_policy_redacts_evidence(monkeypatch):
    monkeypatch.setattr(dns, "run_cmd", lambda *_a, **_kw: CmdResult(0, "fixture.local", ""))
    assert all(f.to_dict(redact=True)["evidence"] == "REDACTED"
               for f in dns.check_dns_policy())


def test_windows_dns_policy_empty_and_unavailable(monkeypatch):
    monkeypatch.setattr(windows, "_query", lambda _: [])
    assert all(f.outcome == CheckOutcome.INFO for f in windows.check_dns_policy())
    monkeypatch.setattr(windows, "_query", lambda _: None)
    assert all(f.outcome == CheckOutcome.UNKNOWN for f in windows.check_dns_policy())

from koaf.checks import dns
from koaf.models import CheckOutcome, ExecutionState
from koaf.shell import CmdResult


def test_direct_resolver_does_not_require_stub_check(tmp_path, monkeypatch):
    config = tmp_path / "resolv.conf"
    config.write_text("nameserver 192.0.2.53\n", encoding="utf-8")
    monkeypatch.setattr(dns, "Path", lambda _: config)
    findings = dns.check_dns()
    assert findings[0].outcome == CheckOutcome.INFO
    assert findings[0].to_dict(redact=True)["evidence"] == "REDACTED"
    assert findings[1].execution == ExecutionState.NOT_APPLICABLE


def test_loopback_resolver_without_upstream_is_unknown(tmp_path, monkeypatch):
    config = tmp_path / "resolv.conf"
    config.write_text("nameserver ::1\n", encoding="utf-8")
    monkeypatch.setattr(dns, "Path", lambda _: config)
    monkeypatch.setattr(dns, "run_cmd", lambda *_a, **_kw: CmdResult(1, "", "missing"))
    findings = dns.check_dns()
    assert findings[1].outcome == CheckOutcome.UNKNOWN
    assert findings[1].execution == ExecutionState.ERROR


def test_invalid_resolver_entries_are_reported(tmp_path, monkeypatch):
    config = tmp_path / "resolv.conf"
    config.write_text("nameserver invalid\nnameserver 0.0.0.0\n", encoding="utf-8")
    monkeypatch.setattr(dns, "Path", lambda _: config)
    findings = dns.check_dns()
    assert findings[0].outcome == CheckOutcome.REVIEW
    assert findings[1].execution == ExecutionState.SKIPPED


def test_partial_resolver_config_cannot_rule_out_a_stub(tmp_path, monkeypatch):
    config = tmp_path / "resolv.conf"
    config.write_text("nameserver 192.0.2.53\nnameserver invalid\n", encoding="utf-8")
    monkeypatch.setattr(dns, "Path", lambda _: config)
    _, stub = dns.check_dns()
    assert stub.selected
    assert stub.execution == ExecutionState.SKIPPED
    assert stub.outcome == CheckOutcome.UNKNOWN

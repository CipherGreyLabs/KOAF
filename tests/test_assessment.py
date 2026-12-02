"""Outcome semantics and coverage stay consistent across CLI, JSON and GUI."""

import json
from dataclasses import replace

from koaf.assessment import summarize_coverage
from koaf.cli import render_json
from koaf.controls import normalize_group
from koaf.engine import AuditEngine
from koaf.gui import DashboardServer
from koaf.models import CheckOutcome, ExecutionState, Finding, Severity


def _finding(category, title, severity, outcome):
    return Finding(
        category=category,
        title=title,
        status=title,
        severity=severity,
        outcome=outcome,
        details="Fixture-only observation.",
    )


def test_coverage_counts_only_primary_controls_and_preserves_categories():
    controls = [
        _finding("Network", "No route data", Severity.INFO, CheckOutcome.UNKNOWN),
        _finding("Network", "IPv6 surface", Severity.MEDIUM, CheckOutcome.REVIEW),
        _finding("Browser", "WebRTC policy", Severity.LOW, CheckOutcome.PASS),
        _finding("Host", "Machine ID present", Severity.INFO, CheckOutcome.INFO),
        _finding("Correlation", "Repeated IPv6 warning", Severity.HIGH, CheckOutcome.REVIEW),
    ]
    coverage = summarize_coverage(controls)

    assert coverage["status"] == "PARTIAL"
    assert coverage["total_controls"] == 4
    assert coverage["assessed_controls"] == 3
    assert coverage["unknown_controls"] == 1
    assert coverage["outcomes"] == {
        "PASS": 1, "REVIEW": 1, "FAIL": 0, "UNKNOWN": 1, "INFO": 1
    }
    assert coverage["categories"]["Network"]["total"] == 2
    assert "Correlation" not in coverage["categories"]


def test_unknown_only_is_not_a_successful_assessment():
    result = summarize_coverage([
        _finding("External", "Opted out", Severity.INFO, CheckOutcome.UNKNOWN),
    ])
    assert result["status"] == "NOT_ASSESSED"
    assert result["assessed_controls"] == 0


def test_info_only_is_not_a_security_pass():
    controls = [_finding("Host", "Machine ID present", Severity.INFO, CheckOutcome.INFO)]
    summary = AuditEngine(logger=None).score(controls, [])[0]
    assert summary.outcome == CheckOutcome.UNKNOWN
    assert summary.severity == Severity.INFO
    assert "no controls evaluated" in summary.status


def test_cli_json_and_dashboard_have_the_same_assessment(capsys):
    controls = [
        _finding("External", "Public IPv4 skipped", Severity.INFO, CheckOutcome.UNKNOWN),
        _finding("Browser", "Firefox configured", Severity.LOW, CheckOutcome.PASS),
    ]
    render_json(controls, [], redact=True)
    cli_data = json.loads(capsys.readouterr().out)

    server = DashboardServer(controls, [], redaction_locked=True)
    try:
        dashboard = server.report(redact=True)
    finally:
        server.server_close()

    assert cli_data["assessment"] == dashboard["assessment"]
    assert cli_data["findings"][0]["outcome"] == "UNKNOWN"
    assert dashboard["assessment"]["status"] == "PARTIAL"


def test_high_severity_correlation_is_not_primary_failure():
    engine = AuditEngine(logger=None)
    primary = [_finding("External", "Skipped", Severity.INFO, CheckOutcome.UNKNOWN)]
    correlations = [
        _finding("Correlation", "Speculative risk", Severity.HIGH, CheckOutcome.REVIEW)
    ]
    summary = engine.score(primary, correlations)[0]
    assert summary.severity == Severity.INFO
    assert summary.outcome == CheckOutcome.UNKNOWN


def test_default_external_check_is_explicitly_unknown():
    from koaf.checks.external import check_external

    finding = check_external()[0]
    assert finding.outcome == CheckOutcome.UNKNOWN
    assert finding.severity == Severity.INFO


def test_inconclusive_external_ipv6_remains_unknown(monkeypatch):
    from koaf.checks import external

    def fake_text(url: str, timeout: int = 5) -> str:
        if "api6.ipify.org" in url:
            return "198.51.100.44"  # An IPv4 response is not a confirmed IPv6 absence.
        return "203.0.113.44"

    monkeypatch.setattr(external, "_http_text", fake_text)
    monkeypatch.setattr(
        external, "_http_json", lambda _url, timeout=5: {"org": "Example ISP"}
    )
    findings = external.check_external(enabled=True)
    ipv6 = next(item for item in findings if item.title == "Public IPv6")

    assert ipv6.outcome == CheckOutcome.UNKNOWN
    assert ipv6.severity == Severity.INFO
    assert "does not prove" in ipv6.details



def test_inapplicable_and_duplicate_controls_do_not_inflate_coverage():
    findings = [
        Finding("Host", "Hostname", "Observed", Severity.INFO, "Fixture",
                control_id="HST-001"),
        Finding("Host", "Hostname", "Duplicate", Severity.HIGH, "Fixture",
                control_id="HST-001", outcome=CheckOutcome.REVIEW),
        Finding("Endpoint", "Firewall", "Not applicable", Severity.HIGH, "Fixture",
                control_id="WIN-001", outcome=CheckOutcome.FAIL,
                execution=ExecutionState.NOT_APPLICABLE),
    ]
    coverage = summarize_coverage(findings)
    assert coverage["total_controls"] == 1
    assert coverage["assessed_controls"] == 0
    assert coverage["execution"]["ERROR"] == 1
    assert AuditEngine(None).score(findings, [])[0].severity == Severity.INFO


def test_skipped_control_cannot_count_as_pass():
    finding = Finding("Host", "Hostname", "Skipped", Severity.INFO, "Fixture",
                      control_id="HST-001", outcome=CheckOutcome.PASS,
                      execution=ExecutionState.SKIPPED)
    assert summarize_coverage([finding])["unknown_controls"] == 1
    assert finding.to_dict()["outcome"] == "UNKNOWN"


def test_collector_conflicts_are_order_independent_and_discard_evidence():
    observed = Finding(
        "Host", "Hostname", "test-host.local", Severity.INFO, "Fixture",
        control_id="HST-001",
    )
    contradictory = replace(observed, status="other-host.local", outcome=CheckOutcome.REVIEW)
    findings = normalize_group("host", [observed, contradictory])
    assert findings == normalize_group("host", [contradictory, observed, observed])
    assert findings[0].execution == ExecutionState.ERROR
    assert findings[0].outcome == CheckOutcome.UNKNOWN
    assert "host.local" not in json.dumps(findings[0].to_dict())
    assert normalize_group("host", [observed, observed])[0] == observed



def test_selected_coverage_distinguishes_observation_from_evaluation():
    external = normalize_group("external", [], skipped=True)
    records = external + [
        Finding("Host", "Hostname", "Observed", Severity.INFO, "Fixture",
                control_id="HST-001"),
        Finding("Endpoint", "UAC", "Enabled", Severity.INFO, "Fixture",
                control_id="WIN-004", outcome=CheckOutcome.PASS),
        Finding("DNS", "Resolvers", "Unavailable", Severity.INFO, "Fixture",
                control_id="DNS-001", outcome=CheckOutcome.UNKNOWN,
                execution=ExecutionState.ERROR),
    ]
    coverage = summarize_coverage(records)
    assert coverage["selection"] == {
        "selected_controls": 3,
        "not_selected_controls": 3,
        "attempted_controls": 3,
        "observed_controls": 2,
        "evaluated_controls": 1,
        "informational_controls": 1,
        "unknown_controls": 1,
    }
    assert coverage["total_controls"] == 6

from koaf.models import CheckOutcome, Finding, Severity


def test_finding_to_dict_serializes_severity_value():
    finding = Finding(
        category="Network",
        title="IPv6 exposure",
        status="Only link-local IPv6 present",
        severity=Severity.LOW,
        details="Only link-local IPv6 addresses were detected.",
        evidence="fe80::1",
    )

    assert finding.to_dict() == {
        "category": "Network",
        "title": "IPv6 exposure",
        "status": "Only link-local IPv6 present",
        "severity": "LOW",
        "outcome": "INFO",
        "control_id": "",
        "execution": "COMPLETED",
        "selected": True,
        "details": "Only link-local IPv6 addresses were detected.",
        "evidence": "fe80::1",
    }


def test_sensitive_finding_can_be_redacted():
    finding = Finding(
        category="External",
        title="Public IPv4",
        status="203.0.113.10",
        severity=Severity.INFO,
        details="Public IPv4 visible externally.",
        evidence="route evidence",
        sensitive=True,
    )

    redacted = finding.to_dict(redact=True)

    assert redacted["status"] == "REDACTED"
    assert redacted["evidence"] == "REDACTED"


def test_sensitive_evidence_can_be_redacted_without_hiding_status():
    finding = Finding(
        category="External",
        title="External provider classification",
        status="Residential ISP-like provider",
        severity=Severity.INFO,
        details="Heuristic provider classification.",
        evidence="AS64500 Example ISP",
        sensitive_evidence=True,
    )

    redacted = finding.to_dict(redact=True)

    assert redacted["status"] == "Residential ISP-like provider"
    assert redacted["evidence"] == "REDACTED"


def test_outcome_is_preserved_after_sensitive_redaction():
    finding = Finding(
        category="Network",
        title="Private route",
        status="via 10.0.0.1 dev tun0",
        severity=Severity.MEDIUM,
        details="Review tunnel route.",
        sensitive=True,
        outcome=CheckOutcome.REVIEW,
    )

    serialized = finding.to_dict(redact=True)

    assert serialized["status"] == "REDACTED"
    assert serialized["outcome"] == "REVIEW"
    assert "10.0.0.1" not in str(serialized)


def test_identifier_control_redacts_even_without_collector_flag():
    finding = Finding(
        "Host", "Hostname", "fixture.local", Severity.INFO, "Fixture",
        evidence="fixture.local", control_id="HST-001",
    )
    assert finding.to_dict(redact=True)["status"] == "REDACTED"
    assert finding.to_dict(redact=True)["evidence"] == "REDACTED"
    assert finding.to_dict(redact=False)["status"] == "fixture.local"


def test_known_network_evidence_is_redacted_without_flag():
    finding = Finding(
        "DNS", "Resolvers", "Configuration observed", Severity.INFO, "Fixture",
        evidence="192.0.2.1", control_id="DNS-001",
    )
    assert finding.to_dict(redact=True)["status"] == "Configuration observed"
    assert finding.to_dict(redact=True)["evidence"] == "REDACTED"


def test_engine_diagnostics_hide_unclassified_identifiers():
    finding = Finding(
        "Engine", "Collector failed", "fixture.local", Severity.INFO, "Fixture",
        evidence="192.0.2.1",
    )
    assert finding.to_dict(redact=True)["status"] == "REDACTED"
    assert finding.to_dict(redact=True)["evidence"] == "REDACTED"

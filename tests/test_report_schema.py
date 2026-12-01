"""Validate the report contract without external services or real identifiers."""

import json
from importlib.resources import files

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from koaf.controls import CATALOG, normalize_group
from koaf.gui import DashboardServer
from koaf.models import CheckOutcome, Finding, Severity
from koaf.report import build_report


def _validator():
    schema = json.loads(
        files("koaf").joinpath("assets", "report.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _records():
    rows = []
    for group in CATALOG:
        rows.extend(normalize_group(group, [], skipped=group == "external"))
    return rows


@pytest.mark.parametrize("redact", [True, False])
def test_report_schema_accepts_shared_report(redact):
    _validator().validate(build_report(_records(), [], redact=redact))


def test_report_schema_accepts_dashboard_metadata():
    server = DashboardServer(_records(), [], redaction_locked=True)
    try:
        _validator().validate(server.report())
    finally:
        server.server_close()


@pytest.mark.parametrize("field", ["outcome", "execution", "control_id", "selected"])
def test_report_schema_rejects_invalid_finding_fields(field):
    finding = Finding(
        "Host", "Fixture", "Observed", Severity.INFO, "Test observation",
        control_id="HST-001", outcome=CheckOutcome.INFO,
    )
    report = build_report([finding], [], redact=True)
    report["findings"][0][field] = 123
    with pytest.raises(ValidationError):
        _validator().validate(report)


def test_report_schema_rejects_missing_coverage():
    report = build_report(_records(), [], redact=True)
    del report["assessment"]["selection"]
    with pytest.raises(ValidationError):
        _validator().validate(report)

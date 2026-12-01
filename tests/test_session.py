import threading
import time

from koaf.models import CheckOutcome, Finding, Severity
from koaf.session import AuditSession, compare_controls


def finding(outcome=CheckOutcome.INFO, status="fixture.local"):
    return Finding("Host", "Hostname", status, Severity.INFO, "Fixture",
                   control_id="HST-001", sensitive=True, outcome=outcome)


def wait_for(session, revision, state="idle"):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        report = session.report(False)
        if report["audit"]["revision"] == revision and report["audit"]["state"] == state:
            return report
        time.sleep(0.01)
    raise AssertionError("Session did not reach expected state")


def test_compare_excludes_raw_identifiers():
    assert compare_controls([finding()], [finding(status="other.example")]) == []
    changes = compare_controls([finding()], [finding(CheckOutcome.REVIEW)])
    assert changes == [{
        "control_id": "HST-001",
        "before": {"outcome": "INFO", "severity": "INFO", "execution": "COMPLETED"},
        "after": {"outcome": "REVIEW", "severity": "INFO", "execution": "COMPLETED"},
    }]


def test_session_keeps_previous_report_until_completion():
    release = threading.Event()

    def runner(progress):
        progress(0, 1)
        release.wait(3)
        progress(1, 1)
        return [finding(CheckOutcome.REVIEW, "new.example")], []

    session = AuditSession([finding()], [], runner=runner, redaction_locked=True)
    assert session.start()
    try:
        assert not session.start()
        report = session.report(False)
        assert report["audit"]["revision"] == 1
        assert report["audit"]["state"] == "running"
        assert report["findings"][0]["status"] == "REDACTED"
    finally:
        release.set()
    report = wait_for(session, 2)
    assert report["findings"][0]["status"] == "REDACTED"
    assert report["comparison"][0]["after"]["outcome"] == "REVIEW"
    assert "fixture.local" not in str(report)
    assert "new.example" not in str(report)
    assert len(report["history"]) == 2


def test_failed_audit_keeps_previous_report():
    def runner(progress):
        raise RuntimeError("private diagnostic")

    session = AuditSession([finding()], [], runner=runner, redaction_locked=False)
    assert session.start()
    report = wait_for(session, 1, "error")
    assert len(report["history"]) == 1
    assert "private diagnostic" not in str(report)
    assert report["findings"][0]["status"] == "fixture.local"


def test_history_is_bounded():
    def runner(progress):
        return [finding()], []

    session = AuditSession([finding()], [], runner=runner, redaction_locked=False)
    for revision in range(2, 14):
        assert session.start()
        report = wait_for(session, revision)
    assert [row["revision"] for row in report["history"]] == list(range(4, 14))


def test_closed_session_drops_references_and_rejects_late_results():
    entered = threading.Event()
    release = threading.Event()
    finished = threading.Event()

    def runner(progress):
        entered.set()
        release.wait(3)
        progress(1, 1)
        return [finding(status="late.example")], []

    session = AuditSession([finding()], [], runner=runner, redaction_locked=False)
    original_run = session._run

    def observed_run():
        try:
            original_run()
        finally:
            finished.set()

    session._run = observed_run
    assert session.start()
    try:
        assert entered.wait(2)
        session.close()
        assert not session.start()
        report = session.report(False)
        assert report["redacted"]
        assert not report["findings"]
        assert not report["history"]
        assert not report["audit"]["can_run"]
    finally:
        release.set()
    assert finished.wait(3)
    report = session.report(False)
    assert not report["findings"]
    assert report["audit"]["completed"] == 0
    assert not report["history"]

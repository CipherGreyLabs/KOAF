from koaf import windows
from koaf.checks import linux_security
from koaf.models import CheckOutcome, ExecutionState, Severity


def test_linux_reference_settings(monkeypatch):
    values = {
        "randomize_va_space": 2, "dmesg_restrict": 1, "kptr_restrict": 2,
        "protected_symlinks": 1, "protected_hardlinks": 1,
    }
    monkeypatch.setattr(linux_security, "_read_setting", lambda path: values[path.name])
    results = linux_security.check_endpoint()
    assert len(results) == 5
    assert all(f.outcome == CheckOutcome.PASS for f in results)


def test_linux_unavailable_and_deviating_settings(monkeypatch):
    values = {
        "randomize_va_space": 0, "dmesg_restrict": None, "kptr_restrict": 99,
        "protected_symlinks": 0, "protected_hardlinks": 1,
    }
    monkeypatch.setattr(linux_security, "_read_setting", lambda path: values[path.name])
    results = {f.control_id: f for f in linux_security.check_endpoint()}
    assert results["LNX-001"].outcome == CheckOutcome.REVIEW
    assert results["LNX-001"].severity == Severity.MEDIUM
    assert results["LNX-002"].execution == ExecutionState.ERROR
    assert results["LNX-003"].outcome == CheckOutcome.UNKNOWN
    assert results["LNX-005"].outcome == CheckOutcome.PASS


def test_linux_reader_rejects_missing_or_malformed_value(tmp_path):
    path = tmp_path / "setting"
    assert linux_security._read_setting(path) is None
    path.write_text("invalid", encoding="ascii")
    assert linux_security._read_setting(path) is None
    path.write_text("2\n", encoding="ascii")
    assert linux_security._read_setting(path) == 2


def test_windows_platform_security(monkeypatch):
    def query(expression):
        if "EnableLUA" in expression:
            return [{"EnableLUA": 1}]
        if "EnableSMB1Protocol" in expression:
            return [{"EnableSMB1Protocol": True}]
        return [{"Enabled": False}]

    monkeypatch.setattr(windows, "_query", query)
    uac, smb, boot = windows.check_platform_security()
    assert uac.outcome == CheckOutcome.PASS
    assert smb.outcome == CheckOutcome.REVIEW
    assert boot.outcome == CheckOutcome.REVIEW


def test_windows_platform_security_unavailable(monkeypatch):
    monkeypatch.setattr(windows, "_query", lambda _: None)
    assert all(f.outcome == CheckOutcome.UNKNOWN
               for f in windows.check_platform_security())


def test_windows_unexpected_switch_values(monkeypatch):
    monkeypatch.setattr(windows, "_query", lambda _: [{"Enabled": 2}])
    assert all(f.execution == ExecutionState.ERROR
               for f in windows.check_platform_security())

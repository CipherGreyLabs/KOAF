"""Regression tests for the audit remediation changes."""

import json
import os
from pathlib import Path

import pytest

from koaf import windows
from koaf.checks import firefox
from koaf.cli import _audit_exit_code
from koaf.models import CheckOutcome, ExecutionState, Finding, Severity
from koaf.shell import CmdResult


@pytest.mark.parametrize("value", [None, [], 42, "not-an-address", "192.0.2.1"])
def test_malformed_windows_ipv6_is_unknown(monkeypatch, value):
    monkeypatch.setattr(
        windows, "_query",
        lambda expression: [{"IPAddress": value}] if "Get-NetIPAddress" in expression else [],
    )
    result = windows.check_network()[2]
    assert result.outcome == CheckOutcome.UNKNOWN
    assert result.execution == ExecutionState.ERROR


def test_powershell_uses_native_directory_and_restricted_environment(monkeypatch):
    root, system = Path("fixture-windows"), Path("fixture-windows/System32")
    monkeypatch.setenv("SystemRoot", "untrusted-fixture")
    monkeypatch.setenv("PSModulePath", "untrusted-fixture")
    monkeypatch.setattr(windows, "_system_directories", lambda: (root, system))

    def command(argv, **kwargs):
        assert Path(argv[0]) == system / "WindowsPowerShell/v1.0/powershell.exe"
        assert kwargs["cwd"] == str(system)
        assert kwargs["env"]["SystemRoot"] == str(root)
        assert "untrusted-fixture" not in repr(kwargs["env"])
        assert "PSModulePath" in argv[-1]
        return CmdResult(0, json.dumps([{"Enabled": True}]), "")

    monkeypatch.setattr(windows, "run_cmd", command)
    assert windows._query("Get-MpComputerStatus") == [{"Enabled": True}]


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor-relative open")
def test_preference_open_rejects_replaced_parent(tmp_path, monkeypatch):
    base = tmp_path / "profile"
    base.mkdir()
    (base / "prefs.js").write_text("fixture", encoding="utf-8")
    target = tmp_path / "other"
    target.mkdir()
    (target / "prefs.js").write_text("outside", encoding="utf-8")
    original = firefox._local_path

    def swap(path):
        result = original(path)
        base.rename(tmp_path / "previous")
        base.symlink_to(target, target_is_directory=True)
        return result

    monkeypatch.setattr(firefox, "_local_path", swap)
    with pytest.raises(OSError):
        firefox._read_prefs(base / "prefs.js")


def test_firefox_inventory_is_bounded(tmp_path, monkeypatch):
    base = tmp_path / ".mozilla" / "firefox"
    base.mkdir(parents=True)
    for index in range(257):
        (base / str(index)).touch()
    monkeypatch.setattr(firefox.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(firefox.platform, "system", lambda: "Linux")
    with pytest.raises(ValueError, match="inventory exceeds"):
        firefox.check_firefox()


def test_strict_exit_codes_preserve_default_behavior():
    unknown = Finding(
        "Host", "Fixture", "Unavailable", Severity.INFO, "Fixture",
        outcome=CheckOutcome.UNKNOWN, execution=ExecutionState.ERROR,
    )
    review = Finding(
        "Endpoint", "Fixture", "Review", Severity.MEDIUM, "Fixture",
        outcome=CheckOutcome.REVIEW,
    )
    assert _audit_exit_code([unknown], False) == 0
    assert _audit_exit_code([unknown], True) == 3
    assert _audit_exit_code([review], True) == 4
    assert _audit_exit_code([unknown, review], True) == 4


@pytest.mark.skipif(os.name != "nt", reason="Native Windows file handles")
def test_windows_safe_file_open(tmp_path):
    from koaf.winfiles import open_local_file

    path = tmp_path / "prefs.js"
    path.write_bytes(b"fixture")
    with os.fdopen(open_local_file(path), "rb") as stream:
        assert stream.read() == b"fixture"


@pytest.mark.skipif(os.name != "nt", reason="Native Windows file handles")
def test_windows_safe_file_rejects_reparse_parent(tmp_path):
    from koaf.winfiles import open_local_file

    target = tmp_path / "target"
    target.mkdir()
    (target / "prefs.js").write_bytes(b"fixture")
    linked = tmp_path / "linked"
    try:
        linked.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("Runner cannot create symbolic links")
    with pytest.raises((OSError, ValueError)):
        open_local_file(linked / "prefs.js")


def test_strict_exit_requires_evaluated_controls():
    info = Finding("Host", "Fixture", "Observed", Severity.INFO, "Fixture")
    passed = Finding(
        "Endpoint", "Fixture", "Matches", Severity.INFO, "Fixture",
        outcome=CheckOutcome.PASS,
    )
    assert _audit_exit_code([info], True) == 3
    assert _audit_exit_code([info, passed], True) == 0

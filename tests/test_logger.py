import logging
import os
import stat

import pytest

from koaf.logger import setup_logger


def _reset_koaf_logger() -> None:
    logger = logging.getLogger("koaf")
    for handler in logger.handlers[:]:
        handler.close()
        logger.removeHandler(handler)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission test")
def test_logger_uses_private_posix_permissions(tmp_path, monkeypatch):
    _reset_koaf_logger()
    monkeypatch.chdir(tmp_path)

    try:
        setup_logger(enable_console=False, enable_file=True)

        assert stat.S_IMODE((tmp_path / "logs").stat().st_mode) == 0o700
        assert stat.S_IMODE((tmp_path / "logs" / "koaf.log").stat().st_mode) == 0o600
    finally:
        _reset_koaf_logger()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic-link test")
def test_logger_rejects_symbolic_link_directory(tmp_path, monkeypatch):
    _reset_koaf_logger()
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / "logs").symlink_to(target, target_is_directory=True)
    monkeypatch.chdir(tmp_path)

    try:
        with pytest.raises(RuntimeError, match="symbolic links"):
            setup_logger(enable_console=False, enable_file=True)
    finally:
        _reset_koaf_logger()


def test_logger_does_not_create_files_by_default(tmp_path, monkeypatch):
    _reset_koaf_logger()
    monkeypatch.chdir(tmp_path)
    try:
        setup_logger(enable_console=False)
        assert not (tmp_path / "logs").exists()
    finally:
        _reset_koaf_logger()


@pytest.mark.skipif(os.name != "posix", reason="POSIX hard-link test")
def test_logger_rejects_linked_file(tmp_path, monkeypatch):
    _reset_koaf_logger()
    monkeypatch.chdir(tmp_path)
    (tmp_path / "logs").mkdir()
    target = tmp_path / "existing.txt"
    target.write_text("unchanged", encoding="utf-8")
    os.link(target, tmp_path / "logs" / "koaf.log")
    try:
        with pytest.raises(RuntimeError, match="private regular log file"):
            setup_logger(enable_console=False, enable_file=True)
        assert target.read_text(encoding="utf-8") == "unchanged"
    finally:
        _reset_koaf_logger()


def test_logger_reconfiguration_disables_old_handlers(tmp_path, monkeypatch):
    _reset_koaf_logger()
    monkeypatch.chdir(tmp_path)
    try:
        logger = setup_logger(enable_console=False, enable_file=True)
        assert logger.handlers
        logger = setup_logger(enable_console=False)
        assert not logger.handlers
    finally:
        _reset_koaf_logger()



def test_log_does_not_exceed_byte_limit(tmp_path, monkeypatch):
    _reset_koaf_logger()
    monkeypatch.chdir(tmp_path)
    try:
        logger = setup_logger(enable_console=False, enable_file=True)
        logger.info("x" * 499_000)
        logger.info("y" * 10_000)
        paths = list((tmp_path / "logs").glob("*.log"))
        assert len(paths) == 1
        assert 499_000 <= paths[0].stat().st_size <= 500_000
    finally:
        _reset_koaf_logger()


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL test")
def test_windows_log_has_protected_acl(tmp_path, monkeypatch):
    from pathlib import Path

    from koaf.shell import run_cmd

    _reset_koaf_logger()
    monkeypatch.chdir(tmp_path)
    try:
        logger = setup_logger(enable_console=False, enable_file=True)
        logger.info("Test message")
        paths = list((tmp_path / "logs").glob("scope-*.log"))
        assert len(paths) == 1
        assert "Test message" in paths[0].read_text(encoding="utf-8")
        _reset_koaf_logger()
        exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        script = (
            "$ErrorActionPreference='Stop'; "
            "$p=[System.IO.Directory]::GetFiles((Join-Path $PWD logs),'scope-*.log')[0]; "
            "$a=[System.IO.File]::GetAccessControl($p); "
            "if (-not $a.AreAccessRulesProtected) { exit 1 }; "
            "$rules=@($a.GetAccessRules($true,$true,"
            "[System.Security.Principal.SecurityIdentifier])); "
            "$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
            "if ($rules.Count -ne 2) { exit 2 }; "
            "if (@($rules | Where-Object { $_.IsInherited -or "
            "$_.AccessControlType -ne 'Allow' -or "
            "$_.IdentityReference.Value -notin @($sid,'S-1-5-18') }).Count) { exit 3 }"
        )
        result = run_cmd(
            [str(exe), "-NoProfile", "-NonInteractive", "-Command", script], timeout=15,
        )
        assert result.returncode == 0, "Windows ACL verification failed"
    finally:
        _reset_koaf_logger()

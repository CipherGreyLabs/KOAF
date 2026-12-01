import os
import sys
import time

import pytest

from koaf.checks import external, firefox
from koaf.shell import run_cmd


def test_external_special_addresses_rejected():
    for value, version in (("192.0.2.1", 4), ("127.0.0.1", 4), ("10.0.0.1", 4),
                           ("224.0.0.1", 4), ("2001:db8::1", 6), ("ff02::1", 6)):
        assert not external._public_ip(value, version)


def test_profile_cannot_escape_directory(tmp_path):
    base = tmp_path / "profiles"
    base.mkdir()
    other = tmp_path / "outside"
    other.mkdir()
    (other / "prefs.js").write_text("", encoding="utf-8")
    (base / "profiles.ini").write_text(
        "[Profile0]\nIsRelative=1\nPath=../outside\nDefault=1\n", encoding="utf-8",
    )
    with pytest.raises(ValueError):
        firefox._select_profile(base, [])


@pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic links")
def test_linked_profile_directory_is_rejected(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "prefs.js").write_text("", encoding="utf-8")
    linked = tmp_path / "linked"
    linked.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError, match="Linked"):
        firefox._read_prefs(linked / "prefs.js")


@pytest.mark.skipif(os.name != "posix", reason="POSIX process groups")
def test_timeout_stops_descendant(tmp_path):
    marker = tmp_path / "marker"
    child = (
        "import time; from pathlib import Path; "
        f"time.sleep(1); Path({str(marker)!r}).touch()"
    )
    parent = (
        "import subprocess,sys,time; "
        f"subprocess.Popen([sys.executable,'-c',{child!r}]); time.sleep(20)"
    )
    result = run_cmd([sys.executable, "-c", parent], timeout=0.3)
    assert result.returncode == 124
    time.sleep(1.2)
    assert not marker.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX command paths")
def test_system_command_does_not_use_user_path(tmp_path, monkeypatch):
    script = tmp_path / "ip"
    script.write_text("#!/bin/sh\necho untrusted-fixture\n", encoding="ascii")
    script.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    result = run_cmd(["ip", "-V"])
    assert "untrusted-fixture" not in result.stdout

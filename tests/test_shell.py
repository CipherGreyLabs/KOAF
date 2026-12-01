import os
import sys
import time

import pytest

from koaf.shell import run_cmd


def test_command_captures_both_streams():
    result = run_cmd(
        [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"]
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, "out", "err")


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_command_rejects_excess_output(stream):
    result = run_cmd(
        [sys.executable, "-c", f"import sys; sys.{stream}.write('x' * 1000000)"],
        max_output=4096,
    )
    assert result.returncode == 125
    assert result.stdout == ""
    assert result.stderr == "Command output exceeded limit"


def test_output_budget_is_shared():
    result = run_cmd(
        [sys.executable, "-c", "import sys; print('x'*3000); print('y'*3000,file=sys.stderr)"],
        max_output=4096,
    )
    assert result.returncode == 125


def test_command_timeout():
    start = time.monotonic()
    result = run_cmd([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.2)
    assert result.returncode == 124
    assert time.monotonic() - start < 5
    assert result.stdout == ""


def test_nonzero_exit_keeps_bounded_output():
    result = run_cmd([sys.executable, "-c", "print('fixture'); raise SystemExit(7)"])
    assert result.returncode == 7
    assert result.stdout == "fixture"


def test_invalid_limits():
    with pytest.raises(ValueError):
        run_cmd([sys.executable], max_output=0)


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object integration")
def test_windows_job_stops_descendants_after_parent_exit(tmp_path):
    marker = tmp_path / "child-finished"
    child = (
        "import time; from pathlib import Path; time.sleep(2); "
        f"Path({str(marker)!r}).touch()"
    )
    parent = (
        "import subprocess, sys; "
        f"subprocess.Popen([sys.executable, '-c', {child!r}], "
        "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
        "print('child started')"
    )
    result = run_cmd([sys.executable, "-c", parent], timeout=10)
    assert result.returncode == 0
    assert result.stdout == "child started"
    time.sleep(3)
    assert not marker.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object integration")
def test_windows_timeout_stops_descendants(tmp_path):
    started = tmp_path / "child-started"
    finished = tmp_path / "child-finished"
    child = (
        "import time; from pathlib import Path; "
        f"Path({str(started)!r}).touch(); time.sleep(6); "
        f"Path({str(finished)!r}).touch()"
    )
    parent = (
        "import subprocess, sys, time; "
        f"subprocess.Popen([sys.executable, '-c', {child!r}]); "
        "time.sleep(20)"
    )
    result = run_cmd([sys.executable, "-c", parent], timeout=4)
    assert result.returncode == 124
    assert started.exists()
    time.sleep(6)
    assert not finished.exists()

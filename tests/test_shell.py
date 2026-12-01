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

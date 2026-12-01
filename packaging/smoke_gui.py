"""Smoke-test the windowed SCOPE launcher through its no-argument path."""

from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from pathlib import Path

import pefile

WINDOW_PREFIX = "SCOPE — "


def _windows() -> list[tuple[int, str]]:
    user32 = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    found: list[tuple[int, str]] = []

    def callback(window, _parameter):
        size = user32.GetWindowTextLengthW(window)
        if size:
            buffer = ctypes.create_unicode_buffer(size + 1)
            user32.GetWindowTextW(window, buffer, len(buffer))
            if buffer.value.startswith(WINDOW_PREFIX):
                found.append((int(window), buffer.value))
        return True

    user32.EnumWindows(callback_type(callback), 0)
    return found


def _wait_for_title(process: subprocess.Popen, expected: set[str], timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"SCOPE exited during startup with code {process.returncode}")
        for _window, title in _windows():
            state = title.removeprefix(WINDOW_PREFIX)
            if state in expected:
                return state
        time.sleep(0.25)
    raise AssertionError(f"SCOPE did not reach one of these states: {sorted(expected)}")


def _close_window() -> None:
    for window, title in _windows():
        if title.startswith(WINDOW_PREFIX):
            ctypes.windll.user32.PostMessageW(window, 0x0010, 0, 0)


def main() -> None:
    exe = str(Path(sys.argv[1]).resolve())
    peer = pefile.PE(exe)
    assert peer.OPTIONAL_HEADER.Subsystem == 2, "Desktop executable must use the GUI subsystem"
    assert not _windows(), "Close existing SCOPE windows before running the smoke test"

    process = subprocess.Popen([exe, "--no-browser"], cwd=str(Path(exe).parent))
    try:
        state = _wait_for_title(process, {"Dashboard ready"}, timeout=180)
        assert state == "Dashboard ready"

        duplicate = subprocess.Popen([exe, "--no-browser"], cwd=str(Path(exe).parent))
        try:
            duplicate.wait(timeout=90)
        except subprocess.TimeoutExpired:
            duplicate.kill()
            duplicate.wait(timeout=5)
            raise AssertionError("Duplicate launch did not exit") from None
        assert duplicate.returncode == 0
        assert process.poll() is None, "Duplicate launch terminated the primary instance"
    finally:
        _close_window()
        process.wait(timeout=30)
    assert process.returncode == 0

    process = subprocess.Popen([exe], cwd=str(Path(exe).parent))
    try:
        _wait_for_title(process, {"Dashboard ready", "Action required"}, timeout=180)
    finally:
        _close_window()
        process.wait(timeout=30)
    assert process.returncode == 0
    print("Windowed no-argument startup, dashboard initialization and duplicate guard passed")


if __name__ == "__main__":
    main()

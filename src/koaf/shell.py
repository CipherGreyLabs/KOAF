from __future__ import annotations

import os
import shutil
import signal
import subprocess  # nosec B404
import threading
import time
from dataclasses import dataclass

_MAX_OUTPUT = 2_000_000
_SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_SYSTEM_COMMANDS = {"ip", "resolvectl"}


@dataclass(frozen=True)
class CmdResult:
    returncode: int
    stdout: str
    stderr: str


def run_cmd(
    argv: list[str], timeout: float = 3, *, max_output: int = _MAX_OUTPUT,
    env: dict[str, str] | None = None, cwd: str | None = None,
) -> CmdResult:
    """Capture both streams within one byte budget and deadline."""
    if not argv:
        raise ValueError("Command arguments must not be empty")
    if timeout <= 0 or max_output <= 0:
        raise ValueError("Command limits must be positive")

    deadline = time.monotonic() + timeout
    if os.name == "posix" and argv[0] in _SYSTEM_COMMANDS:
        executable = shutil.which(argv[0], path=_SYSTEM_PATH)
        if executable is None:
            return CmdResult(127, "", "System command not found")
        argv = [executable, *argv[1:]]
        env = {"PATH": _SYSTEM_PATH, "LC_ALL": "C", "SYSTEMD_PAGER": "cat"}
    job = None
    creationflags = 0
    if os.name == "nt":
        from koaf.windows_job import CREATE_NO_WINDOW, CREATE_SUSPENDED, WindowsJob

        try:
            job = WindowsJob()
        except OSError:
            return CmdResult(1, "", "Windows process containment unavailable")
        creationflags = CREATE_SUSPENDED | CREATE_NO_WINDOW
    try:
        process = subprocess.Popen(  # nosec B603
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, env=env, cwd=cwd,
            start_new_session=os.name == "posix", creationflags=creationflags,
        )
    except FileNotFoundError:
        if job is not None:
            job.close()
        return CmdResult(127, "", "Command not found")
    except OSError:
        if job is not None:
            job.close()
        return CmdResult(1, "", "Command could not start")
    if job is not None:
        try:
            job.assign_and_resume(process.pid)
        except OSError:
            job.close()
            try:
                process.kill()
                process.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            return CmdResult(1, "", "Windows process containment failed")

    buffers = [bytearray(), bytearray()]
    limit_hit = threading.Event()
    read_failed = threading.Event()
    lock = threading.Lock()

    def drain(stream, buffer):
        try:
            while not limit_hit.is_set():
                chunk = stream.read(65536)
                if not chunk:
                    break
                with lock:
                    remaining = max_output - sum(map(len, buffers))
                    if len(chunk) > remaining:
                        limit_hit.set()
                        break
                    buffer.extend(chunk)
        except OSError:
            read_failed.set()
        finally:
            stream.close()

    readers = [
        threading.Thread(target=drain, args=(stream, buffer), daemon=True)
        for stream, buffer in zip((process.stdout, process.stderr), buffers, strict=True)
    ]
    for reader in readers:
        reader.start()

    reason = None
    try:
        while True:
            if limit_hit.is_set():
                reason = CmdResult(125, "", "Command output exceeded limit")
                break
            if read_failed.is_set():
                reason = CmdResult(1, "", "Command output could not be read")
                break
            if process.poll() is not None and not any(t.is_alive() for t in readers):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                reason = CmdResult(124, "", "Command timed out")
                break
            time.sleep(min(0.01, remaining))
    finally:
        if job is not None:
            job.close()
        if os.name == "posix" and (reason is not None or process.poll() is None):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass

    if reason is not None:
        for reader in readers:
            reader.join(timeout=0.2)
        return reason
    return CmdResult(
        process.returncode,
        buffers[0].decode("utf-8", errors="replace").strip(),
        buffers[1].decode("utf-8", errors="replace").strip(),
    )

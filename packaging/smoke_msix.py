"""Verify Windows package activation, package identity and dashboard cleanup."""

import ctypes
import json
import subprocess
import sys
import time
from ctypes import wintypes
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener

from smoke_gui import _windows

KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
USER = ctypes.WinDLL("user32", use_last_error=True)
ADVAPI = ctypes.WinDLL("advapi32", use_last_error=True)
KERNEL.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
KERNEL.OpenProcess.restype = wintypes.HANDLE
KERNEL.CloseHandle.argtypes = (wintypes.HANDLE,)
KERNEL.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
KERNEL.GetPackageFullName.argtypes = (
    wintypes.HANDLE, ctypes.POINTER(wintypes.UINT), wintypes.LPWSTR,
)
USER.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
ADVAPI.OpenProcessToken.argtypes = (
    wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
)
ADVAPI.GetTokenInformation.argtypes = (
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
)


def wait_for(predicate, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.25)
    raise AssertionError(f"Timed out waiting for {predicate.__name__}")


def dashboard_window():
    return next(
        (handle for handle, title in _windows() if title.endswith("Dashboard ready")), None,
    )


def process_context(pid):
    process = KERNEL.OpenProcess(0x1000, False, pid)
    if not process:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.UINT(256)
        name = ctypes.create_unicode_buffer(size.value)
        if KERNEL.GetPackageFullName(process, ctypes.byref(size), name):
            raise AssertionError("Activated process has no readable package identity")
        token = wintypes.HANDLE()
        if not ADVAPI.OpenProcessToken(process, 0x0008, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            elevated, returned = wintypes.DWORD(), wintypes.DWORD()
            if not ADVAPI.GetTokenInformation(
                token, 20, ctypes.byref(elevated), ctypes.sizeof(elevated), ctypes.byref(returned),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            return name.value, bool(elevated.value)
        finally:
            KERNEL.CloseHandle(token)
    finally:
        KERNEL.CloseHandle(process)


def process_exited(pid):
    process = KERNEL.OpenProcess(0x1000, False, pid)
    if not process:
        return ctypes.get_last_error() == 87
    try:
        status = wintypes.DWORD()
        read_status = KERNEL.GetExitCodeProcess(process, ctypes.byref(status))
        return bool(read_status) and status.value != 259
    finally:
        KERNEL.CloseHandle(process)


def loopback_port(pid):
    command = (
        f"Get-NetTCPConnection -OwningProcess {pid:d} -State Listen "
        "-LocalAddress 127.0.0.1 | Select-Object -ExpandProperty LocalPort"
    )
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, timeout=30, check=True, text=True,
    )
    port, = map(int, result.stdout.split())
    return port


def browser_opened():
    found = False
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    @callback_type
    def inspect(window, _unused):
        nonlocal found
        buffer = ctypes.create_unicode_buffer(256)
        USER.GetWindowTextW(window, buffer, len(buffer))
        found |= buffer.value.startswith("SCOPE / Privacy posture")
        return True

    USER.EnumWindows(inspect, 0)
    return found


def main(family, full_name, require_browser):
    assert not _windows(), "Close existing SCOPE sessions before testing"
    if require_browser:
        assert not browser_opened(), "Close existing SCOPE tabs before testing"
    subprocess.run(
        ["explorer.exe", rf"shell:AppsFolder\{family}!SCOPE"],
        check=False, timeout=15,
    )
    window = None
    opener = build_opener(ProxyHandler({}))
    try:
        window = wait_for(dashboard_window, 180)
        pid = wintypes.DWORD()
        USER.GetWindowThreadProcessId(window, ctypes.byref(pid))
        package, elevated = process_context(pid.value)
        assert package == full_name
        port = loopback_port(pid.value)
        url = f"http://127.0.0.1:{port}/"
        try:
            with opener.open(url, timeout=5) as response:
                raise AssertionError(f"Private token required, received {response.status}")
        except HTTPError as error:
            assert error.code == 404
        if require_browser:
            wait_for(browser_opened, 30)
    finally:
        # Close only SCOPE windows. The ordinary browser remains under the user's control.
        for handle, _title in _windows():
            USER.PostMessageW(wintypes.HWND(handle), 0x0010, 0, 0)
    assert window is not None
    wait_for(lambda: not _windows(), 30)
    wait_for(lambda: process_exited(pid.value), 30)
    try:
        with opener.open(url, timeout=5):
            raise AssertionError("Dashboard listener survived shutdown")
    except HTTPError as error:
        raise AssertionError("Dashboard listener survived shutdown") from error
    except URLError:
        pass
    print(json.dumps({"activated_app_elevated": elevated}))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--require-browser" in sys.argv[3:])

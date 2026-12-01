"""Windows subprocess containment using a kill-on-close Job Object."""

from __future__ import annotations

import ctypes
from ctypes import wintypes

CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
_JOB_EXTENDED_LIMIT_INFORMATION = 9
_KILL_ON_JOB_CLOSE = 0x00002000
_PROCESS_ACCESS = 0x0001 | 0x0100  # TERMINATE | SET_QUOTA
_THREAD_SUSPEND_RESUME = 0x0002
_SNAPTHREAD = 0x00000004
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _ThreadEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD), ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG), ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


class WindowsJob:
    """Assign the suspended process before resuming its initial thread."""

    def __init__(self):
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = wintypes.HANDLE
        dword = wintypes.DWORD
        boolean = wintypes.BOOL
        signatures = {
            "CreateJobObjectW": ([ctypes.c_void_p, wintypes.LPCWSTR], handle),
            "SetInformationJobObject": (
                [handle, ctypes.c_int, ctypes.c_void_p, dword], boolean,
            ),
            "AssignProcessToJobObject": ([handle, handle], boolean),
            "OpenProcess": ([dword, boolean, dword], handle),
            "CreateToolhelp32Snapshot": ([dword, dword], handle),
            "Thread32First": ([handle, ctypes.POINTER(_ThreadEntry)], boolean),
            "Thread32Next": ([handle, ctypes.POINTER(_ThreadEntry)], boolean),
            "OpenThread": ([dword, boolean, dword], handle),
            "ResumeThread": ([handle], dword),
            "CloseHandle": ([handle], boolean),
        }
        for name, (args, result) in signatures.items():
            function = getattr(api, name)
            function.argtypes = args
            function.restype = result
        self.api = api
        self.handle = api.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
        if not api.SetInformationJobObject(
            self.handle, _JOB_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits), ctypes.sizeof(limits),
        ):
            error = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(error)

    def close(self):
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None

    def assign_and_resume(self, pid: int) -> None:
        api = self.api
        process = api.OpenProcess(_PROCESS_ACCESS, False, pid)
        if not process:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not api.AssignProcessToJobObject(self.handle, process):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            api.CloseHandle(process)

        # Popen closes the primary thread handle. Find the single initial
        # thread of the still-suspended process using the documented API.
        snapshot = api.CreateToolhelp32Snapshot(_SNAPTHREAD, 0)
        if snapshot == _INVALID_HANDLE or not snapshot:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = _ThreadEntry()
            entry.dwSize = ctypes.sizeof(entry)
            found = []
            valid = api.Thread32First(snapshot, ctypes.byref(entry))
            if not valid:
                raise ctypes.WinError(ctypes.get_last_error())
            while valid:
                if entry.th32OwnerProcessID == pid:
                    found.append(entry.th32ThreadID)
                entry.dwSize = ctypes.sizeof(entry)
                valid = api.Thread32Next(snapshot, ctypes.byref(entry))
            if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            api.CloseHandle(snapshot)
        if len(found) != 1:
            raise OSError("Expected one suspended initial thread")
        thread = api.OpenThread(_THREAD_SUSPEND_RESUME, False, found[0])
        if not thread:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if api.ResumeThread(thread) != 1:
                raise OSError("Unable to resume the initial thread")
        finally:
            api.CloseHandle(thread)

"""Open local Windows files without following reparse points."""

from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def _directory_handles(directory: Path):
    """Keep ancestors open without delete sharing until the operation completes."""
    import ctypes
    from ctypes import wintypes

    api = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = wintypes.HANDLE
    dword = wintypes.DWORD
    create = api.CreateFileW
    create.argtypes = [
        wintypes.LPCWSTR, dword, dword, ctypes.c_void_p, dword, dword, handle,
    ]
    create.restype = handle
    close = api.CloseHandle
    close.argtypes = [handle]
    close.restype = wintypes.BOOL
    info = api.GetFileInformationByHandleEx
    info.argtypes = [handle, ctypes.c_int, ctypes.c_void_p, dword]
    info.restype = wintypes.BOOL
    get_type = api.GetFileType
    get_type.argtypes = [handle]
    get_type.restype = dword
    drive_type = api.GetDriveTypeW
    drive_type.argtypes = [wintypes.LPCWSTR]
    drive_type.restype = wintypes.UINT

    class AttributeTag(ctypes.Structure):
        _fields_ = [("attributes", dword), ("tag", dword)]

    def open_checked(path, *, folder):
        flags = 0x00200000  # FILE_FLAG_OPEN_REPARSE_POINT
        if folder:
            flags |= 0x02000000  # FILE_FLAG_BACKUP_SEMANTICS
        opened = create(str(path), 0x80 if folder else 0x80000000, 3, None, 3, flags, None)
        if opened in (None, ctypes.c_void_p(-1).value):
            raise OSError("Local Windows file could not be opened safely")
        try:
            attributes = AttributeTag()
            if not info(opened, 9, ctypes.byref(attributes), ctypes.sizeof(attributes)):
                raise OSError("Windows file attributes unavailable")
            if attributes.attributes & 0x400:
                raise ValueError("Reparse point in local file path")
            if bool(attributes.attributes & 0x10) != folder or get_type(opened) != 1:
                raise ValueError("Unexpected local file type")
        except BaseException:
            close(opened)
            raise
        return opened

    directory = directory.absolute()
    if not directory.anchor or ".." in directory.parts or drive_type(directory.anchor) != 3:
        raise ValueError("Expected a local fixed drive")
    if directory.drive.startswith("\\\\"):
        raise ValueError("Remote file path")
    opened = []
    try:
        current = Path(directory.anchor)
        for part in directory.parts[1:]:
            current /= part
            opened.append(open_checked(current, folder=True))
        yield open_checked, close
    finally:
        for item in reversed(opened):
            close(item)


def open_local_file(path: Path) -> int:
    import msvcrt

    with _directory_handles(path.parent) as (open_checked, close):
        handle = open_checked(path.absolute(), folder=False)
        try:
            return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            close(handle)
            raise

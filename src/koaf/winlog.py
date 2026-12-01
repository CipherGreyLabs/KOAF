"""Create a new Windows log with a protected, user-specific DACL."""

import os
import stat
import uuid
from pathlib import Path


def open_private_log(directory: Path):
    from koaf.winfiles import _directory_handles

    try:
        with _directory_handles(directory):
            return _create_private_log(directory)
    except ValueError as exc:
        raise OSError("Unsafe Windows log directory") from exc


def _create_private_log(directory: Path):
    # These APIs are loaded only on Windows.
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)

    def bind(library, name, result, *args):
        function = getattr(library, name)
        function.restype = result
        function.argtypes = args
        return function

    handle = wintypes.HANDLE
    pointer = ctypes.c_void_p
    dword = wintypes.DWORD
    boolean = wintypes.BOOL
    close = bind(kernel, "CloseHandle", boolean, handle)
    free = bind(kernel, "LocalFree", pointer, pointer)
    current = bind(kernel, "GetCurrentProcess", handle)
    open_token = bind(
        advapi, "OpenProcessToken", boolean, handle, dword, ctypes.POINTER(handle)
    )
    token_info = bind(
        advapi, "GetTokenInformation", boolean, handle, ctypes.c_int,
        pointer, dword, ctypes.POINTER(dword),
    )
    sid_string = bind(
        advapi, "ConvertSidToStringSidW", boolean, pointer,
        ctypes.POINTER(wintypes.LPWSTR),
    )

    def require(ok):
        if not ok:
            raise OSError("Windows log security operation failed")

    token = handle()
    require(open_token(current(), 0x0008, ctypes.byref(token)))
    try:
        size = dword()
        token_info(token, 1, None, 0, ctypes.byref(size))
        if not 0 < size.value <= 65536:
            raise OSError("Invalid token information size")
        buffer = ctypes.create_string_buffer(size.value)
        require(token_info(token, 1, buffer, size, ctypes.byref(size)))
        sid = ctypes.cast(buffer, ctypes.POINTER(pointer))[0]
        sid_text = wintypes.LPWSTR()
        require(sid_string(sid, ctypes.byref(sid_text)))
        try:
            user_sid = sid_text.value
        finally:
            free(ctypes.cast(sid_text, pointer))
    finally:
        close(token)

    # Disable inherited ACEs. Grant access only to the token user and SYSTEM.
    descriptor = pointer()
    convert = bind(
        advapi, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        boolean, wintypes.LPCWSTR, dword, ctypes.POINTER(pointer), ctypes.POINTER(dword),
    )

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", dword),
            ("lpSecurityDescriptor", pointer),
            ("bInheritHandle", boolean),
        ]

    if directory.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError("Log directory is a reparse point")
    # Reject volumes that cannot enforce Windows file ACLs.
    volume_path = bind(
        kernel, "GetVolumePathNameW", boolean, wintypes.LPCWSTR, wintypes.LPWSTR, dword,
    )
    volume_info = bind(
        kernel, "GetVolumeInformationW", boolean, wintypes.LPCWSTR, wintypes.LPWSTR, dword,
        ctypes.POINTER(dword), ctypes.POINTER(dword), ctypes.POINTER(dword),
        wintypes.LPWSTR, dword,
    )
    root = ctypes.create_unicode_buffer(32768)
    require(volume_path(str(directory.absolute()), root, len(root)))
    flags = dword()
    require(volume_info(root, None, 0, None, None, ctypes.byref(flags), None, 0))
    if not flags.value & 0x00000008:
        raise OSError("Log volume does not support persistent ACLs")
    path = directory / f"scope-{uuid.uuid4().hex}.log"
    require(convert(
        f"O:{user_sid}D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)",
        1, ctypes.byref(descriptor), None,
    ))
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        create = bind(
            kernel, "CreateFileW", handle, wintypes.LPCWSTR, dword, dword,
            ctypes.POINTER(SecurityAttributes), dword, dword, handle,
        )
        file_handle = create(
            str(path.absolute()), 0x40000000, 1, ctypes.byref(attributes),
            1, 0x00200080, None,
        )
        if file_handle in (None, ctypes.c_void_p(-1).value):
            raise OSError("Private log could not be created")
    finally:
        free(descriptor)

    try:
        fd = msvcrt.open_osfhandle(file_handle, os.O_WRONLY | os.O_APPEND | os.O_BINARY)
    except BaseException:
        close(file_handle)
        raise
    try:
        return os.fdopen(fd, "a", encoding="utf-8", newline="")
    except BaseException:
        os.close(fd)
        raise

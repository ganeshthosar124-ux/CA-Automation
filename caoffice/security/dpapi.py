"""Windows DPAPI protection of the master key file.

On the office PC the master key is stored wrapped by Windows (CryptProtectData, tied to the Windows
user that runs the tool). A copy of the data folder or of master.key taken to another PC or another
Windows account cannot be unwrapped. The plain key exists only in memory, on the pen drive copy
(`python -m caoffice.cli export-key E:\\master.key`) and inside the encrypted backups.

On other systems (tests, Linux) the functions are unavailable and the key file stays plain, protected
by file permissions.
"""
from __future__ import annotations

import os

PREFIX = b"DPAPI1:"
_ENTROPY = b"CAOffice master key v1"
CRYPTPROTECT_UI_FORBIDDEN = 0x1


class DpapiError(RuntimeError):
    pass


def available() -> bool:
    return os.name == "nt"


def _call(fn_name: str, data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(b: bytes):
        buf = ctypes.create_string_buffer(b, len(b))
        return DATA_BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    data_in, _keep1 = blob(data)
    entropy, _keep2 = blob(_ENTROPY)
    out = DATA_BLOB()
    if fn_name == "protect":
        ok = crypt32.CryptProtectData(ctypes.byref(data_in), ctypes.c_wchar_p("CAOffice"), ctypes.byref(entropy),
                                      None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(data_in), None, ctypes.byref(entropy),
                                        None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out))
    if not ok:
        raise DpapiError(f"Windows could not {fn_name} the key (error {ctypes.GetLastError()}). "
                         "Is the tool running under the same Windows user that set it up?")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def protect(data: bytes) -> bytes:
    return _call("protect", data)


def unprotect(data: bytes) -> bytes:
    return _call("unprotect", data)

"""Store the three NX1-T passwords in a Windows user-scoped DPAPI file."""

import ctypes
from ctypes import wintypes
import getpass
import json
from pathlib import Path
import sys


PATH = Path(__file__).resolve().parents[1] / ".secrets" / "nx1t.dpapi"
PROMPTS = (
    ("NX1T_CGI_PASSWORD", "Web CGI password: "),
    ("NX1T_LOGIN_PASSWORD", "Telnet password: "),
    ("NX1T_SU_PASSWORD", "su password: "),
)


class CredentialStoreError(RuntimeError):
    pass


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def valid(value):
    return isinstance(value, str) and bool(value) and all(32 <= ord(ch) <= 126 for ch in value)


def dpapi(data, *, decrypt=False):
    if sys.platform != "win32":
        raise CredentialStoreError("Windows DPAPI is required for the local credential file.")
    library = ctypes.WinDLL("crypt32", use_last_error=True)
    convert = library.CryptUnprotectData if decrypt else library.CryptProtectData
    convert.argtypes = (ctypes.POINTER(Blob), *(ctypes.c_void_p,) * 4,
                        wintypes.DWORD, ctypes.POINTER(Blob))
    convert.restype = wintypes.BOOL
    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.addressof(buffer))
    result = Blob()
    release = ctypes.WinDLL("kernel32").LocalFree
    release.argtypes = (ctypes.c_void_p,)
    release.restype = ctypes.c_void_p
    try:
        # CRYPTPROTECT_UI_FORBIDDEN, with default current-user scope.
        if not convert(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(result.data, result.size)
    finally:
        if result.data:
            if decrypt:
                ctypes.memset(result.data, 0, result.size)
            release(result.data)
        ctypes.memset(ctypes.addressof(buffer), 0, ctypes.sizeof(buffer))


def load_store():
    try:
        protected = PATH.read_bytes()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise CredentialStoreError("Could not read the local NX1-T credential file.") from exc
    try:
        values = json.loads(dpapi(protected, decrypt=True))
        if (not isinstance(values, dict) or set(values) != {name for name, _ in PROMPTS}
                or not all(valid(value) for value in values.values())):
            raise ValueError("unexpected credential fields")
        return values
    except (OSError, ValueError) as exc:
        raise CredentialStoreError("Could not unlock the NX1-T credential file under this Windows user.") from exc


def initialize():
    from checkpoint import publish

    if PATH.exists():
        raise CredentialStoreError("The NX1-T credential file already exists.")
    if not sys.stdin.isatty():
        raise CredentialStoreError("Open an interactive console to initialize credentials.")
    values = {}
    for name, prompt in PROMPTS:
        value = getpass.getpass(prompt)
        if not valid(value):
            raise CredentialStoreError("Each NX1-T password must be nonempty printable ASCII.")
        values[name] = value
    publish(PATH, dpapi(json.dumps(values).encode("utf-8")))
    if load_store() != values:
        raise CredentialStoreError("Local credential readback did not match.")
    print(f"Saved and verified three Windows-encrypted credentials in {PATH}")


if __name__ == "__main__":
    try:
        initialize()
    except (CredentialStoreError, OSError, KeyboardInterrupt) as exc:
        sys.exit(str(exc) or "Interrupted.")

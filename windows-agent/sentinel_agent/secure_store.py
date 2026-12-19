"""Secure local storage helpers.

The agent needs one secret (the device API key). It is stored in the agent
config file with permissions restricted to the current user (plus SYSTEM and
Administrators on Windows). This is the "file ACL" option from the security
design; no secret is ever written to logs.
"""

from __future__ import annotations

import base64
import ctypes
import getpass
import logging
import os
import subprocess
import sys
from pathlib import Path

logger = logging.getLogger("sentinel.agent.store")
DPAPI_PREFIX = "dpapi:v1:"
DPAPI_MACHINE_PREFIX = "dpapi-machine:v1:"
CRYPTPROTECT_LOCAL_MACHINE = 0x4


def _dpapi_transform(value: bytes, *, protect: bool, machine: bool = False) -> bytes:
    """Encrypt/decrypt bytes with Windows DPAPI.

    ``machine=False`` scopes the key to the current Windows user (interactive
    agent); ``machine=True`` uses the local-machine scope so a Windows Service
    running as SYSTEM can decrypt it. In both cases the config file itself is
    ACL-restricted as an additional layer.
    """
    if sys.platform != "win32":
        raise OSError("Windows DPAPI is available only on Windows")

    from ctypes import wintypes

    class DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    source_buffer = ctypes.create_string_buffer(value, len(value))
    source = DataBlob(len(value), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    target = DataBlob()
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if machine:
        flags |= CRYPTPROTECT_LOCAL_MACHINE

    if protect:
        transform = crypt32.CryptProtectData
        transform.argtypes = [
            ctypes.POINTER(DataBlob), wintypes.LPCWSTR, ctypes.POINTER(DataBlob),
            wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DataBlob),
        ]
        transform.restype = wintypes.BOOL
        ok = transform(ctypes.byref(source), "SENTINEL X Agent key", None, None, None, flags, ctypes.byref(target))
    else:
        transform = crypt32.CryptUnprotectData
        transform.argtypes = [
            ctypes.POINTER(DataBlob), wintypes.LPVOID, ctypes.POINTER(DataBlob),
            wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DataBlob),
        ]
        transform.restype = wintypes.BOOL
        ok = transform(ctypes.byref(source), None, None, None, None, flags, ctypes.byref(target))

    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel32.LocalFree.restype = wintypes.HLOCAL
        kernel32.LocalFree(ctypes.cast(target.pbData, wintypes.HLOCAL))


def protect_api_key(api_key: str, *, machine: bool = False) -> str:
    """Return a DPAPI envelope on Windows, plaintext elsewhere."""
    if sys.platform != "win32":
        return api_key
    encrypted = _dpapi_transform(api_key.encode("utf-8"), protect=True, machine=machine)
    prefix = DPAPI_MACHINE_PREFIX if machine else DPAPI_PREFIX
    return prefix + base64.b64encode(encrypted).decode("ascii")


def unprotect_api_key(value: str) -> str:
    """Decode a user- or machine-scoped DPAPI envelope."""
    if value.startswith(DPAPI_MACHINE_PREFIX):
        prefix, machine = DPAPI_MACHINE_PREFIX, True
    elif value.startswith(DPAPI_PREFIX):
        prefix, machine = DPAPI_PREFIX, False
    else:
        return value
    if sys.platform != "win32":
        raise OSError("This configuration key is protected for a Windows user")
    encrypted = base64.b64decode(value[len(prefix):], validate=True)
    return _dpapi_transform(encrypted, protect=False, machine=machine).decode("utf-8")


def _icacls_targets(machine: bool = False) -> list[str]:
    # SIDs are locale-independent. *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators.
    if machine:
        return ["*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]
    user = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    principal = f"{domain}\\{user}" if domain else user
    # The owner needs full control (including DELETE) so atomic replace works.
    return [f"{principal}:(F)", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]


def restrict_permissions(path: Path, *, machine: bool = False) -> bool:
    """Make ``path`` readable only by the allowed principals. Best effort, never throws."""
    path = Path(path)
    try:
        if sys.platform == "win32":
            args = ["icacls", str(path), "/inheritance:r"]
            for target in _icacls_targets(machine):
                args.extend(["/grant:r", target])
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=creationflags,
                check=False,
            )
            if result.returncode != 0:
                logger.warning(
                    "could not tighten ACL on %s (icacls exit %s); protect it manually",
                    path,
                    result.returncode,
                )
                return False
            return True
        os.chmod(path, 0o600)
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("could not restrict permissions on %s: %s", path, exc)
        return False


def write_private_text(path: Path, text: str, *, machine: bool = False) -> None:
    """Write text atomically, then restrict permissions (0600 / ACLs)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    restrict_permissions(tmp, machine=machine)
    os.replace(tmp, path)
    restrict_permissions(path, machine=machine)

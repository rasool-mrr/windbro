"""Saves the Windscribe session + proxy credentials, encrypted for your Windows account (DPAPI)
or in your macOS login Keychain.
Your account password is never stored."""
from __future__ import annotations

import ctypes
import json
import logging
import os
import sys
from ctypes import wintypes
from dataclasses import asdict, dataclass
from typing import Optional

from paths import SECRETS_PATH

KEYCHAIN_ITEM = ("WindBro", "session")  # service, account


@dataclass
class StoredSecrets:
    username: str
    session_auth_hash: str
    proxy_username: str
    proxy_password: str


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _crypt(data: bytes, protect: bool) -> bytes:
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buf = ctypes.create_string_buffer(data, len(data))
    inb = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(inb), None, None, None, None, 0, ctypes.byref(out))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _keychain(action):
    """Run action on the macOS Keychain. None if it is locked or access was refused."""
    import keyring.backends.macOS
    from keyring.errors import KeyringError
    try:
        return action(keyring.backends.macOS.Keyring())
    except KeyringError:
        logging.warning("Keychain access failed", exc_info=True)
        return None


class SecretStore:
    def save(self, s: StoredSecrets) -> None:
        if sys.platform == "darwin":
            return _keychain(lambda k: k.set_password(*KEYCHAIN_ITEM, json.dumps(asdict(s))))
        if os.name != "nt":
            return
        try:
            SECRETS_PATH.write_bytes(_crypt(json.dumps(asdict(s)).encode(), True))
        except OSError:
            pass

    def load(self) -> Optional[StoredSecrets]:
        if sys.platform == "darwin":
            text = _keychain(lambda k: k.get_password(*KEYCHAIN_ITEM))
            try:
                return StoredSecrets(**json.loads(text)) if text else None
            except (ValueError, TypeError):
                return None
        if os.name != "nt" or not SECRETS_PATH.is_file():
            return None
        try:
            return StoredSecrets(**json.loads(_crypt(SECRETS_PATH.read_bytes(), False)))
        except Exception:  # noqa: BLE001 - corrupt or from another account
            return None

    def clear(self) -> None:
        if sys.platform == "darwin":
            if _keychain(lambda k: k.get_password(*KEYCHAIN_ITEM)):
                _keychain(lambda k: k.delete_password(*KEYCHAIN_ITEM))
            return
        try:
            SECRETS_PATH.unlink(missing_ok=True)
        except OSError:
            pass

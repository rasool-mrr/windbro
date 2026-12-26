"""Allow only one running PyAccess; launching it again shows the existing window."""
from __future__ import annotations

import ctypes
import logging
import os
import socket
import threading
from ctypes import wintypes
from typing import Callable

from paths import APP_DIR

_NAME = "Local\\PyAccessShowWindow"
_ALREADY_EXISTS = 183
_INFINITE = 0xFFFFFFFF
_event = None  # kept open for as long as this process runs


def claim() -> bool:
    """True if this is the only instance. Otherwise ask the other one to show itself."""
    global _event
    if os.name != "nt":
        return _claim_posix()
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateEventW.restype = wintypes.HANDLE
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.SetEvent.argtypes = [wintypes.HANDLE]
    _event = k32.CreateEventW(None, False, False, _NAME)
    if ctypes.get_last_error() == _ALREADY_EXISTS:
        k32.SetEvent(_event)
        return False
    return True


def watch(on_show: Callable[[], None]) -> None:
    """Call on_show whenever another launch asks for the window."""
    if _event is None:
        return
    if os.name != "nt":
        return _watch_posix(on_show)
    k32 = ctypes.WinDLL("kernel32")
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]

    def loop() -> None:
        while k32.WaitForSingleObject(_event, _INFINITE) == 0:
            on_show()

    threading.Thread(target=loop, daemon=True).start()


def _claim_posix() -> bool:
    global _event
    import fcntl
    lock = open(APP_DIR / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # released by the system if we crash
    except BlockingIOError:
        lock.close()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(str(APP_DIR / "show.sock"))
        except OSError:
            logging.warning("Already running, but its window could not be shown", exc_info=True)
        return False
    _event = lock
    return True


def _watch_posix(on_show: Callable[[], None]) -> None:
    path = APP_DIR / "show.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        path.unlink(missing_ok=True)  # left by a crash; the lock says nobody else uses it
        server.bind(str(path))
        server.listen()
    except OSError:
        logging.warning("Opening WindBro twice won't show this window", exc_info=True)
        return

    def loop() -> None:
        while True:
            server.accept()[0].close()
            on_show()

    threading.Thread(target=loop, daemon=True).start()

"""Allow only one running PyAccess; launching it again shows the existing window."""
from __future__ import annotations

import ctypes
import threading
from ctypes import wintypes
from typing import Callable

_NAME = "Local\\PyAccessShowWindow"
_ALREADY_EXISTS = 183
_INFINITE = 0xFFFFFFFF
_event = None  # kept open for as long as this process runs


def claim() -> bool:
    """True if this is the only instance. Otherwise ask the other one to show itself."""
    global _event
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
    k32 = ctypes.WinDLL("kernel32")
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]

    def loop() -> None:
        while k32.WaitForSingleObject(_event, _INFINITE) == 0:
            on_show()

    threading.Thread(target=loop, daemon=True).start()

"""Runs and supervises sing-box."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from config_builder import TUN_NAME, build_config
from net_utils import resolve_hosts
from paths import CONFIG_PATH, ENGINE_EXE, LOG_PATH
from windscribe_api import ProxyCreds

NO_WINDOW = 0x08000000


class EngineError(Exception):
    pass


@dataclass
class ConnectTarget:
    label: str
    hostnames: list
    creds: ProxyCreds


def _log_tail(n: int = 15) -> str:
    try:
        return "\n".join(LOG_PATH.read_text(errors="ignore").splitlines()[-n:])
    except OSError:
        return ""


def app_process_names() -> list:
    names = {os.path.basename(sys.executable).lower(), "python.exe", "pythonw.exe"}
    return sorted(names)


def reset_network() -> None:
    """Kill leftover engines and flush DNS. Safe to call anytime."""
    subprocess.run(["taskkill", "/F", "/IM", "sing-box.exe"], capture_output=True, creationflags=NO_WINDOW)
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=NO_WINDOW)


class Engine:
    """on_event(kind, message): kinds are 'reconnecting', 'restored', 'lost'."""

    def __init__(self, on_event: Optional[Callable[..., None]] = None):
        self.proc: Optional[subprocess.Popen] = None
        self.on_event = on_event
        self.target: Optional[ConnectTarget] = None
        self._hosts: list = []
        self._stopping = False
        self._gen = 0
        self.tun_name = TUN_NAME

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _emit(self, kind: str, msg: str = "") -> None:
        if self.on_event:
            self.on_event(kind, msg)

    def reset_network(self) -> None:
        reset_network()

    def _clear_leftovers(self) -> None:
        reset_network()  # from an earlier crash

    def start(self, target: ConnectTarget) -> None:
        if not ENGINE_EXE.is_file():
            raise EngineError(f"Engine not found: {ENGINE_EXE}\nRun: python fetch_engine.py")
        self.stop()
        self._clear_leftovers()
        self.target = target
        self._hosts = resolve_hosts(target.hostnames)  # before the tunnel is up
        self._stopping = False
        self._launch()
        self._gen += 1
        threading.Thread(target=self._supervise, args=(self._gen,), daemon=True).start()

    def _launch(self) -> None:
        t = self.target
        assert t is not None
        LOG_PATH.unlink(missing_ok=True)
        cfg = build_config(self._hosts, t.creds.username, t.creds.password, str(LOG_PATH), app_process_names())
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
        try:
            check = subprocess.run([str(ENGINE_EXE), "check", "-c", str(CONFIG_PATH)],
                                   capture_output=True, text=True, creationflags=NO_WINDOW)
            if check.returncode != 0:
                raise EngineError("Config check failed:\n" + (check.stdout + check.stderr).strip())
            self.proc = subprocess.Popen([str(ENGINE_EXE), "run", "-c", str(CONFIG_PATH)],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         creationflags=NO_WINDOW)
            deadline = time.time() + 20
            while time.time() < deadline:
                if self.proc.poll() is not None:
                    raise EngineError("Engine exited early:\n" + _log_tail())
                try:
                    if "sing-box started" in LOG_PATH.read_text(errors="ignore"):
                        return
                except OSError:
                    pass
                time.sleep(0.3)
            self._kill()
            raise EngineError("Engine did not start in time:\n" + _log_tail())
        finally:
            CONFIG_PATH.unlink(missing_ok=True)  # it holds the proxy credentials

    def _supervise(self, gen: int) -> None:
        while True:
            proc = self.proc
            if proc is None or gen != self._gen:
                return
            proc.wait()
            if self._stopping or gen != self._gen:
                return
            # Until it is back, traffic is NOT protected (same limit as the original).
            self._emit("reconnecting", "The engine stopped; restarting…")
            for attempt in range(3):
                time.sleep(1 + attempt * 2)
                if self._stopping or gen != self._gen:
                    return
                try:
                    self._launch()
                    self._emit("restored")
                    break
                except Exception as e:  # noqa: BLE001
                    last = str(e)
            else:
                self._emit("lost", last)
                return

    def _kill(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def stop(self) -> None:
        self._stopping = True
        self._gen += 1
        self._kill()
        self.proc = None


def create_engine(on_event: Optional[Callable[..., None]] = None) -> Engine:
    if sys.platform == "darwin":
        from mac_engine import MacEngine
        return MacEngine(on_event)
    return Engine(on_event)

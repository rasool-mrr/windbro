"""Runs sing-box on macOS through mac_helper.py, the only part that has root."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Optional

from config_builder import build_config
from engine import Engine, EngineError
from paths import ENGINE_EXE, LOG_PATH

log = logging.getLogger("mac_engine")
HELPER = Path(__file__).resolve().with_name("mac_helper.py")
TUN_DNS = "172.19.0.2"  # the other address in the tunnel's /30; the engine answers DNS there
# Not the default 198.18.x: other VPN apps use that, and the DNS check must recognise our answers.
MAC_FAKE_IP_RANGE = "198.19.0.0/16"
PROMPT = "WindBro needs administrator access to send this Mac's traffic through the VPN."


def free_tun_name() -> str:
    """macOS only accepts utun<number>. Start high, away from the ones the system hands out."""
    used = {name for _, name in socket.if_nameindex()}
    return next(f"utun{n}" for n in range(99, 1000) if f"utun{n}" not in used)


def other_vpn_interface() -> Optional[str]:
    """The tunnel that internet traffic uses now, if any. Only meaningful while we're disconnected."""
    out = subprocess.run(["/sbin/route", "-n", "get", "1.1.1.1"], capture_output=True, text=True).stdout
    m = re.search(r"interface:\s*(\S+)", out)
    return m.group(1) if m and re.match(r"(utun|ppp|ipsec|tun|tap)\d", m.group(1)) else None


def dns_goes_through_tunnel(timeout: float = 8.0) -> bool:
    """Ask macOS for a made-up name. Only our engine answers it, with a fake address of ours."""
    ours = ipaddress.ip_network(MAC_FAKE_IP_RANGE)
    ok = threading.Event()

    def ask() -> None:
        try:
            ip = socket.getaddrinfo(f"{uuid.uuid4().hex}.example.com", 443, socket.AF_INET,
                                    socket.SOCK_STREAM)[0][4][0]
            if ipaddress.ip_address(ip) in ours:
                ok.set()
        except OSError:
            pass

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:  # macOS needs a moment to pick up the new server
        threading.Thread(target=ask, daemon=True).start()  # a lookup can hang for a long time
        if ok.wait(1.0):
            return True
    return False


class _RemoteProc:
    """The engine process as seen from the app; stands in for subprocess.Popen in Engine."""

    def __init__(self, run_id: int) -> None:
        self.id = run_id
        self.started, self.done = threading.Event(), threading.Event()
        self.error = ""

    def poll(self) -> Optional[int]:
        return 0 if self.done.is_set() else None

    def wait(self, timeout: Optional[float] = None) -> int:
        if not self.done.wait(timeout):
            raise subprocess.TimeoutExpired("sing-box", timeout or 0)
        return 0


class MacEngine(Engine):
    def __init__(self, on_event: Optional[Callable[..., None]] = None):
        super().__init__(on_event)
        self._launch_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._conn: Optional[socket.socket] = None
        self._auth: Optional[subprocess.Popen] = None  # the password dialog, while it is open
        self._may_prompt = False
        self._reset_done = threading.Event()
        self._last_id = 0
        self._log_lock = threading.Lock()

    # ---------- what Engine calls ----------
    def _clear_leftovers(self) -> None:
        """The helper does this when it starts, so it needs no extra password prompt."""

    def start(self, target) -> None:
        self.stop()
        other = other_vpn_interface()
        if other:  # sing-box would delete its routes, and neither would work properly
            raise EngineError(f"Another VPN is on ({other}). Turn it off, then connect.")
        self._may_prompt = True
        try:
            super().start(target)
        finally:
            self._may_prompt = False  # an automatic restart must not pop up a password dialog

    def _launch(self) -> None:
        gen = self._gen
        with self._launch_lock:
            self._ensure_helper(gen)
            t = self.target
            assert t is not None
            self.tun_name = free_tun_name()
            # No process names: nothing on this Mac skips the tunnel except local network traffic.
            cfg = build_config(self._hosts, t.creds.username, t.creds.password, None, [],
                               tun_name=self.tun_name, fake_ip_range=MAC_FAKE_IP_RANGE)
            LOG_PATH.unlink(missing_ok=True)
            self._run(cfg, TUN_DNS, gen)
            if not self._dns_ok():
                self._kill()
                self._raise_if_cancelled(gen)
                raise EngineError("macOS isn't sending DNS through the tunnel, so it was closed to avoid a leak.")

    def _run(self, cfg: dict, dns: Optional[str], gen: int) -> None:
        self._last_id += 1
        proc = _RemoteProc(self._last_id)
        self.proc = proc
        self._raise_if_cancelled(gen)
        self._send({"cmd": "start", "id": proc.id, "config": cfg, "dns": dns})
        deadline = time.monotonic() + 20
        while not proc.started.wait(0.1):
            if proc.done.is_set():
                self._raise_if_cancelled(gen)
                raise EngineError(proc.error or "Engine exited early:\n" + self._tail())
            if time.monotonic() > deadline:
                self._kill()
                raise EngineError("Engine did not start in time:\n" + self._tail())

    def _dns_ok(self) -> bool:
        return dns_goes_through_tunnel()

    def _kill(self) -> None:
        auth = self._auth
        if auth is not None and auth.poll() is None:
            auth.terminate()  # closes the password dialog
        proc = self.proc
        if proc is None or proc.poll() is not None:
            return
        try:
            self._send({"cmd": "stop"})
            proc.wait(timeout=15)
        except (EngineError, subprocess.TimeoutExpired):
            self._disconnect()  # the helper stops the engine when the connection closes

    def reset_network(self) -> None:
        with self._launch_lock:
            self._may_prompt = True
            try:
                self._ensure_helper(self._gen)
            finally:
                self._may_prompt = False
            self._reset_done.clear()
            self._send({"cmd": "reset"})
            if not self._reset_done.wait(20):
                raise EngineError("The network reset did not finish.")

    # ---------- helper ----------
    def _raise_if_cancelled(self, gen: int) -> None:
        if gen != self._gen:  # stop() was called meanwhile
            raise EngineError("Cancelled.")

    def _ensure_helper(self, gen: int) -> None:
        if self._conn is not None:
            return
        if not self._may_prompt:
            raise EngineError("The background helper stopped. Press Connect to start it again.")
        if not ENGINE_EXE.is_file():
            raise EngineError("sing-box is not installed yet.")
        folder = tempfile.mkdtemp(prefix="windbro-")  # only this user (and root) can open it
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            path = os.path.join(folder, "s")
            listener.bind(path)
            listener.listen(1)
            listener.settimeout(20)
            self._spawn([sys.executable, "-I", "-S", "-B", str(HELPER), path, str(ENGINE_EXE)])
            self._raise_if_cancelled(gen)
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                raise EngineError("The background helper did not start.") from None
        finally:
            listener.close()
            shutil.rmtree(folder, ignore_errors=True)
        conn.settimeout(None)
        self._conn = conn
        threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _spawn(self, argv: list) -> None:
        """Start argv as root in the background, after macOS asks for the password."""
        command = shlex.join(argv) + " </dev/null >/dev/null 2>&1 &"
        self._auth = subprocess.Popen(
            ["/usr/bin/osascript", "-e", "on run argv",
             "-e", f'do shell script (item 1 of argv) with prompt "{PROMPT}" with administrator privileges',
             "-e", "end run", command],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        _, err = self._auth.communicate()
        code, self._auth = self._auth.returncode, None
        if code != 0:
            log.warning("Administrator access failed: %s", err.strip())
            raise EngineError("Administrator access was not given.")

    def _send(self, msg: dict) -> None:
        conn = self._conn
        if conn is None:
            raise EngineError("The background helper is not running.")
        try:
            with self._send_lock:
                conn.sendall((json.dumps(msg) + "\n").encode())
        except OSError as e:
            raise EngineError(f"Lost the background helper: {e}") from None

    def _read(self, conn: socket.socket) -> None:
        try:
            with conn.makefile("r", encoding="utf-8") as lines:
                for line in lines:
                    self._handle(json.loads(line))
        except (OSError, ValueError):
            log.warning("Lost the background helper", exc_info=True)
        finally:
            if self._conn is conn:
                self._conn = None
            conn.close()
            if self.proc is not None:
                self.proc.done.set()

    def _handle(self, msg: dict) -> None:
        kind, proc = msg["event"], self.proc
        if kind == "log":
            with self._log_lock, LOG_PATH.open("a", encoding="utf-8") as f:
                f.write(msg["line"] + "\n")
        elif kind == "reset":
            self._reset_done.set()
        elif proc is not None and msg.get("id") == proc.id:
            if kind == "started":
                proc.started.set()
            elif kind == "exited":
                proc.error = msg.get("error") or ""
                proc.done.set()

    def _disconnect(self) -> None:
        conn = self._conn
        if conn is not None:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    @staticmethod
    def _tail(n: int = 15) -> str:
        try:
            return "\n".join(LOG_PATH.read_text(errors="ignore").splitlines()[-n:])
        except OSError:
            return ""

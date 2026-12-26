"""Runs sing-box as root on macOS, on behalf of the app (started by mac_engine.py).

The app asks for the Mac password once and starts this file as root. It connects back to a
private socket the app is listening on and takes JSON lines from it: start, stop, reset.
When that connection closes for any reason, including an app crash, the engine is stopped and
this process exits, so the tunnel can't outlive the app.

Standard library only: it runs with `python -I -S`, outside the app's virtual environment.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from typing import Optional

ENGINE_NAME = "windbro-engine"  # own name, so clean-up never touches another app's sing-box
DNS_KEY = "State:/Network/Service/WindBro/DNS"


class TunnelDns:
    """Makes the tunnel the system's DNS server. Without this, macOS keeps asking the router,
    which is on the local network and so bypasses the tunnel.

    The entry is "temporary": macOS removes it when the scutil process ends, however it ends."""

    def __init__(self) -> None:
        self._proc: Optional[subprocess.Popen] = None

    def set(self, server: str) -> None:
        self.clear()
        self._proc = subprocess.Popen(["/usr/sbin/scutil"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, text=True)
        assert self._proc.stdin is not None
        self._proc.stdin.write("d.init\n"
                               f"d.add ServerAddresses * {server}\n"
                               'd.add SupplementalMatchDomains * ""\n'  # "" = every name
                               "d.add SupplementalMatchOrders * 1\n"
                               f"add {DNS_KEY} temporary\n")
        self._proc.stdin.flush()  # stays open: closing it removes the entry

    def clear(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.communicate(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait()


def flush_dns() -> None:
    subprocess.run(["/usr/bin/dscacheutil", "-flushcache"], capture_output=True)
    if os.geteuid() == 0:
        subprocess.run(["/usr/bin/killall", "-HUP", "mDNSResponder"], capture_output=True)


def kill_leftovers() -> None:
    subprocess.run(["/usr/bin/pkill", "-KILL", "-x", ENGINE_NAME], capture_output=True)


class Helper:
    def __init__(self, sock: socket.socket, engine: str) -> None:
        self.sock = sock
        self.send_lock = threading.Lock()
        self.proc: Optional[subprocess.Popen] = None
        self.reader: Optional[threading.Thread] = None
        self.dns = TunnelDns()
        # Run a private copy, so the file can't be swapped while we have root.
        self.dir = tempfile.mkdtemp(prefix="windbro-", dir="/var/run" if os.geteuid() == 0 else None)
        self.engine = os.path.join(self.dir, ENGINE_NAME)
        shutil.copyfile(engine, self.engine)
        os.chmod(self.engine, 0o700)

    def send(self, event: str, **fields) -> None:
        data = (json.dumps({"event": event, **fields}) + "\n").encode()
        try:
            with self.send_lock:
                self.sock.sendall(data)
        except OSError:
            pass  # the app is gone; serve() sees the same and stops

    def serve(self) -> None:
        self.send("ready")
        with self.sock.makefile("r", encoding="utf-8") as lines:
            for line in lines:
                msg = json.loads(line)
                try:
                    if msg["cmd"] == "start":
                        self.start(msg["id"], msg["config"], msg.get("dns"))
                    elif msg["cmd"] == "stop":
                        self.stop()
                    elif msg["cmd"] == "reset":
                        self.stop()
                        kill_leftovers()
                        flush_dns()
                        self.send("reset")
                except Exception as e:  # noqa: BLE001 - report it, keep serving
                    self.send("exited", id=msg.get("id"), error=str(e))

    def start(self, run_id: int, config: dict, dns: Optional[str]) -> None:
        self.stop()
        # Never let the config choose where root writes files.
        config["log"] = {"level": "info", "timestamp": True}  # to stderr, forwarded to the app
        config["experimental"] = {"cache_file": {"enabled": True, "path": os.path.join(self.dir, "cache.db"),
                                                 "store_fakeip": True}}
        text = json.dumps(config)  # goes in through stdin: it holds the proxy credentials
        check = subprocess.run([self.engine, "--disable-color", "check", "-c", "stdin"], input=text,
                               capture_output=True, text=True, cwd=self.dir)
        if check.returncode != 0:
            self.send("exited", id=run_id, error="Config check failed:\n" + (check.stdout + check.stderr).strip())
            return
        proc = self.proc = subprocess.Popen([self.engine, "--disable-color", "run", "-c", "stdin"],
                                            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.PIPE, text=True, errors="replace", cwd=self.dir)
        self.reader = threading.Thread(target=self._follow, args=(run_id, proc, dns), daemon=True)
        self.reader.start()
        try:
            proc.stdin.write(text)
            proc.stdin.close()
        except OSError:
            pass  # it exited already; _follow reports that

    def _follow(self, run_id: int, proc: subprocess.Popen, dns: Optional[str]) -> None:
        started = False
        for line in proc.stderr:
            self.send("log", line=line.rstrip("\n"))
            if not started and "sing-box started" in line:
                started = True
                if dns:
                    self.dns.set(dns)
                flush_dns()
                self.send("started", id=run_id)
        proc.wait()
        self.dns.clear()
        flush_dns()
        self.send("exited", id=run_id, error="")

    def stop(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if self.reader:
            self.reader.join(timeout=8)  # it also restores DNS

    def close(self) -> None:
        self.stop()
        self.dns.clear()
        shutil.rmtree(self.dir, ignore_errors=True)


def main() -> None:
    socket_path, engine = sys.argv[1:3]
    try:
        os.setsid()  # don't die with the terminal before cleaning up
    except OSError:
        pass
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(socket_path)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # runs the finally below
    if os.geteuid() == 0:
        kill_leftovers()
    helper = Helper(sock, engine)
    try:
        helper.serve()
    finally:
        helper.close()


if __name__ == "__main__":
    main()

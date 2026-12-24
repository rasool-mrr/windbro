from __future__ import annotations

import asyncio
import json
import socket
import ssl
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from config_builder import PROBE_PORT, ResolvedHost

_KNOWN: dict = {}  # hostname -> last address that worked (used only if a lookup fails)
_NO_PROXY = urllib.request.ProxyHandler({})


def _doh_a(name: str) -> Optional[str]:
    req = urllib.request.Request(f"https://1.1.1.1/dns-query?name={name}&type=A",
                                 headers={"Accept": "application/dns-json"})
    with urllib.request.build_opener(_NO_PROXY).open(req, timeout=5) as r:
        doc = json.loads(r.read().decode())
    for a in doc.get("Answer") or []:
        if a.get("type") == 1:
            return a["data"]
    return None


def resolve_one(host: str) -> Optional[str]:
    """Normal DNS first (the tunnel isn't up yet), then DoH to 1.1.1.1, then the last known address."""
    try:
        ip = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError:
        try:
            ip = _doh_a(host)
        except Exception:  # noqa: BLE001
            ip = None
    if ip:
        _KNOWN[host] = ip
        return ip
    return _KNOWN.get(host)


def resolve_hosts(hostnames: list) -> list:
    with ThreadPoolExecutor(max_workers=len(hostnames) or 1) as ex:
        ips = list(ex.map(resolve_one, hostnames))
    out = [ResolvedHost(h, ip) for h, ip in zip(hostnames, ips) if ip]
    if not out:
        raise OSError("Could not look up any server for this location.")
    return out


def tcp_latency(host: str, port: int = 443, timeout: float = 2.0, samples: int = 2) -> Optional[int]:
    """Best TCP-connect time in ms. Only meaningful while the tunnel is down."""
    ip = resolve_one(host)
    if not ip:
        return None
    best = None
    for _ in range(samples):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                ms = max(1, round((time.perf_counter() - t0) * 1000))
                best = ms if best is None else min(best, ms)
        except OSError:
            if best is None:
                return None
    return best


def best_latency(hostnames: list) -> Optional[int]:
    vals = [v for v in (tcp_latency(h) for h in hostnames[:2]) if v is not None]
    return min(vals) if vals else None


def public_ip_via_tunnel(timeout: float = 10.0) -> str:
    """This app's own traffic goes direct, so the check goes through the engine's local probe listener."""
    proxy = f"http://127.0.0.1:{PROBE_PORT}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    with opener.open("https://api.ipify.org", timeout=timeout) as r:
        return r.read().decode().strip()


# (remote address, local address) of connections accepted too fast to have reached a remote server
intercepted: list = []
_TLS = ssl.create_default_context()


async def _handshake_ms(host: str, port: int = 443, samples: int = 2) -> Optional[int]:
    """Best TLS-handshake time in ms. A TCP connect can be answered by a VPN adapter or filter on
    this PC in 1 ms; a verified TLS handshake needs a reply from the real server."""
    ip = await asyncio.to_thread(resolve_one, host)
    if not ip:
        return None
    loop = asyncio.get_running_loop()
    best = None
    for _ in range(samples):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            t0 = time.perf_counter()
            await asyncio.wait_for(loop.sock_connect(sock, (ip, port)), 2.0)
            if time.perf_counter() - t0 < 0.003:
                intercepted.append((ip, sock.getsockname()[0]))
            t0 = time.perf_counter()
            _r, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=sock, ssl=_TLS, server_hostname=host), 4.0)
        except (OSError, asyncio.TimeoutError):  # includes TLS errors
            sock.close()
            break
        ms = max(1, round((time.perf_counter() - t0) * 1000))
        best = ms if best is None else min(best, ms)
        writer.transport.abort()
    return best


async def best_latency_async(hostnames: list) -> Optional[int]:
    vals = await asyncio.gather(*(_handshake_ms(h) for h in hostnames[:2]))
    return min((v for v in vals if v is not None), default=None)

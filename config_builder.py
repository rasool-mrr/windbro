"""Builds the sing-box config (sing-box 1.12+ format), modelled on acylicide/access."""
from __future__ import annotations

from dataclasses import dataclass

from paths import CACHE_DB

TUN_NAME = "PyAccess"
TUN_V4 = "172.19.0.1"
TUN_V6 = "fdfe:dcba:9876::1"
FAKE_IP_RANGE = "198.18.0.0/15"
PROBE_PORT = 20808
PROXY_TAG = "proxy"
# Windows' connectivity check needs real DNS answers.
ALWAYS_REAL_DNS = ("msftncsi.com", "msftconnecttest.com")


@dataclass(frozen=True)
class ResolvedHost:
    hostname: str
    address: str


def parent_domain(host: str) -> str:
    labels = host.strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) > 2 else host.strip(".")


def build_config(hosts: list, username: str, password: str, log_path: str,
                 app_process_names: list, port: int = 443) -> dict:
    if not hosts:
        raise ValueError("At least one proxy host is required.")

    outbounds, members = [], []
    for i, h in enumerate(hosts):
        tag = PROXY_TAG if len(hosts) == 1 else f"ws-{i + 1}"
        members.append(tag)
        outbounds.append({
            "type": "http", "tag": tag, "server": h.address, "server_port": port,
            "username": username, "password": password,
            # connect by IP, verify the certificate against the host's name
            "tls": {"enabled": True, "server_name": h.hostname},
            "connect_timeout": "8s",
        })
    if len(hosts) > 1:
        # failover between the data center's hosts; nothing here ever falls back to "direct"
        outbounds.append({
            "type": "urltest", "tag": PROXY_TAG, "outbounds": members,
            "url": "https://www.gstatic.com/generate_204", "interval": "1m",
            "tolerance": 150, "interrupt_exist_connections": True,
        })
    outbounds.append({"type": "direct", "tag": "direct"})

    real_dns = sorted({parent_domain(h.hostname) for h in hosts} | set(ALWAYS_REAL_DNS))
    dns_rules = [
        {"query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"},   # IPv4-only answers
        {"domain_suffix": real_dns, "action": "route", "server": "dns-remote"},
        {"query_type": ["A"], "action": "route", "server": "dns-fake", "rewrite_ttl": 60},
    ]

    rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"inbound": ["probe-in"], "action": "route", "outbound": PROXY_TAG},
        # this app's own API calls go direct (as in the extension's PAC)
        {"process_name": list(app_process_names), "action": "route", "outbound": "direct"},
        {"ip_is_private": True, "action": "route", "outbound": "direct"},
        # HTTPS proxies carry TCP only: refuse UDP so nothing leaks (QUIC falls back to TCP)
        {"network": "udp", "action": "reject"},
    ]

    return {
        "log": {"level": "info", "timestamp": True, "output": log_path},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": PROXY_TAG},
                {"type": "fakeip", "tag": "dns-fake", "inet4_range": FAKE_IP_RANGE},
            ],
            "rules": dns_rules, "final": "dns-remote", "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "tun", "tag": "tun-in", "interface_name": TUN_NAME,
                # IPv6 is captured too, so nothing leaks over v6 (DNS only returns A records)
                "address": [f"{TUN_V4}/30", f"{TUN_V6}/126"],
                "mtu": 9000, "auto_route": True, "strict_route": True, "stack": "mixed",
            },
            {"type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": PROBE_PORT},
        ],
        "outbounds": outbounds,
        "route": {
            "rules": rules, "final": PROXY_TAG,
            "auto_detect_interface": True, "find_process": True,
            "default_domain_resolver": "dns-remote",
        },
        "experimental": {"cache_file": {"enabled": True, "path": str(CACHE_DB), "store_fakeip": True}},
    }

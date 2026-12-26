"""macOS parts. No root, network change or Keychain access: the engine is a stand-in script."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PYACCESS_DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

if sys.platform != "darwin":
    raise unittest.SkipTest("macOS only")

import mac_engine  # noqa: E402
import secrets_store  # noqa: E402
from config_builder import build_config  # noqa: E402
from engine import ConnectTarget, EngineError  # noqa: E402
from windscribe_api import ProxyCreds  # noqa: E402

FAKE_ENGINE = """#!/bin/sh
cfg=$(cat)
case "$cfg" in *BADCONFIG*) echo "bad config" >&2; exit 1;; esac
[ "$2" = check ] && exit 0
echo "pid $$" >&2
case "$cfg" in *EXITEARLY*) echo "FATAL nope" >&2; exit 1;; esac
echo "sing-box started" >&2
exec sleep 60
"""


class LocalEngine(mac_engine.MacEngine):
    """Starts the real helper, but without root, and leaves the system's DNS alone."""
    prompts = 0
    dns_works = True

    def _spawn(self, argv):
        self.prompts += 1
        self.helper = subprocess.Popen(argv)

    def _send(self, msg):
        super()._send({**msg, "dns": None} if msg["cmd"] == "start" else msg)

    def _dns_ok(self):
        return self.dns_works


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def wait_for(check, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


class MacEngineTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        fake = tmp / "sing-box"
        fake.write_text(FAKE_ENGINE)
        self.log = tmp / "engine.log"
        for p in (mock.patch("engine.ENGINE_EXE", fake), mock.patch.object(mac_engine, "ENGINE_EXE", fake),
                  mock.patch.object(mac_engine, "LOG_PATH", self.log),
                  mock.patch.object(mac_engine, "other_vpn_interface", lambda: None),
                  mock.patch("engine.resolve_hosts", lambda h: [mock.Mock(hostname=h[0], address="203.0.113.1")])):
            p.start()
            self.addCleanup(p.stop)
        self.events = []
        self.engine = LocalEngine(lambda kind, msg="": self.events.append(kind))
        self.addCleanup(self.shut_down)

    def shut_down(self):
        self.engine.stop()
        self.engine._disconnect()
        if hasattr(self.engine, "helper"):
            self.assertEqual(self.engine.helper.wait(timeout=10), 0)  # always exits with the app

    def target(self, user="u"):
        return ConnectTarget("x", ["h.example.com"], ProxyCreds(user, "p"))

    def pid(self):
        return int(self.log.read_text().split("pid ")[1].split()[0])

    def test_start_stop_and_one_prompt(self):
        self.engine.start(self.target())
        first = self.pid()
        self.assertTrue(self.engine.running and alive(first))
        self.engine.start(self.target())  # switch server
        self.assertFalse(alive(first))
        self.engine.stop()
        self.assertFalse(self.engine.running or alive(self.pid()))
        self.assertEqual(self.engine.prompts, 1)
        self.assertEqual(self.events, [])

    def test_engine_dies_with_the_connection(self):
        self.engine.start(self.target())
        pid = self.pid()
        self.engine._stopping = True  # as if the app vanished: nobody asks for a restart
        self.engine._disconnect()
        self.assertTrue(wait_for(lambda: not alive(pid)))

    def test_restarts_after_a_crash(self):
        self.engine.start(self.target())
        first = self.pid()
        os.kill(first, 9)
        self.assertTrue(wait_for(lambda: self.events == ["reconnecting", "restored"]), self.events)
        self.assertNotEqual(self.pid(), first)
        self.assertEqual(self.engine.prompts, 1)

    def test_errors_are_reported(self):
        with self.assertRaisesRegex(EngineError, "bad config"):
            self.engine.start(self.target("BADCONFIG"))
        with self.assertRaisesRegex(EngineError, "FATAL nope"):
            self.engine.start(self.target("EXITEARLY"))

    def test_closed_if_dns_would_leak(self):
        self.engine.dns_works = False
        with self.assertRaisesRegex(EngineError, "DNS"):
            self.engine.start(self.target())
        self.assertFalse(alive(self.pid()))

    def test_refuses_next_to_another_vpn(self):
        with mock.patch.object(mac_engine, "other_vpn_interface", lambda: "utun5"):
            with self.assertRaisesRegex(EngineError, "Another VPN"):
                self.engine.start(self.target())
        self.assertEqual(self.engine.prompts, 0)


class MacConfigTests(unittest.TestCase):
    def test_only_the_local_network_goes_direct(self):
        host = mock.Mock(hostname="h.example.com", address="203.0.113.1")
        c = build_config([host], "u", "p", None, [], tun_name="utun99", fake_ip_range="198.19.0.0/16")
        self.assertEqual([r for r in c["route"]["rules"] if r.get("outbound") == "direct"],
                         [{"ip_is_private": True, "action": "route", "outbound": "direct"}])
        self.assertEqual(c["inbounds"][0]["interface_name"], "utun99")
        self.assertNotIn("output", c["log"])

    def test_vpn_detection(self):
        for name, expected in (("en0", None), ("utun5", "utun5"), ("ppp0", "ppp0")):
            with mock.patch.object(mac_engine.subprocess, "run",
                                   return_value=mock.Mock(stdout=f"  interface: {name}\n")):
                self.assertEqual(mac_engine.other_vpn_interface(), expected)


class KeychainTests(unittest.TestCase):
    def test_round_trip(self):
        saved = {}
        ring = mock.Mock(set_password=lambda s, a, p: saved.update({(s, a): p}),
                         get_password=lambda s, a: saved.get((s, a)),
                         delete_password=lambda s, a: saved.pop((s, a)))
        with mock.patch.object(secrets_store, "_keychain", lambda action: action(ring)):
            store = secrets_store.SecretStore()
            self.assertIsNone(store.load())
            s = secrets_store.StoredSecrets("me", "hash", "pu", "pp")
            store.save(s)
            self.assertEqual(store.load(), s)
            store.clear()
            store.clear()
            self.assertIsNone(store.load())


if __name__ == "__main__":
    unittest.main()

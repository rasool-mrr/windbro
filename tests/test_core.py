import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

os.environ["PYACCESS_DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import windscribe_api as w  # noqa: E402
from config_builder import ResolvedHost, build_config, parent_domain  # noqa: E402


class FakeResp:
    def __init__(self, body, status=200):
        self.status, self._b = status, body.encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    """Routes by URL substring; records requests."""

    def __init__(self, routes, fail_hosts=()):
        self.routes, self.fail_hosts, self.requests = routes, fail_hosts, []

    def open(self, req, timeout=0):
        self.requests.append(req)
        url = req.full_url
        if any(h in url for h in self.fail_hosts):
            raise urllib.error.URLError("blocked")
        for key, resp in self.routes.items():
            if key in url:
                return resp if isinstance(resp, FakeResp) else FakeResp(json.dumps(resp))
        raise urllib.error.URLError("no route " + url)


SERVERS = [
    {"id": 2, "name": "Poland", "country_code": "PL", "premium_only": 0, "groups": [
        {"id": 20, "city": "Warsaw", "nick": "Mazovia", "pro": 0, "hosts": [
            {"hostname": "a.totallyacdn.com", "weight": 1}, {"hostname": "b.totallyacdn.com", "weight": 5},
            {"hostname": "c.totallyacdn.com", "weight": 3}, {"hostname": "d.totallyacdn.com", "weight": 4},
            {"hostname": "e.totallyacdn.com", "weight": 2}]},
        {"id": 21, "city": "Empty", "nick": "", "pro": 0, "hosts": []}]},
    {"id": 1, "name": "Albania", "country_code": "AL", "premium_only": 0, "groups": [
        {"id": 10, "city": "Tirana", "nick": "", "pro": 1, "hosts": [{"hostname": "t.totallyacdn.com", "weight": 1}]}]},
    {"id": 3, "name": "Nowhere", "country_code": "XX", "premium_only": 0, "groups": []},
]


class SigningTests(unittest.TestCase):
    def test_client_auth_hash(self):
        self.assertEqual(w.client_auth_hash(1700000000),
                         hashlib.md5(("952b4412f002315aa50751032fcaab03" + "1700000000").encode()).hexdigest())

    def test_secure_token_signature(self):
        self.assertEqual(w.secure_token_signature("tok"),
                         hashlib.sha256(b"tokif_you_copy_this_you_might_die_a_painful_death").hexdigest())

    def test_signed_path(self):
        p = w.signed_path("Session", 5, False)
        self.assertTrue(p.startswith("Session?platform=chrome&time=5&client_auth_hash="))
        self.assertEqual(w.signed_path("Session", 5, True), "Session?platform=chrome&time=5")


class ParsingTests(unittest.TestCase):
    def test_server_list(self):
        locs = w.parse_server_list(SERVERS)
        self.assertEqual([l.name for l in locs], ["Albania", "Poland"])  # sorted, empty skipped
        warsaw = locs[1].datacenters[0]
        self.assertEqual(len(locs[1].datacenters), 1)  # offline DC dropped
        self.assertEqual(warsaw.tunnel_hostnames, ["b.totallyacdn.com", "d.totallyacdn.com",
                                                   "c.totallyacdn.com", "e.totallyacdn.com"])
        self.assertEqual(warsaw.display_name, "Warsaw – Mazovia")
        self.assertTrue(locs[0].datacenters[0].pro_only)

    def test_creds_are_base64(self):
        c = w.parse_creds({"username": base64.b64encode(b"user").decode(), "password": base64.b64encode(b"p@ss").decode()})
        self.assertEqual((c.username, c.password), ("user", "p@ss"))
        with self.assertRaises(w.ApiError):
            w.parse_creds({})

    def test_session_unlimited(self):
        s = w.parse_session({"session_auth_hash": "h", "is_premium": 0, "traffic_max": -1, "traffic_used": "12", "loc_hash": "L"})
        self.assertTrue(s.unlimited)
        self.assertEqual(s.traffic_used, 12)


class ApiFlowTests(unittest.TestCase):
    def make(self, routes, fail=()):
        op = FakeOpener(routes, fail)
        return w.WindscribeApi(opener=op, clock=lambda: 1700000000), op

    def test_login_with_captcha_and_session(self):
        api, op = self.make({
            "AuthToken/login": {"data": {"token": "T", "captcha": {"top": 30, "background": "QQ==", "slider": "Qg=="}}},
            "/Session": {"data": {"session_auth_hash": "H", "username": "me", "is_premium": 1, "loc_hash": "LH", "alc": ["a", "b"]}},
        })
        tok = api.request_auth_token("me", "pw")
        self.assertEqual((tok.token, tok.captcha.top), ("T", 30))
        self.assertIn("client_auth_hash=", op.requests[0].full_url)
        sess = api.create_session("me", "pw", "T", 77, [1, 2], [3, 4])
        body = json.loads(op.requests[1].data)
        self.assertEqual(body["captcha_solution"], 77)
        self.assertEqual(body["captcha_trail"], {"x": [1, 2], "y": [3, 4]})
        self.assertEqual(body["secure_token_sig"], w.secure_token_signature("T"))
        self.assertEqual(body["session_type_id"], 2)
        self.assertEqual(op.requests[1].get_header("Content-type"), "text/plain;charset=UTF-8")
        self.assertEqual(sess.session_auth_hash, "H")

    def test_server_list_url_and_bearer(self):
        api, op = self.make({"serverlist/chrome": {"data": SERVERS}, "ServerCredentials": {"data": {
            "username": base64.b64encode(b"u").decode(), "password": base64.b64encode(b"p").decode()}}})
        sess = w.Session("H", "me", True, "LH", 0, -1, ("a", "b"))
        api.get_server_list(sess)
        self.assertTrue(op.requests[0].full_url.endswith("/serverlist/chrome/1/LH?alc=a,b"))
        self.assertTrue(op.requests[0].full_url.startswith("https://assets.windscribe.com/"))
        api.get_server_credentials("H")
        self.assertEqual(op.requests[1].get_header("Authorization"), "Bearer H")

    def test_api_error_not_retried(self):
        api, op = self.make({"AuthToken/login": {"errorCode": 1337, "errorMessage": "Bad login"}})
        with self.assertRaises(w.ApiError) as cm:
            api.request_auth_token("a", "b")
        self.assertEqual(cm.exception.code, "1337")
        self.assertEqual(len(op.requests), 1)

    def test_domain_fallback_and_cache(self):
        cache = Path(tempfile.mkdtemp()) / "dom.txt"
        op = FakeOpener({"AuthToken/login": {"data": {"token": "T"}}}, fail_hosts=("windscribe.com",))
        api = w.WindscribeApi(opener=op, clock=lambda: 1, domain_cache=cache)
        self.assertEqual(api.request_auth_token("a", "b").token, "T")
        self.assertEqual(api.working_domain, "totallyacdn.com")
        self.assertEqual(cache.read_text(), "totallyacdn.com")
        self.assertEqual(w.WindscribeApi(opener=op, domain_cache=cache).working_domain, "totallyacdn.com")

    def test_dynamic_domain(self):
        op = FakeOpener({"dns-query": {"Answer": [{"data": "\"example-dyn.net\""}]},
                         "api.example-dyn.net": {"data": {"token": "T"}}},
                        fail_hosts=("api.windscribe.com", "api.totallyacdn.com"))
        api = w.WindscribeApi(opener=op, clock=lambda: 1)
        self.assertEqual(api.request_auth_token("a", "b").token, "T")
        self.assertEqual(api.working_domain, "example-dyn.net")

    def test_all_domains_fail(self):
        api, _ = self.make({}, fail=("windscribe.com", "totallyacdn.com", "1.1.1.1"))
        with self.assertRaises(w.ApiError):
            api.request_auth_token("a", "b")


class ConfigTests(unittest.TestCase):
    def cfg(self, n=2):
        hosts = [ResolvedHost(f"h{i}.totallyacdn.com", f"203.0.113.{i}") for i in range(1, n + 1)]
        return build_config(hosts, "u", "p", "log.txt", ["python.exe", "pythonw.exe"])

    def test_outbounds(self):
        c = self.cfg(3)
        tags = [o["tag"] for o in c["outbounds"]]
        self.assertEqual(tags, ["ws-1", "ws-2", "ws-3", "proxy", "direct"])
        ob = c["outbounds"][0]
        self.assertEqual((ob["server"], ob["tls"]["server_name"], ob["server_port"]), ("203.0.113.1", "h1.totallyacdn.com", 443))

    def test_single_host_is_proxy(self):
        self.assertEqual(self.cfg(1)["outbounds"][0]["tag"], "proxy")

    def test_no_leaks(self):
        c = self.cfg()
        tun = c["inbounds"][0]
        self.assertEqual(len(tun["address"]), 2)  # v4 + v6 captured
        self.assertTrue(tun["strict_route"])
        rules = c["route"]["rules"]
        self.assertEqual(rules[-1], {"network": "udp", "action": "reject"})
        self.assertIn({"ip_is_private": True, "action": "route", "outbound": "direct"}, rules)
        self.assertEqual(c["route"]["final"], "proxy")
        # nothing but the app's own process and private nets may go direct
        directs = [r for r in rules if r.get("outbound") == "direct"]
        self.assertEqual(len(directs), 2)

    def test_parent_domain(self):
        self.assertEqual(parent_domain("us-central-001.totallyacdn.com"), "totallyacdn.com")


if __name__ == "__main__":
    unittest.main()

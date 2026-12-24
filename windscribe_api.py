"""Windscribe API client, ported from acylicide/access (GPL-3.0-or-later).

It mirrors what the Windscribe browser extension does, with your own account:
  api.<domain>    account calls (AuthToken/login, Session, ServerCredentials)
  assets.<domain> the server list
Domains tried in order: last one that worked, windscribe.com, totallyacdn.com,
then the TXT record of dynamic-api-host.windscribe.com (read over DoH).

This uses Windscribe's private client API: it can break when they change it,
and their terms of service may restrict it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

CLIENT_AUTH_SALT = "952b4412f002315aa50751032fcaab03"
SECURE_TOKEN_SALT = "if_you_copy_this_you_might_die_a_painful_death"
STATIC_DOMAINS = ("windscribe.com", "totallyacdn.com")
DYNAMIC_HOST_RECORD = "dynamic-api-host.windscribe.com"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_TUNNEL_HOSTS = 4


class ApiError(Exception):
    def __init__(self, message: str, code: Optional[str] = None, description: Optional[str] = None):
        super().__init__(message)
        self.code = code
        self.description = description


class NetworkError(ApiError):
    """The API could not be reached at all, so it said nothing about the account."""


# ---------- models ----------

@dataclass(frozen=True)
class Captcha:
    top: int
    background_b64: str
    slider_b64: str


@dataclass(frozen=True)
class AuthToken:
    token: Optional[str]
    captcha: Optional[Captcha]


@dataclass(frozen=True)
class Session:
    session_auth_hash: str
    username: str
    is_premium: bool
    loc_hash: Optional[str]
    traffic_used: int
    traffic_max: int          # -1 = unlimited
    alc: tuple = ()

    @property
    def unlimited(self) -> bool:
        return self.traffic_max < 0


@dataclass(frozen=True)
class ProxyCreds:
    username: str
    password: str


@dataclass(frozen=True)
class ProxyHost:
    hostname: str
    weight: int = 1


@dataclass(frozen=True)
class DataCenter:
    id: int
    city: str
    nick: str
    pro_only: bool
    hosts: tuple

    @property
    def display_name(self) -> str:
        return f"{self.city} – {self.nick}" if self.nick else self.city

    @property
    def tunnel_hostnames(self) -> list:
        """Highest-weight hosts first (stable), at most MAX_TUNNEL_HOSTS."""
        ordered = sorted(self.hosts, key=lambda h: -h.weight)
        return [h.hostname for h in ordered[:MAX_TUNNEL_HOSTS]]


@dataclass(frozen=True)
class Location:
    id: int
    name: str
    country_code: str
    premium_only: bool
    datacenters: tuple


def _int(v, default=None):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return int(v)
    if isinstance(v, str):
        try:
            return int(float(v))
        except ValueError:
            return default
    return default


def parse_auth_token(data) -> AuthToken:
    data = data if isinstance(data, dict) else {}
    cap = data.get("captcha")
    captcha = None
    if isinstance(cap, dict) and cap.get("background") and cap.get("slider"):
        captcha = Captcha(_int(cap.get("top"), 0) or 0, str(cap["background"]), str(cap["slider"]))
    token = data.get("token")
    return AuthToken(str(token) if token is not None else None, captcha)


def parse_session(data) -> Session:
    d = data if isinstance(data, dict) else {}
    alc = d.get("alc")
    return Session(
        session_auth_hash=str(d.get("session_auth_hash") or ""),
        username=str(d.get("username") or ""),
        is_premium=bool(_int(d.get("is_premium"), 0)),
        loc_hash=(str(d["loc_hash"]) if d.get("loc_hash") else None),
        traffic_used=_int(d.get("traffic_used"), 0) or 0,
        traffic_max=_int(d.get("traffic_max"), -1) if d.get("traffic_max") is not None else -1,
        alc=tuple(str(x) for x in alc if x) if isinstance(alc, list) else (),
    )


def parse_creds(data) -> ProxyCreds:
    d = data if isinstance(data, dict) else {}
    u, p = d.get("username"), d.get("password")
    if not u or not p:
        raise ApiError("ServerCredentials response had no username/password.")
    dec = lambda s: base64.b64decode(s).decode("utf-8")  # noqa: E731  (the extension uses atob)
    return ProxyCreds(dec(u), dec(p))


def parse_server_list(data) -> list:
    out = []
    if not isinstance(data, list):
        return out
    for loc in data:
        if not isinstance(loc, dict):
            continue
        dcs = []
        for g in loc.get("groups") or []:
            if not isinstance(g, dict):
                continue
            hosts = []
            for h in g.get("hosts") or []:
                hn = (h.get("hostname") if isinstance(h, dict) else None)
                if hn and str(hn).strip():
                    hosts.append(ProxyHost(str(hn).strip(), _int(h.get("weight"), 1) or 1))
            if not hosts:
                continue  # empty / offline data center
            dcs.append(DataCenter(_int(g.get("id"), 0) or 0, str(g.get("city") or ""), str(g.get("nick") or ""),
                                  bool(_int(g.get("pro"), 0)), tuple(hosts)))
        if not dcs:
            continue
        out.append(Location(_int(loc.get("id"), 0) or 0, str(loc.get("name") or ""),
                            str(loc.get("country_code") or ""), bool(_int(loc.get("premium_only"), 0)), tuple(dcs)))
    return sorted(out, key=lambda l: l.name.lower())


# ---------- signing (matches the extension's helper) ----------

def client_auth_hash(t: int) -> str:
    return hashlib.md5((CLIENT_AUTH_SALT + str(t)).encode()).hexdigest()


def secure_token_signature(token: Optional[str]) -> str:
    return hashlib.sha256(((token or "") + SECURE_TOKEN_SALT).encode()).hexdigest()


def signed_path(path: str, t: int, authenticated: bool, extra: Optional[dict] = None) -> str:
    s = f"{path}?platform=chrome&time={t}"
    if not authenticated:
        s += f"&client_auth_hash={client_auth_hash(t)}"
    for k, v in (extra or {}).items():
        s += f"&{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
    return s


# ---------- client ----------

class WindscribeApi:
    def __init__(self, opener=None, clock: Callable[[], float] = time.time, domain_cache: Optional[Path] = None):
        # ProxyHandler({}) = ignore any system proxy
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._clock = clock
        self._cache_path = domain_cache
        self.working_domain: Optional[str] = None
        try:
            if domain_cache and domain_cache.is_file():
                self.working_domain = domain_cache.read_text().strip() or None
        except OSError:
            pass

    # --- public API ---
    def request_auth_token(self, username: str, password: str) -> AuthToken:
        data = self._call("POST", lambda t: signed_path("AuthToken/login", t, False),
                          {"username": username, "password": password})
        return parse_auth_token(data)

    def create_session(self, username: str, password: str, secure_token: Optional[str],
                       captcha_solution: Optional[int] = None, trail_x: Optional[list] = None,
                       trail_y: Optional[list] = None, two_factor: Optional[str] = None) -> Session:
        body = {"username": username, "password": password, "session_type_id": 2}
        if secure_token:
            body["secure_token"] = secure_token
            body["secure_token_sig"] = secure_token_signature(secure_token)
        if captcha_solution is not None:
            body["captcha_solution"] = int(captcha_solution)
        if trail_x is not None and trail_y is not None:
            body["captcha_trail"] = {"x": list(trail_x), "y": list(trail_y)}
        if two_factor:
            body["2fa_code"] = two_factor
        return parse_session(self._call("POST", lambda t: signed_path("Session", t, False), body))

    def get_session(self, session_auth_hash: str) -> Session:
        data = self._call("GET", lambda t: signed_path("Session", t, True), None, bearer=session_auth_hash)
        s = parse_session(data)
        if not s.session_auth_hash:
            s = Session(session_auth_hash, s.username, s.is_premium, s.loc_hash, s.traffic_used, s.traffic_max, s.alc)
        return s

    def delete_session(self, session_auth_hash: str) -> None:
        try:
            self._call("DELETE", lambda t: signed_path("Session", t, True), {"session_type_id": 2},
                       bearer=session_auth_hash)
        except ApiError:
            pass  # already gone

    def get_server_credentials(self, session_auth_hash: str) -> ProxyCreds:
        data = self._call("GET", lambda t: signed_path("ServerCredentials", t, True), None, bearer=session_auth_hash)
        return parse_creds(data)

    def get_server_list(self, session: Session) -> list:
        if not session.loc_hash:
            raise ApiError("No loc_hash in session; sign in again.")
        path = f"serverlist/chrome/{1 if session.is_premium else 0}/{session.loc_hash}"
        if session.alc:
            path += "?alc=" + ",".join(session.alc)
        return parse_server_list(self._call("GET", lambda _t: path, None, assets=True))

    # --- transport ---
    def _call(self, method, path_factory, body, bearer=None, assets=False):
        candidates = []
        if self.working_domain:
            candidates.append(self.working_domain)
        candidates += [d for d in STATIC_DOMAINS if d != self.working_domain]
        last: Optional[Exception] = None
        for domain in candidates:
            try:
                return self._send_once(domain, method, path_factory, body, bearer, assets)
            except ApiError:
                raise  # the API answered: don't retry elsewhere
            except (OSError, ValueError) as e:
                last = e
        try:
            dyn = self._resolve_dynamic_domain()
            if dyn and dyn not in candidates:
                return self._send_once(dyn, method, path_factory, body, bearer, assets)
        except ApiError:
            raise
        except (OSError, ValueError) as e:
            last = e
        raise NetworkError(f"Can't reach the Windscribe API (all domains failed): {last}")

    def _send_once(self, domain, method, path_factory, body, bearer, assets):
        host = ("assets." if assets else "api.") + domain
        url = f"https://{host}/{path_factory(int(self._clock()))}"
        headers = {"User-Agent": USER_AGENT}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode()
            headers["Content-Type"] = "text/plain;charset=UTF-8"  # the extension sends no explicit type
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=15) as resp:
                status, text = resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(text)
        except ValueError:
            if status >= 500:
                raise ConnectionError(f"HTTP {status} from {host}")
            raise
        if isinstance(parsed, dict) and parsed.get("errorCode") is not None:
            raise ApiError(str(parsed.get("errorMessage") or "Unknown error"), str(parsed["errorCode"]),
                           str(parsed["errorDescription"]) if parsed.get("errorDescription") else None)
        if self.working_domain != domain:
            self.working_domain = domain
            try:
                if self._cache_path:
                    self._cache_path.parent.mkdir(parents=True, exist_ok=True)
                    self._cache_path.write_text(domain)
            except OSError:
                pass
        if isinstance(parsed, dict) and "data" in parsed:
            return parsed["data"]
        if status >= 400:
            raise ApiError(f"HTTP {status} from {host}")
        return parsed

    def _resolve_dynamic_domain(self) -> Optional[str]:
        url = f"https://1.1.1.1/dns-query?name={DYNAMIC_HOST_RECORD}&type=TXT"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
        with self._opener.open(req, timeout=10) as resp:
            doc = json.loads(resp.read().decode("utf-8", "replace"))
        answers = doc.get("Answer") or []
        txt = answers[0].get("data") if answers else None
        return txt.strip().strip('"') if txt else None

from __future__ import annotations

import asyncio
import logging
import queue
import sys

import flet as ft
import psutil

from captcha import show_captcha
from engine import ConnectTarget, create_engine
from fetch_engine import VERSION, download_engine
from net_utils import best_latency_async, intercepted, public_ip_via_tunnel
from paths import APP_NAME, DOMAIN_CACHE, ENGINE_EXE, ICON_PATH, LOG_DIR
from secrets_store import SecretStore, StoredSecrets
from tray import TrayIcon
import single_instance
import last_location
from windscribe_api import ApiError, NetworkError, ProxyCreds, WindscribeApi

log = logging.getLogger("ui")
ACTIVE = ("connecting", "connected", "reconnecting")
STATES = {  # title, colour
    "idle": ("Not connected", ft.Colors.OUTLINE),
    "connecting": ("Connecting…", ft.Colors.AMBER),
    "connected": ("Protected", ft.Colors.GREEN),
    "reconnecting": ("Not protected", ft.Colors.AMBER),
    "error": ("Couldn’t connect", ft.Colors.RED),
}


def fmt_speed(bps: float) -> str:
    for unit in ("B/s", "KB/s", "MB/s"):
        if bps < 1024:
            return f"{bps:.0f} {unit}"
        bps /= 1024
    return f"{bps:.1f} GB/s"


class App:
    def __init__(self, page: ft.Page) -> None:
        self.page = page
        self.q: queue.Queue = queue.Queue()  # messages from the engine and tray threads
        self.api = WindscribeApi(domain_cache=DOMAIN_CACHE)
        self.store = SecretStore()
        self.engine = create_engine(on_event=lambda kind, msg="": self.q.put((kind, msg)))
        self.sess = self.creds = self.selected = self.active = None
        self.usable: dict = {}
        self.pings: dict = {}
        self.ping_texts: dict = {}
        self.rows: dict = {}
        self.state = "idle"
        self.attempt = 0
        self.scan_task = None
        self.scan_id = 0  # results from an older scan are ignored
        self.scanning = False
        self.scanned = 0
        self.picked = False  # True once the person chooses a city themselves
        self.downloading = False

        page.title = APP_NAME
        page.window.width, page.window.height = 420, 760
        page.window.resizable = page.window.maximizable = False
        page.window.prevent_close = True  # so we can disconnect before the window goes
        page.window.on_event = self.on_window
        page.theme = page.dark_theme = ft.Theme(
            color_scheme_seed="#2F80ED", font_family="Segoe UI" if sys.platform == "win32" else None)
        page.theme_mode = ft.ThemeMode.DARK
        page.padding = 20
        page.horizontal_alignment = ft.CrossAxisAlignment.STRETCH  # screens fill the width, so they center
        self.build()
        self.tray = TrayIcon(lambda: self.q.put(("show", "")), lambda: self.q.put(("quit", "")))
        single_instance.watch(lambda: self.q.put(("show", "")))
        page.run_task(self.restore)
        page.run_task(self.apply_icon)
        page.run_task(self.poll)
        page.run_task(self.speed)

    async def apply_icon(self) -> None:
        """Set after the first screen is up, so a problem with the icon can't stop the app loading."""
        await asyncio.sleep(1)
        if not ICON_PATH.is_file():
            return
        try:
            self.page.window.icon = str(ICON_PATH)
            self.page.update()
        except Exception:  # noqa: BLE001
            log.exception("Could not set the window icon")

    # ---------- layout ----------
    def build(self) -> None:
        field = dict(width=320, border_radius=14, filled=True)
        self.in_user = ft.TextField(label="Username", **field)
        self.in_pass = ft.TextField(label="Password (never saved)", password=True,
                                    can_reveal_password=True, on_submit=self.sign_in, **field)
        self.in_2fa = ft.TextField(label="2FA code (if enabled)", on_submit=self.sign_in, **field)
        self.in_btn = ft.FilledButton("Sign in", width=320, height=48, on_click=self.sign_in)
        self.in_err = ft.Text(color=ft.Colors.ERROR, text_align=ft.TextAlign.CENTER, selectable=True)
        self.retry_btn = ft.OutlinedButton("Try saved sign-in again", icon=ft.Icons.REFRESH, width=320,
                                           visible=False, on_click=self.restore)
        self.login = ft.Column(
            [ft.Icon(ft.Icons.SHIELD_OUTLINED, size=72, color=ft.Colors.PRIMARY),
             ft.Text(APP_NAME, size=32, weight=ft.FontWeight.BOLD),
             ft.Text("Sign in with your Windscribe account", color=ft.Colors.ON_SURFACE_VARIANT),
             self.in_user, self.in_pass, self.in_2fa, self.in_btn, self.in_err, self.retry_btn],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER, alignment=ft.MainAxisAlignment.CENTER,
            spacing=14, expand=True, scroll=ft.ScrollMode.AUTO)

        self.power_icon = ft.Icon(ft.Icons.POWER_SETTINGS_NEW, size=54)
        self.spinner = ft.ProgressRing(width=148, height=148, stroke_width=3, visible=False)
        self.core = ft.Container(self.power_icon, width=116, height=116, border_radius=58,
                                 alignment=ft.Alignment.CENTER, ink=True, on_click=self.toggle,
                                 animate=ft.Animation(300), tooltip="Connect or disconnect")
        self.halo = ft.Container(self.core, width=148, height=148, border_radius=74,
                                 alignment=ft.Alignment.CENTER, animate=ft.Animation(300))
        self.title = ft.Text(size=24, weight=ft.FontWeight.BOLD)
        self.info = ft.Text(size=12, color=ft.Colors.ON_SURFACE_VARIANT, text_align=ft.TextAlign.CENTER,
                            max_lines=3, selectable=True)
        self.speed_text = ft.Text(size=13)
        self.download_btn = ft.OutlinedButton("Download sing-box", icon=ft.Icons.DOWNLOAD,
                                              on_click=self.download, visible=False)
        self.button = ft.FilledButton("Connect", width=360, height=46, on_click=self.toggle)
        self.country = ft.Dropdown(label="Country", width=360, menu_height=320, border_radius=14,
                                   enable_filter=True, editable=True, on_select=self.country_changed)
        self.cities = ft.ListView(expand=True, spacing=6)
        best_btn = ft.OutlinedButton("Best servers", icon=ft.Icons.SPEED, width=360, on_click=self.show_ranking)
        self.profile_name = ft.Text(size=22, weight=ft.FontWeight.BOLD)
        self.profile_plan = ft.Text(size=16)
        self.profile_data = ft.Text(size=13, color=ft.Colors.ON_SURFACE_VARIANT)
        self.profile = ft.Column(
            [ft.Row([ft.IconButton(ft.Icons.ARROW_BACK, tooltip="Back", on_click=lambda _e: self.screen(self.main)),
                     ft.Text("My profile", size=22, weight=ft.FontWeight.BOLD)]),
             ft.Icon(ft.Icons.ACCOUNT_CIRCLE, size=96, color=ft.Colors.PRIMARY),
             self.profile_name, self.profile_plan, self.profile_data],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=10, expand=True, visible=False)
        self.main = ft.Column(
            [ft.Row([ft.Container(expand=True),  # pushes the buttons to the right
                     ft.IconButton(ft.Icons.PERSON_OUTLINE, tooltip="My profile", on_click=self.show_profile),
                     ft.IconButton(ft.Icons.RESTART_ALT, tooltip="Reset network", on_click=self.reset),
                     ft.IconButton(ft.Icons.DARK_MODE_OUTLINED, tooltip="Light or dark", on_click=self.theme),
                     ft.IconButton(ft.Icons.LOGOUT, tooltip="Sign out", on_click=self.sign_out)]),
             ft.Stack([self.halo, self.spinner], width=148, height=148),
             self.title, self.info, self.download_btn, self.speed_text, self.country, best_btn, self.cities, self.button,
             ft.Text("TCP only: games and calls (UDP) are blocked while connected.", size=11,
                     color=ft.Colors.OUTLINE)],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=8, expand=True, visible=False)
        self.scan_text = ft.Text(size=12, color=ft.Colors.ON_SURFACE_VARIANT, text_align=ft.TextAlign.CENTER)
        self.scan_bar = ft.ProgressBar(width=360)
        self.scan_btn = ft.FilledButton("Check all servers", icon=ft.Icons.REFRESH, width=360, height=46,
                                        on_click=self.start_scan)
        self.ranked = ft.ListView(expand=True, spacing=6)
        self.ranking = ft.Column(
            [ft.Row([ft.IconButton(ft.Icons.ARROW_BACK, tooltip="Back", on_click=lambda _e: self.screen(self.main)),
                     ft.Text("Best servers", size=22, weight=ft.FontWeight.BOLD)]),
             self.scan_text, self.scan_bar, self.ranked, self.scan_btn],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=8, expand=True, visible=False)
        self.busy = ft.Container(ft.ProgressRing(), alignment=ft.Alignment.CENTER, expand=True)
        self.page.add(self.busy, self.login, self.main, self.ranking, self.profile)
        self.login.visible = False
        self.set_state("idle")

    def screen(self, which) -> None:
        for c in (self.busy, self.login, self.main, self.ranking, self.profile):
            c.visible = c is which
        self.page.update()

    def login_error(self, text: str) -> None:
        self.in_btn.disabled, self.in_btn.content = False, "Sign in"
        self.in_err.value = text
        self.screen(self.login)

    # ---------- sign-in ----------
    async def sign_in(self, _e=None) -> None:
        user, pw = (self.in_user.value or "").strip(), self.in_pass.value or ""
        if self.in_btn.disabled:
            return
        if not user or not pw:
            return self.login_error("Enter your username and password.")
        code = (self.in_2fa.value or "").strip() or None
        self.in_btn.disabled, self.in_btn.content, self.in_err.value = True, "Signing in…", ""
        self.page.update()
        try:
            tok = await asyncio.to_thread(self.api.request_auth_token, user, pw)
        except Exception as e:  # noqa: BLE001
            log.exception("Sign-in failed")
            return self.login_error(str(e))
        if not tok.captcha:
            return await self.finish(user, pw, tok.token, None, None, None, code)
        show_captcha(self.page, tok.captcha,
                     lambda sol, xs, ys: self.page.run_task(self.finish, user, pw, tok.token, sol, xs, ys, code),
                     lambda: self.login_error("Sign-in cancelled."))

    async def finish(self, user, pw, token, solution, xs, ys, code) -> None:
        def work():
            sess = self.api.create_session(user, pw, token, solution, xs, ys, code)
            if not sess.session_auth_hash:
                raise ApiError("Sign-in returned no session.")
            creds = self.api.get_server_credentials(sess.session_auth_hash)
            self.store.save(StoredSecrets(sess.username or user, sess.session_auth_hash,
                                          creds.username, creds.password))
            return sess, creds, self.api.get_server_list(sess)
        try:
            result = await asyncio.to_thread(work)
        except Exception as e:  # noqa: BLE001
            log.exception("Sign-in failed")
            return self.login_error(str(e))
        self.signed_in(*result)

    async def restore(self, _e=None) -> None:
        def work():
            stored = self.store.load()
            if not stored:
                return None
            sess = self.api.get_session(stored.session_auth_hash)
            try:
                creds = self.api.get_server_credentials(stored.session_auth_hash)
            except ApiError:
                creds = ProxyCreds(stored.proxy_username, stored.proxy_password)
            return sess, creds, self.api.get_server_list(sess)
        self.retry_btn.visible = False
        self.screen(self.busy)
        # The network is often not ready just after start-up, so wait and try again.
        for delay in (3, 5, 10, 20, None):
            try:
                result = await asyncio.to_thread(work)
                break
            except NetworkError as e:
                log.warning("Could not restore session: %s", e)
                if delay is None:
                    self.retry_btn.visible = True
                    return self.login_error("Can’t reach Windscribe. Your sign-in is still saved.")
                await asyncio.sleep(delay)
            except Exception as e:  # noqa: BLE001 - keep the saved session; only Sign out deletes it
                log.exception("Could not restore session")
                self.retry_btn.visible = True
                return self.login_error(f"Could not restore your session: {e}")
        if result:
            self.signed_in(*result)
        else:
            self.screen(self.login)

    def signed_in(self, sess, creds, locations) -> None:
        self.sess, self.creds = sess, creds
        self.in_btn.disabled, self.in_btn.content, self.in_pass.value = False, "Sign in", ""
        self.usable = {}
        for loc in locations:
            dcs = [d for d in loc.datacenters if sess.is_premium or not d.pro_only]
            if dcs and (sess.is_premium or not loc.premium_only):
                self.usable[loc.name] = dcs
        data = ("unlimited data" if sess.unlimited
                else f"{sess.traffic_used / 1e9:.2f} of {sess.traffic_max / 1e9:.0f} GB")
        self.profile_name.value = sess.username
        self.profile_plan.value = "Pro" if sess.is_premium else "Free"
        self.profile_data.value = data[0].upper() + data[1:]
        self.country.options = [ft.DropdownOption(key=n, text=n) for n in self.usable]
        self.pings = {}
        self.screen(self.main)
        if self.usable:
            self.select_last_location()
            self.start_scan()  # once, when the app opens
        else:
            self.set_state("error", "No servers available for this account.")

    def select_last_location(self) -> None:
        saved = last_location.load()
        country, dc_id = saved if saved else (None, None)
        known = country in self.usable
        self.country.value = country if known else next(iter(self.usable))
        self.country_changed()
        dc = next((d for d in self.usable[self.country.value] if d.id == dc_id), None)
        if known and dc:
            self.picked = True  # so the ping check doesn't move the selection
            self.select(dc)

    def show_profile(self, _e=None) -> None:
        self.screen(self.profile)

    async def sign_out(self, _e=None) -> None:
        sess, self.sess = self.sess, None
        self.attempt += 1
        self.stop_scan()
        self.set_state("idle")
        self.screen(self.login)
        self.store.clear()
        try:
            await asyncio.to_thread(self.engine.stop)
            if sess:
                await asyncio.to_thread(self.api.delete_session, sess.session_auth_hash)
        except Exception:  # noqa: BLE001
            log.exception("Sign-out cleanup failed")

    # ---------- servers ----------
    def country_changed(self, _e=None) -> None:
        dcs = self.usable.get(self.country.value, [])
        self.rows, self.ping_texts = {}, {}
        for d in dcs:
            self.ping_texts[d.id] = ft.Text(self.ping_label(d.id), size=12)
            self.rows[d.id] = ft.Container(
                ft.Row([ft.Text(d.display_name, expand=True), self.ping_texts[d.id]]),
                data=d, padding=14, border_radius=14, ink=True, on_click=self.pick)
        self.picked, self.selected = False, None
        self.sort_cities()
        self.select(self.selected or (dcs[0] if dcs else None))

    def sort_cities(self) -> None:
        """Fastest first; cities with no reply or not checked yet go last."""
        dcs = sorted(self.usable.get(self.country.value, []),
                     key=lambda d: self.pings.get(d.id) or float("inf"))
        self.cities.controls = [self.rows[d.id] for d in dcs if d.id in self.rows]
        # Preselect the fastest, but never override a choice or move it while connected.
        if dcs and self.pings.get(dcs[0].id) and not self.picked and self.state not in ACTIVE:
            self.select(dcs[0])

    def pick(self, e) -> None:
        self.picked = True
        self.select(e.control.data)

    def select(self, dc) -> None:
        self.selected = dc
        for i, row in self.rows.items():
            row.bgcolor = (ft.Colors.PRIMARY_CONTAINER if dc and i == dc.id
                           else ft.Colors.SURFACE_CONTAINER)
        self.refresh_button()
        self.page.update()

    # ---------- ping check ----------
    def ping_label(self, dc_id) -> str:
        if dc_id not in self.pings:
            return ""
        ms = self.pings[dc_id]
        return f"{ms} ms" if ms else "no reply"

    def start_scan(self, _e=None) -> None:
        if self.state in ACTIVE:  # through the tunnel the numbers would be meaningless
            return
        self.stop_scan()
        self.scanning, self.scanned, self.pings = True, 0, {}
        intercepted.clear()
        for text in self.ping_texts.values():
            text.value = ""
        self.scan_task = self.page.run_task(self.scan, self.scan_id)
        self.render_ranking()

    def stop_scan(self) -> None:
        self.scan_id += 1
        self.scanning = False
        if self.scan_task:
            self.scan_task.cancel()
        self.render_ranking()

    async def scan(self, scan_id: int) -> None:
        dcs = [d for group in self.usable.values() for d in group]
        limit = asyncio.Semaphore(8)  # keeps the app responsive and the timings honest

        async def one(d):
            async with limit:
                try:
                    ms = await best_latency_async(d.tunnel_hostnames)
                except Exception:  # noqa: BLE001
                    log.exception("Ping failed for %s", d.display_name)
                    ms = None
            if scan_id != self.scan_id:
                return
            self.pings[d.id] = ms
            self.scanned += 1
            if d.id in self.ping_texts:
                self.ping_texts[d.id].value = self.ping_label(d.id)

        work = asyncio.gather(*(one(d) for d in dcs))
        work.add_done_callback(lambda f: f.cancelled() or f.exception())  # quiet when stopped early
        try:
            while not work.done():  # redraw a few times a second, not once per server
                await asyncio.wait([work], timeout=0.5)
                if scan_id == self.scan_id:
                    self.scanning = not work.done()
                    self.sort_cities()
                    self.render_ranking()
            if intercepted and scan_id == self.scan_id:
                ip, local = intercepted[0]
                log.warning("Something on this PC is intercepting connections (%d seen). "
                            "Example: server %s, local address %s", len(intercepted), ip, local)
        finally:
            work.cancel()

    def render_ranking(self) -> None:
        found = [(self.pings[d.id], country, d) for country, dcs in self.usable.items()
                 for d in dcs if self.pings.get(d.id)]
        found.sort(key=lambda item: item[0])  # best first
        rows = [self.ranked_row(f"{n}. {country}, {d.display_name}", f"{ms} ms", (country, d))
                for n, (ms, country, d) in enumerate(found, 1)]
        rows += [self.ranked_row(f"{country}, {d.display_name}", "no reply", (country, d))
                 for country, dcs in self.usable.items()
                 for d in dcs if d.id in self.pings and not self.pings[d.id]]
        self.ranked.controls = rows
        total = sum(len(dcs) for dcs in self.usable.values())
        active = self.state in ACTIVE
        if active:
            self.scan_text.value = "Disconnect to check servers. Results shown are from before connecting."
        elif self.scanning:
            self.scan_text.value = f"Checking servers: {self.scanned} of {total}"
        else:
            self.scan_text.value = f"{len(found)} of {total} servers replied. Tap one to select it."
        if intercepted and not active:
            self.scan_text.value += "\nA VPN or filter on this PC is intercepting connections, so pings may be off."
        self.scan_bar.visible = self.scanning
        self.scan_bar.value = self.scanned / total if total else 0
        self.scan_btn.disabled = self.scanning or active
        self.page.update()

    def ranked_row(self, name: str, ping: str, target) -> ft.Container:
        return ft.Container(ft.Row([ft.Text(name, expand=True), ft.Text(ping, size=12)]), data=target,
                            padding=14, border_radius=14, ink=True, on_click=self.pick_ranked,
                            bgcolor=ft.Colors.SURFACE_CONTAINER)

    def show_ranking(self, _e=None) -> None:
        self.screen(self.ranking)
        self.render_ranking()

    def pick_ranked(self, e) -> None:
        country, dc = e.control.data
        self.country.value = country
        self.country_changed()
        self.picked = True
        self.select(dc)
        if self.state not in ACTIVE:
            self.info.value = f"Selected: {country}, {dc.display_name}"
        self.screen(self.main)

    # ---------- connect ----------
    def label(self) -> str:
        return f"{self.country.value}, {self.selected.display_name}"

    def switching(self) -> bool:
        return self.state == "connected" and self.selected is not None and self.label() != self.active

    async def toggle(self, _e=None) -> None:
        if self.state in ACTIVE and not self.switching():
            self.attempt += 1
            self.set_state("idle")
            await asyncio.to_thread(self.engine.stop)
            return
        if not self.selected or self.downloading:
            return
        self.attempt += 1
        mine, label = self.attempt, self.label()
        self.active = label
        country, dc_id = self.country.value, self.selected.id  # the selection can change while connecting
        self.set_state("connecting", label)
        self.stop_scan()
        target = ConnectTarget(label, self.selected.tunnel_hostnames, self.creds)
        try:
            await asyncio.to_thread(self.engine.start, target)
            if mine != self.attempt:  # cancelled while starting
                if self.state == "idle":
                    await asyncio.to_thread(self.engine.stop)
                return
            ip = await asyncio.to_thread(public_ip_via_tunnel)
            if mine == self.attempt:
                last_location.save(country, dc_id)
                self.set_state("connected", f"{label}\nPublic IP: {ip}")
        except Exception as e:  # noqa: BLE001
            log.exception("Connection failed")
            if mine == self.attempt:
                await asyncio.to_thread(self.engine.stop)  # never leave a half-working tunnel
                if ENGINE_EXE.is_file():
                    self.set_state("error", f"{e}\nDetails are in {LOG_DIR}")
                else:
                    self.set_state("error", "sing-box, the connection engine, is not installed.")

    async def download(self, _e=None) -> None:
        if self.downloading:
            return
        self.downloading, mine = True, self.attempt
        self.download_btn.disabled = True
        self.set_state("error", f"Downloading sing-box {VERSION}…")
        try:
            await asyncio.to_thread(download_engine, progress=lambda pct: self.q.put(("progress", pct)))
        except Exception as e:  # noqa: BLE001
            log.exception("Engine download failed")
            if mine == self.attempt:
                self.set_state("error", f"Download failed: {e}")
            return
        finally:
            self.downloading = self.download_btn.disabled = False
            self.page.update()
        if mine == self.attempt:  # nothing else happened meanwhile, so carry on connecting
            await self.toggle()

    async def reset(self, _e=None) -> None:
        self.attempt += 1
        self.set_state("idle", "Resetting network…")
        await asyncio.to_thread(self.engine.stop)
        try:
            await asyncio.to_thread(self.engine.reset_network)
        except Exception as e:  # noqa: BLE001 - for example, the macOS password dialog was cancelled
            log.exception("Network reset failed")
            return self.set_state("idle", f"Network not reset: {e}")
        self.set_state("idle", "Network reset")

    # ---------- state ----------
    def refresh_button(self) -> None:
        self.button.content = ("Switch server" if self.switching()
                               else "Disconnect" if self.state in ACTIVE else "Connect")

    def set_state(self, state: str, info: str = "") -> None:
        self.state = state
        title, color = STATES[state]
        self.title.value, self.title.color, self.info.value = title, color, info
        self.core.bgcolor = ft.Colors.with_opacity(0.25, color)
        self.halo.bgcolor = ft.Colors.with_opacity(0.10, color)
        self.power_icon.color = color
        self.spinner.visible = state in ("connecting", "reconnecting")
        self.download_btn.visible = state == "error" and not ENGINE_EXE.is_file()
        if state != "connected":
            self.speed_text.value = ""
        self.refresh_button()
        self.page.update()

    def theme(self, _e=None) -> None:
        dark = self.page.theme_mode == ft.ThemeMode.DARK
        self.page.theme_mode = ft.ThemeMode.LIGHT if dark else ft.ThemeMode.DARK
        self.page.update()

    # ---------- window, tray, timers ----------
    def on_window(self, e) -> None:
        if e.type == ft.WindowEventType.CLOSE:
            self.q.put(("quit", ""))  # same clean shutdown as tray Quit

    async def poll(self) -> None:
        while True:
            await asyncio.sleep(0.2)
            while not self.q.empty():
                kind, msg = self.q.get()
                if kind == "show":
                    self.page.window.visible = True
                    self.page.update()
                    await self.page.window.to_front()
                elif kind == "quit":
                    await asyncio.to_thread(self.engine.stop)
                    self.tray.stop()
                    await self.page.window.destroy()
                    return
                elif kind == "progress":
                    if self.downloading and self.state == "error":
                        self.info.value = f"Downloading sing-box {VERSION}… {msg}%"
                        self.info.update()
                elif kind == "reconnecting":
                    log.warning(msg)
                    self.set_state("reconnecting", msg)
                elif kind == "restored":
                    self.set_state("connected", self.active or "")
                elif kind == "lost":
                    log.error("Engine lost: %s", msg)
                    self.set_state("error", f"Engine stopped and could not restart.\n{msg}")

    async def speed(self) -> None:
        last = None
        while True:
            await asyncio.sleep(1)
            io = psutil.net_io_counters(pernic=True).get(self.engine.tun_name)
            if self.state == "connected" and io and last:
                self.speed_text.value = (f"↓ {fmt_speed(io.bytes_recv - last.bytes_recv)}    "
                                         f"↑ {fmt_speed(io.bytes_sent - last.bytes_sent)}")
                self.speed_text.update()
            last = io


def app(page: ft.Page) -> None:
    App(page)

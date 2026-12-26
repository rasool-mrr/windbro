# WindBro

<p align="center">
  <img src="docs/windbro.png" alt="WindBro main screen" width="320">
</p>

A Python client for Windows that sends your whole PC through Windscribe's HTTPS proxy servers
(port 443), for networks that block normal VPN protocols. It follows the design of
[acylicide/access](https://github.com/acylicide/access) and runs on the sing-box engine.

Licensed GPL-3.0-or-later because it ports logic from that project.
It uses Windscribe's private client API with your own account. It can break if Windscribe
changes that API, and Windscribe's terms of service may restrict it. Use at your own risk.

## Setup (Windows 10/11 64-bit, Python 3.10+)
    pip install -r requirements.txt
    python fetch_engine.py      # optional: the app also offers to download sing-box if it is missing
    double-click PyAccess.pyw   # approve the admin prompt; no terminal window

Logs: logs\log (app errors) and logs\engine.log (sing-box).

## Setup (macOS, Python 3.10+)
Double-click `WindBro.command`. The first run installs the Python packages into `.venv`, and Flet downloads
its window (about 56 MB). Then use the app's "Download sing-box" button, or run
`.venv/bin/python fetch_engine.py`.

What is different on macOS:
- The app runs as you. Only the engine runs as administrator, through `mac_helper.py`. macOS asks for
  your password at the first Connect after opening the app. Quitting or crashing stops the engine.
- Turn off other VPN apps first. WindBro refuses to connect while one is on.
- No app skips the tunnel, WindBro included. Only local network addresses go direct.
- The tunnel becomes the system's DNS server. If a check shows that macOS isn't using it, the tunnel is
  closed instead of leaking your DNS lookups.
- The session is saved in your login Keychain, and the proxy credentials are never written to a file.
- There is no menu bar icon.

## Use
1. Sign in with your Windscribe username and password (2FA code only if you use it).
   If a puzzle appears, drag the piece into the gap yourself. It is never solved automatically.
2. All servers are ping-checked once at start. Best servers lists them fastest first (tap one to
   select it, or check them all again while disconnected). Then press Connect.
3. Status shows "Protected" and your new public IP. Closing the window (or tray -> Quit)
   disconnects and exits.

## What it does and doesn't cover
- TCP for every app. UDP is blocked while connected (games and calls won't work).
- DNS stays inside the proxy (fake-IP answers, DoH to 1.1.1.1 through the proxy). IPv6 is captured too.
- Private/LAN addresses and this app's own API calls go direct.
- Kill switch is routing-based, like the original: traffic has no direct fallback while the engine
  runs. If the engine itself stops, traffic goes direct until the app restarts it (status shows
  "Not protected" meanwhile). Use Reset network if your internet gets stuck.
- Switching servers restarts the engine (a brief drop). The original keeps the adapter up.
- Your password is never stored. The session is saved encrypted for your Windows account
  (%APPDATA%\WindBro\secrets.bin); Sign out deletes it. The temporary engine config that holds
  the proxy credentials is deleted as soon as the engine has started.

## Files
main.py (admin + start) · ui.py (Flet) · captcha.py · logsetup.py · windscribe_api.py · config_builder.py ·
engine.py · mac_engine.py · mac_helper.py · net_utils.py · secrets_store.py · tray.py · fetch_engine.py · tests/

## Test
    python -m unittest tests/test_core.py
    python -m unittest tests/test_mac.py       # on a Mac

## Package
    pip install pyinstaller
    flet pack main.py --name WindBro     (copy the engine\ folder next to WindBro.exe)

## More info
WindBro is an independent project, not affiliated with or endorsed by Windscribe or sing-box. It uses
Windscribe's private client API with your own account, so it can break if Windscribe changes that API,
and Windscribe's terms of service may restrict it.

## License
[GNU General Public License v3.0 or later](LICENSE). It comes with no warranty. Third-party components
keep their own licenses; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

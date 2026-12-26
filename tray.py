from __future__ import annotations

import logging
import sys
from typing import Callable

from PIL import Image, ImageDraw

from paths import APP_NAME, ICON_PATH


def _icon_image() -> Image.Image:
    if ICON_PATH.is_file():
        try:
            with Image.open(ICON_PATH) as icon:
                return icon.convert("RGBA")  # reads it now, so a bad file fails here
        except Exception:  # noqa: BLE001 - use the drawn icon instead
            logging.exception("Could not read %s", ICON_PATH)
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((6, 6, 58, 58), fill=(37, 99, 235, 255))
    d.rectangle((26, 22, 38, 42), fill=(255, 255, 255, 255))
    d.ellipse((24, 14, 40, 30), outline=(255, 255, 255, 255), width=4)
    return img


class TrayIcon:
    def __init__(self, on_show: Callable[[], None], on_quit: Callable[[], None]):
        self.icon = None
        if sys.platform == "darwin":
            return  # a menu bar icon needs this process's main thread, which Flet uses; the Dock covers it
        import pystray
        menu = pystray.Menu(
            pystray.MenuItem("Show", lambda: on_show(), default=True),
            pystray.MenuItem("Quit", lambda: on_quit()),
        )
        self.icon = pystray.Icon(APP_NAME, _icon_image(), APP_NAME, menu)
        self.icon.run_detached()

    def stop(self) -> None:
        if self.icon:
            self.icon.stop()

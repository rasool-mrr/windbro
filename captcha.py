"""Windscribe's slider puzzle: the user drags the piece into the gap (never automated)."""
from __future__ import annotations

import base64
import io

import flet as ft
from PIL import Image

DISPLAY_WIDTH = 221  # same width the extension renders, so the trail has the units Windscribe expects


def show_captcha(page: ft.Page, c, on_done, on_cancel) -> None:
    bg_raw, pc_raw = base64.b64decode(c.background_b64), base64.b64decode(c.slider_b64)
    bg, pc = Image.open(io.BytesIO(bg_raw)), Image.open(io.BytesIO(pc_raw))
    scale = DISPLAY_WIDTH / bg.width
    w, h = DISPLAY_WIDTH, round(bg.height * scale)
    pw, ph = round(pc.width * scale), round(pc.height * scale)
    ty = h + 10
    s = {"x": 0.0, "grab": None, "xs": [], "ys": []}

    piece = ft.Image(src=pc_raw, width=pw, height=ph, fit=ft.BoxFit.FILL, left=0, top=round(c.top * scale))
    knob = ft.Container(width=32, height=32, border_radius=16, bgcolor=ft.Colors.PRIMARY, left=0, top=ty - 3)

    def start(e):
        x, y = e.local_position.x, e.local_position.y
        top = piece.top
        on_knob = y >= ty - 3 and s["x"] - 8 <= x <= s["x"] + 40
        on_piece = top <= y <= top + ph and s["x"] <= x <= s["x"] + pw
        s["grab"] = x - s["x"] if on_knob or on_piece else None
        s["xs"].clear()
        s["ys"].clear()

    def move(e):
        if s["grab"] is None:
            return
        s["x"] = min(max(e.local_position.x - s["grab"], 0), w - pw)
        s["xs"] = (s["xs"] + [int(round(s["x"]))])[-50:]
        s["ys"] = (s["ys"] + [int(round(e.local_position.y))])[-50:]
        piece.left = knob.left = s["x"]
        piece.update()
        knob.update()

    def end(_e):
        if s["grab"] is None:
            return
        s["grab"] = None
        page.pop_dialog()
        on_done(int(round(s["x"] / scale)), s["xs"], s["ys"])

    def cancel(_e):
        page.pop_dialog()
        on_cancel()

    board = ft.Stack(width=w, height=h + 44, controls=[
        ft.Image(src=bg_raw, width=w, height=h, fit=ft.BoxFit.FILL),
        ft.Container(width=w, height=26, top=ty, border_radius=13, bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST),
        piece, knob])
    page.show_dialog(ft.AlertDialog(
        modal=True, title=ft.Text("Slide the piece into place", size=16),
        content=ft.GestureDetector(content=board, drag_interval=10,
                                   on_pan_start=start, on_pan_update=move, on_pan_end=end),
        actions=[ft.TextButton("Cancel", on_click=cancel)]))

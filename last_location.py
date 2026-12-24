"""Remembers the last location that connected successfully."""
from __future__ import annotations

import json
import logging
from typing import Optional

from paths import LAST_LOCATION


def save(country: str, dc_id: int) -> None:
    try:
        LAST_LOCATION.write_text(json.dumps({"country": country, "id": dc_id}), encoding="utf-8")
    except OSError:
        logging.warning("Could not save the last location", exc_info=True)


def load() -> Optional[tuple]:
    """(country, datacenter id), or None if nothing usable is saved."""
    try:
        d = json.loads(LAST_LOCATION.read_text(encoding="utf-8"))
        return d["country"], d["id"]
    except (OSError, ValueError, KeyError, TypeError):
        return None

"""Send everything (errors, tracebacks, stray prints) to logs/log."""
import logging
import sys
import threading
from logging.handlers import RotatingFileHandler

from paths import APP_LOG


class _ToLog:
    def __init__(self, level): self.level = level
    def write(self, text):
        if text.strip():
            logging.log(self.level, text.rstrip())
        return len(text)
    def flush(self): pass
    def isatty(self): return False


def setup() -> None:
    handler = RotatingFileHandler(APP_LOG, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    logging.basicConfig(level=logging.INFO, handlers=[handler],
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    sys.stdout, sys.stderr = _ToLog(logging.INFO), _ToLog(logging.ERROR)
    sys.excepthook = lambda *e: logging.critical("Unhandled error", exc_info=e)
    threading.excepthook = lambda a: logging.error(
        "Thread crashed", exc_info=(a.exc_type, a.exc_value, a.exc_traceback))

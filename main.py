import ctypes
import logging
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate() -> bool:
    """Relaunch this script as administrator, with an absolute path and the right folder."""
    if getattr(sys, "frozen", False):
        args = sys.argv[1:]
    else:
        args = [str(Path(sys.argv[0]).resolve()), *sys.argv[1:]]
    params = " ".join(f'"{a}"' for a in args)
    exe = Path(sys.executable)
    if exe.name.lower() == "python.exe" and exe.with_name("pythonw.exe").exists():
        exe = exe.with_name("pythonw.exe")  # no console window
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(exe), params, str(HERE), 1)
    return rc > 32  # <= 32 means failure or UAC prompt declined


def main() -> None:
    if os.name != "nt":
        sys.exit("PyAccess is Windows-only.")
    os.chdir(HERE)
    import logsetup
    logsetup.setup()
    try:
        if not is_admin():  # needed to create the TUN adapter
            if not elevate():
                logging.error("Administrator access was declined or could not be requested.")
            return
        import single_instance
        if not single_instance.claim():
            return  # already running; it will show its window
        import flet as ft
        from ui import app
        ft.run(app)
    except Exception:
        logging.exception("PyAccess crashed")
        ctypes.windll.user32.MessageBoxW(None, "WindBro crashed. See logs\\log.", "WindBro", 0x10)


if __name__ == "__main__":
    main()

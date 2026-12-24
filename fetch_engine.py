"""Download sing-box into ./engine, verifying its SHA-256.

The app calls download_engine() from its "Download sing-box" button.
Releases: https://github.com/SagerNet/sing-box/releases
Usage: python fetch_engine.py [--version 1.14.4] [--sha256 <expected>]
"""
import argparse
import hashlib
import io
import shutil
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Optional

from paths import ENGINE_EXE

VERSION = "1.14.4"
SHA256 = "99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df"  # windows-amd64 zip of VERSION


def download_engine(version: str = VERSION, sha256: Optional[str] = SHA256,
                    progress: Optional[Callable[[int], None]] = None) -> str:
    """Download and install the engine. Returns the zip's SHA-256. progress gets 0-100."""
    url = (f"https://github.com/SagerNet/sing-box/releases/download/v{version}/"
           f"sing-box-{version}-windows-amd64.zip")
    buf = io.BytesIO()
    with urllib.request.urlopen(url, timeout=60) as resp:
        total = int(resp.headers.get("Content-Length") or 0)
        last = -1
        while chunk := resp.read(256 * 1024):
            buf.write(chunk)
            if progress and total and (pct := buf.tell() * 100 // total) != last:
                progress(pct)
                last = pct
    digest = hashlib.sha256(buf.getbuffer()).hexdigest()
    if sha256 and sha256.lower() != digest:
        raise ValueError("Checksum mismatch: the download is incomplete or was altered.")

    dest = ENGINE_EXE.parent
    dest.mkdir(parents=True, exist_ok=True)
    # Unpack aside, then move into place with the exe last, so a failure never leaves a half install.
    with tempfile.TemporaryDirectory(dir=dest) as tmp, zipfile.ZipFile(buf) as z:
        names = []
        for info in z.infolist():
            if not info.is_dir():
                name = Path(info.filename).name
                (Path(tmp) / name).write_bytes(z.read(info))
                names.append(name)
        if ENGINE_EXE.name not in names:
            raise ValueError("The download does not contain sing-box.exe.")
        for name in sorted(names, key=lambda n: n == ENGINE_EXE.name):
            shutil.move(str(Path(tmp) / name), str(dest / name))
    return digest


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=VERSION)
    ap.add_argument("--sha256", help="expected SHA-256 of the zip; abort if it differs")
    args = ap.parse_args()
    expected = args.sha256 or (SHA256 if args.version == VERSION else None)
    print("Downloading sing-box", args.version)
    try:
        digest = download_engine(args.version, expected)
    except ValueError as e:
        raise SystemExit(str(e))
    print("SHA-256:", digest)
    if not expected:
        print("No --sha256 given: compare the hash above with the release page before running the app.")
    print("Extracted to", ENGINE_EXE.parent)


if __name__ == "__main__":
    main()

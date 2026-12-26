"""Download sing-box into ./engine, verifying its SHA-256.

The app calls download_engine() from its "Download sing-box" button.
Releases: https://github.com/SagerNet/sing-box/releases
Usage: python fetch_engine.py [--version 1.14.4] [--sha256 <expected>]
"""
import argparse
import hashlib
import io
import platform
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Optional

from paths import ENGINE_EXE

VERSION = "1.14.4"
# Release file ending and its SHA-256 for VERSION
PACKAGES = {
    "windows": ("windows-amd64.zip", "99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df"),
    "mac-arm64": ("darwin-arm64.tar.gz", "0d8c7f5ed5d587b0f1a5e9772a708ec3bfa4ac4c9329604b01d8d9c2ba406838"),
    "mac-x86_64": ("darwin-amd64.tar.gz", "eae86b9b033bba50b7c44ab719e4bfac0aca05efd28483390ed3aa510f32db25"),
}
PACKAGE, SHA256 = PACKAGES[f"mac-{platform.machine()}" if sys.platform == "darwin" else "windows"]


def _unpack(buf: io.BytesIO):
    """Yield (file name, content) for every file in the archive."""
    if PACKAGE.endswith(".zip"):
        with zipfile.ZipFile(buf) as z:
            for info in z.infolist():
                if not info.is_dir():
                    yield Path(info.filename).name, z.read(info)
    else:
        with tarfile.open(fileobj=buf) as t:
            for member in t:
                if member.isfile():
                    yield Path(member.name).name, t.extractfile(member).read()


def download_engine(version: str = VERSION, sha256: Optional[str] = SHA256,
                    progress: Optional[Callable[[int], None]] = None) -> str:
    """Download and install the engine. Returns the archive's SHA-256. progress gets 0-100."""
    url = (f"https://github.com/SagerNet/sing-box/releases/download/v{version}/"
           f"sing-box-{version}-{PACKAGE}")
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
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        names = []
        buf.seek(0)
        for name, content in _unpack(buf):
            (Path(tmp) / name).write_bytes(content)
            names.append(name)
        if ENGINE_EXE.name not in names:
            raise ValueError(f"The download does not contain {ENGINE_EXE.name}.")
        (Path(tmp) / ENGINE_EXE.name).chmod(0o755)
        for name in sorted(names, key=lambda n: n == ENGINE_EXE.name):
            shutil.move(str(Path(tmp) / name), str(dest / name))
    return digest


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=VERSION)
    ap.add_argument("--sha256", help="expected SHA-256 of the archive; abort if it differs")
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

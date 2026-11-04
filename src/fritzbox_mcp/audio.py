"""Anrufbeantworter-Audio sicher speichern: nur in FRITZ_DOWNLOAD_DIR, Dateiname nie aus Box-Pfaden."""
from __future__ import annotations

import os
import re
import urllib.parse
import urllib.request
from pathlib import Path


class AudioError(Exception):
    pass


def _clean(s: str) -> str:
    return re.sub(r"[^0-9A-Za-z-]+", "-", s).strip("-")


def safe_filename(msg: dict) -> str:
    m = re.match(r"(\d{2})\.(\d{2})\.(\d{2}) (\d{2}):(\d{2})", msg.get("Date", ""))
    stamp = f"{m.group(3)}{m.group(2)}{m.group(1)}-{m.group(4)}{m.group(5)}" if m else "ohne-datum"
    num = _clean(msg.get("Number", "")).replace("-", "", 1) or "unbekannt"
    return f"ab-{stamp}-{num}-{_clean(msg.get('Index', '0'))}.wav"


def target_path(download_dir: Path | None, name: str) -> Path:
    if download_dir is None:
        raise AudioError("FRITZ_DOWNLOAD_DIR ist nicht gesetzt — ohne Zielordner kein Audio-Download.")
    download_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    p = (download_dir / name).resolve()
    if p.parent != download_dir.resolve():
        raise AudioError("Ungültiger Dateiname.")
    return p


def download_url(list_url: str, path: str, sid: str) -> str:
    """Die Box liefert in der Nachrichtenliste einen Pfad; der Download läuft über download.lua mit sid.
    Schema/Host/Port kommen aus der von der Box gelieferten Listen-URL, nie aus dem Pfad."""
    base = urllib.parse.urlparse(list_url)
    if path.startswith("http"):
        p = urllib.parse.urlparse(path)
        if (p.scheme, p.netloc) != (base.scheme, base.netloc):
            raise AudioError("Die Box lieferte einen Download-Link zu einem fremden Ziel.")
        return path
    q = urllib.parse.urlencode({"path": urllib.parse.parse_qs(urllib.parse.urlparse(path).query).get("path", [path])[0], "sid": sid})
    return f"{base.scheme}://{base.netloc}/download.lua?{q}"


MAX_BYTES = 20 * 1024 * 1024


def fetch(url: str, dest: Path, timeout: float = 20.0, max_bytes: int = MAX_BYTES) -> int:
    size = 0
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r, \
                os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            head = r.read(4)
            if head != b"RIFF":
                raise AudioError("Box lieferte keine WAV-Datei (Sitzung abgelaufen?)")
            f.write(head)
            size = len(head)
            while chunk := r.read(64 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise AudioError(f"Aufnahme größer als {max_bytes // (1024 * 1024)} MB — abgebrochen.")
                f.write(chunk)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return size

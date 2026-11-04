"""Anrufbeantworter-Audio sicher speichern: nur in FRITZ_DOWNLOAD_DIR, Dateiname nie aus Box-Pfaden."""
from __future__ import annotations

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
    download_dir.mkdir(parents=True, exist_ok=True)
    p = (download_dir / name).resolve()
    if p.parent != download_dir.resolve():
        raise AudioError("Ungültiger Dateiname.")
    return p


def download_url(box_address: str, path: str, sid: str) -> str:
    """Die Box liefert in der Nachrichtenliste einen Pfad; der Download läuft über download.lua mit sid."""
    if path.startswith("http"):
        return path
    q = urllib.parse.urlencode({"path": urllib.parse.parse_qs(urllib.parse.urlparse(path).query).get("path", [path])[0], "sid": sid})
    return f"http://{box_address}:49000/download.lua?{q}"


def fetch(url: str, dest: Path, timeout: float = 20.0) -> int:
    data = urllib.request.urlopen(url, timeout=timeout).read()
    dest.write_bytes(data)
    return len(data)

# src/fritzbox_mcp/config.py
"""Konfiguration aus Umgebungsvariablen. Keychain nur als Komfort-Fallback auf macOS."""
from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

TRUTHY = {"1", "true", "yes"}


class ConfigError(Exception):
    """Fehlende oder ungültige Konfiguration (Meldung auf Deutsch, ohne Geheimnisse)."""


@dataclass(frozen=True)
class Config:
    address: str
    user: str
    password: str = field(repr=False)
    download_dir: Path | None
    write: bool
    write_critical: bool
    timeout: float = 10.0


def _flag(value: str | None) -> bool:
    return (value or "").strip().lower() in TRUTHY


def _keychain(service: str, account: str) -> str | None:
    if sys.platform != "darwin":
        return None
    try:
        r = subprocess.run(
            ["security", "find-generic-password", "-s", service, "-a", account, "-w"],
            capture_output=True, text=True, timeout=5,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None  # hängender Keychain-Dialog oder kein `security`: wie "nicht gefunden"
    if r.returncode != 0:
        return None
    out = r.stdout
    if out.endswith("\n"):
        out = out[:-1]  # nur das eine Zeilenende von `security`; Leerzeichen gehören zum Passwort
    return out or None


def load(environ: Mapping[str, str] | None = None) -> Config:
    e = os.environ if environ is None else environ
    user = (e.get("FRITZ_USER") or "").strip()
    if not user:
        raise ConfigError("FRITZ_USER ist nicht gesetzt (Box-Benutzer für TR-064).")
    password = e.get("FRITZ_PASSWORD") or ""
    if not password and e.get("FRITZ_KEYCHAIN_SERVICE"):
        password = _keychain(e["FRITZ_KEYCHAIN_SERVICE"], user) or ""
    if not password:
        raise ConfigError(
            "Kein Passwort: FRITZ_PASSWORD setzen (oder auf macOS FRITZ_KEYCHAIN_SERVICE)."
        )
    dl = e.get("FRITZ_DOWNLOAD_DIR")
    write = _flag(e.get("FRITZ_WRITE"))
    return Config(
        address=(e.get("FRITZ_ADDRESS") or "").strip() or "fritz.box",
        user=user,
        password=password,
        download_dir=Path(dl).expanduser() if dl else None,
        write=write,
        write_critical=write and _flag(e.get("FRITZ_WRITE_CRITICAL")),
    )

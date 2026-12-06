# src/fritzbox_mcp/redact.py
"""Zentrale Schwärzung. JEDE Ausgabe an das Modell läuft hier durch."""
from __future__ import annotations

import html
import re
from typing import Iterable
from urllib.parse import quote, quote_plus

# Session-ID in allen Schreibweisen. 'ssid=' darf NICHT getroffen werden (davor kein Buchstabe/Ziffer).
_SID_QUERY = re.compile(r"(?<![A-Za-z0-9])(sid=)[0-9a-f]+", re.I)
_SID_XML = re.compile(r"(<sid>)[0-9a-f]+(</sid>)", re.I)
_SID_JSON = re.compile(r"""(["']sid["']\s*:\s*["'])[0-9a-f]+(["'])""", re.I)
# scheme://user:pass@host: das Passwort darf '@' und '/' enthalten, gewinnt das LETZTE '@' der Zeichenfolge.
# Ein Port (':49000/') ist kein Passwort.
_URL_CRED = re.compile(r"(\w+://)[^\s/@:]+:(?!\d+(?:/|\s|$))\S*@")

# WireGuard-Schlüssel (32 Byte Base64 = 44 Zeichen) — Fallnetz, falls je eine Konfiguration in Text gerät.
_WG_KEY = re.compile(r"(?i)((?:private|preshared|public)\s*key\s*[=:]\s*)[A-Za-z0-9+/]{42,43}=")

# Unter 4 Zeichen würde ein Geheimnis wie 'box' auch 'fritz.box' zerschießen; die Box erzwingt
# ohnehin längere Passwörter. Kürzere Werte werden ignoriert statt Text zu verstümmeln.
MIN_SECRET_LEN = 4


def _variants(secret: str) -> set[str]:
    return {secret, quote(secret, safe=""), quote_plus(secret), html.escape(secret), html.escape(secret, quote=False)}


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    out = text
    variants = {v for s in secrets if s and len(s) >= MIN_SECRET_LEN for v in _variants(s)}
    # Längste zuerst: ein kurzes Geheimnis, das Teilstück eines langen ist, soll keinen Rest übrig lassen
    for v in sorted(variants, key=len, reverse=True):
        out = out.replace(v, "***")
    out = _SID_QUERY.sub(r"\1***", out)
    out = _SID_XML.sub(r"\1***\2", out)
    out = _SID_JSON.sub(r"\1***\2", out)
    out = _WG_KEY.sub(r"\1***", out)
    return _URL_CRED.sub(r"\1***@", out)

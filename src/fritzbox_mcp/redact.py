# src/fritzbox_mcp/redact.py
"""Zentrale Schwärzung. JEDE Ausgabe an das Modell läuft hier durch."""
from __future__ import annotations

import re
from typing import Iterable

_SID = re.compile(r"(sid=)[0-9a-fA-F]+")
_URL_CRED = re.compile(r"(\w+://)[^/@\s:]+:[^/@\s]+@")


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    out = _SID.sub(r"\1***", text)
    out = _URL_CRED.sub(r"\1***@", out)
    for s in secrets:
        if s:
            out = out.replace(s, "***")
    return out

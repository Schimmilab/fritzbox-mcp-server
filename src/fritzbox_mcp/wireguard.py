"""WireGuard über die REST-Schnittstelle der Weboberfläche (/api/v0) — TR-064 kennt kein WireGuard.

⚠️ UNDOKUMENTIERT. Abgeleitet am 05.12.2026 an einer FRITZ!Box 7690 mit FRITZ!OS 8.50 aus dem
Verkehr der Weboberfläche (Seite Internet → Freigaben → VPN (WireGuard)):

- Anmeldung: Header ``AUTHORIZATION: AVM-SID <sid>``; die SID kommt aus login_sid.lua
  (fritzconnection.FritzHttp).
- ``GET  generic/vpn``                    → {"connection": [...], "global": [...]}
- ``POST generic/vpn/connection``         → {"newUids": [{"newUid": "vpnconnection6002", ...}]}
- ``DELETE generic/vpn/connection/<UID>``
- Zwei-Faktor: Antwort 400 mit Fehlercode 3008 → ``PUT generic/rights {"twofactor_auth_start": "1"}``,
  dann ``GET generic/rights`` pollen: ``twofactor_auth_state`` != "" heißt „wartet auf Bestätigung“
  (Taste an der Box oder *1<code> am Telefon), ``twofactor_auth_active == "1"`` heißt bestätigt.
  Danach dieselbe Anfrage wiederholen. Abbruch: ``PUT generic/rights {"twofactor_auth_cancel": "1"}``.
- Einzelgerät: Die Box erzeugt die Schlüssel selbst (Konfigurationsfelder leer senden). Die fertige
  Client-Konfiguration steht danach in ``wg_slave_config`` der neuen Verbindung.

Geheimnisse (Schlüssel, Konfigurationen) verlassen dieses Modul nur als Datei mit Rechten 0600,
nie als Text an das Modell.
"""
from __future__ import annotations

import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from .box import ApiError, BoxError

TWO_FACTOR_NEEDED = 3008
# Felder, die ausgegeben werden dürfen. Alles andere (Schlüssel, Konfigurationen, PSK) bleibt drin.
SAFE_FIELDS = ("UID", "name", "state", "activated", "remote_ip", "connected_since",
               "wg_allowed_ips", "wg_endpoint_own", "wg_connection_type")
# Leerer Einzelgerät-Datensatz, Feld für Feld wie ihn die Weboberfläche sendet (FRITZ!OS 8.50).
NEW_DEVICE_BODY = {
    "wg_endpoint": "", "wg_slave_network_4v": "", "wg_slave_network_6v": "", "access_default_route": "0",
    "dont_filter_netbios": "0", "kill_switch": "0", "exclude_system": "0", "exclude_voip": "0",
    "landevice_UIDs": "", "wg_master_config": "", "wg_mastered_slave_config": "", "wg_slave_mask_4v": "",
    "wg_mastered_slave_publickey": "", "dns_domains": "", "access_type": "4", "activated": "1",
}
NAME_RE = re.compile(r"^[0-9A-Za-zÄÖÜäöüß ._-]{1,32}$")


class TwoFactorError(BoxError):
    pass


def is_wireguard(c: dict) -> bool:
    """IPsec-Einträge stehen in derselben Liste. Merkmal für WireGuard ist die Tunnel-IP (wg_allowed_ips).
    ⚠️ NICHT wg_connection_type: Am 06.12.2026 (FRITZ!OS 8.50) meldeten alle drei WireGuard-Verbindungen
    dort "0" — der frühere Filter (Typ ≠ 0) zeigte erst eine, dann gar keine Verbindung."""
    return bool(str(c.get("wg_allowed_ips", "")).strip())


def connections(api: Callable) -> list[dict]:
    data = api("GET", "generic/vpn") or {}
    if not isinstance(data, dict) or "global" not in data:
        raise BoxError("Unerwartete Antwort von generic/vpn — Schnittstelle hat sich geändert (FRITZ!OS-Update?).")
    return [c for c in data.get("connection", []) or [] if isinstance(c, dict) and is_wireguard(c)]


def find_by_name(api: Callable, name: str) -> dict | None:
    hits = [c for c in connections(api) if c.get("name") == name]
    if len(hits) > 1:
        raise BoxError(f"Name „{name}“ ist mehrfach vergeben — in der Oberfläche eindeutig benennen.")
    return hits[0] if hits else None


def _since(ts: str) -> str:
    try:
        t = int(ts)
    except (TypeError, ValueError):
        return ""
    return datetime.fromtimestamp(t).strftime("%d.%m.%Y %H:%M") if t > 0 else ""


def describe(c: dict) -> str:
    state = {"ready": "🟢 verbunden", "not active": "⚪ nicht verbunden", "": "⚪ nicht verbunden"}.get(
        c.get("state", ""), f"? {c.get('state')}")
    if c.get("activated") != "1":
        state = "⛔ deaktiviert"
    parts = [f"{c.get('name', '?')} — {state}"]
    if c.get("state") == "ready":
        if since := _since(c.get("connected_since", "")):
            parts.append(f"seit {since}")
        if c.get("remote_ip"):
            parts.append(f"von {c['remote_ip']}")
    parts.append(f"Tunnel-IP {c.get('wg_allowed_ips', '?')}")
    return " · ".join(parts)


def overview(api: Callable) -> str:
    cs = connections(api)
    if not cs:
        return "Keine WireGuard-Verbindung eingerichtet."
    own = cs[0].get("wg_endpoint_own", "")
    lines = [f"WireGuard-Verbindungen ({len(cs)}), Endpunkt der Box: {own or '?'}"]
    lines += [f"- {describe(c)}" for c in sorted(cs, key=lambda c: c.get("name", ""))]
    return "\n".join(lines)


def with_two_factor(api: Callable, method: str, path: str, body: dict | None = None, *,
                    wait_s: float = 90.0, poll_s: float = 2.0, sleep: Callable = time.sleep,
                    now: Callable = time.monotonic) -> dict:
    """Anfrage senden; verlangt die Box Zwei-Faktor, Bestätigung anstoßen, warten, wiederholen."""
    try:
        return api(method, path, body)
    except ApiError as e:
        if TWO_FACTOR_NEEDED not in e.codes:
            raise
    auto_started = False
    try:
        api("PUT", "generic/rights", {"twofactor_auth_start": "1"})
    except ApiError:
        # FRITZ!OS 8.50 am Ist (06.12.2026): Der abgelehnte Aufruf hat die Bestätigung schon SELBST gestartet
        # (Box blinkt); ein zweiter Start antwortet HTTP 400 "two-factor authentication busy". Der Status ist
        # dann in generic/rights nicht sichtbar → warten und die Anfrage danach wiederholen.
        auto_started = True
    end, seen_pending = now() + wait_s, False
    while now() < end:
        sleep(poll_s)
        r = api("GET", "generic/rights") or {}
        if r.get("twofactor_auth_start_error") in ("91", "92"):
            raise TwoFactorError("Die Box hat die Bestätigung abgelehnt (gesperrt oder belegt). Später erneut.")
        if r.get("twofactor_auth_state"):
            seen_pending = True
            continue
        if seen_pending or (auto_started and r.get("twofactor_auth_active") == "1"):   # erst gesehen „wartet“, jetzt nicht mehr → bestätigt (oder abgebrochen)
            try:
                return api(method, path, body)
            except ApiError as e:
                if TWO_FACTOR_NEEDED in e.codes:
                    raise TwoFactorError("Bestätigung wurde abgebrochen oder nicht angenommen — nichts geändert.") from None
                raise
    if auto_started:   # Taste innerhalb der Wartezeit gedrückt? Dann geht die Anfrage jetzt durch.
        try:
            return api(method, path, body)
        except ApiError as e:
            if TWO_FACTOR_NEEDED not in e.codes:
                raise
    try:
        api("PUT", "generic/rights", {"twofactor_auth_cancel": "1"})
    except BoxError:
        pass
    raise TwoFactorError(f"Keine Bestätigung an der Box innerhalb von {int(wait_s)} s — nichts geändert.")


def write_secret(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)


def save_client_config(download_dir: Path | None, name: str, conf: str) -> tuple[Path, Path | None]:
    """Client-Konfiguration als .conf (0600) und QR-PNG (0600) in FRITZ_DOWNLOAD_DIR/wireguard/."""
    if download_dir is None:
        raise BoxError("FRITZ_DOWNLOAD_DIR ist nicht gesetzt — ohne Zielordner wird keine Konfiguration erzeugt.")
    if "PrivateKey" not in conf:
        raise BoxError("Die Box lieferte keine vollständige Client-Konfiguration.")
    d = download_dir / "wireguard"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    stem = re.sub(r"[^0-9A-Za-z-]+", "-", name).strip("-") or "geraet"
    conf_path = d / f"{stem}.conf"
    write_secret(conf_path, conf.encode())
    qr_path = None
    try:
        import segno
        qr_path = d / f"{stem}-qr.png"
        import io
        buf = io.BytesIO()
        segno.make(conf, error="m").save(buf, kind="png", scale=6, border=2)
        write_secret(qr_path, buf.getvalue())
    except ImportError:
        qr_path = None
    return conf_path, qr_path


def create(api: Callable, download_dir: Path | None, name: str, *, sleep: Callable = time.sleep,
           now: Callable = time.monotonic, wait_s: float = 90.0, setup_tries: int = 10) -> str:
    if not NAME_RE.match(name):
        raise BoxError("Name: 1–32 Zeichen, Buchstaben, Ziffern, Leerzeichen, Punkt, Binde- und Unterstrich.")
    if find_by_name(api, name):
        raise BoxError(f"Es gibt schon eine WireGuard-Verbindung „{name}“.")
    if download_dir is None:
        raise BoxError("FRITZ_DOWNLOAD_DIR ist nicht gesetzt — die Client-Konfiguration hätte kein Ziel.")
    res = with_two_factor(api, "POST", "generic/vpn/connection", dict(NEW_DEVICE_BODY, name=name),
                          sleep=sleep, now=now, wait_s=wait_s)
    uid = next((u.get("newUid") for u in (res or {}).get("newUids", []) if u.get("newUid")), None)
    if not uid:
        raise BoxError("Die Box hat keine neue Verbindung gemeldet.")
    conf = ""
    for _ in range(setup_tries):   # die Box erzeugt die Schlüssel asynchron (Oberfläche: 10 × 2,5 s)
        c = next((c for c in connections(api) if c.get("UID") == uid), None)
        conf = (c or {}).get("wg_slave_config", "")
        if c and c.get("wg_error_params"):
            raise BoxError(f"Die Box meldet einen Einrichtungsfehler für „{name}“ (UID {uid}).")
        if conf:
            break
        sleep(2.5)
    if not conf:
        raise BoxError(f"Verbindung „{name}“ angelegt (UID {uid}), aber keine Client-Konfiguration erhalten. "
                       "In der Oberfläche prüfen oder wieder löschen.")
    conf_path, qr_path = save_client_config(download_dir, name, conf)
    qr = f", QR-Code: {qr_path}" if qr_path else " (QR-Code: segno fehlt)"
    return (f"WireGuard-Verbindung „{name}“ angelegt (UID {uid}). Client-Konfiguration (geheim, 0600): "
            f"{conf_path}{qr}. In der WireGuard-App: Tunnel hinzufügen → QR-Code scannen.")


def delete(api: Callable, name: str, *, sleep: Callable = time.sleep, now: Callable = time.monotonic,
           wait_s: float = 90.0) -> str:
    c = find_by_name(api, name)
    if not c:
        raise BoxError(f"Keine WireGuard-Verbindung „{name}“.")
    with_two_factor(api, "DELETE", f"generic/vpn/connection/{c['UID']}", sleep=sleep, now=now, wait_s=wait_s)
    if find_by_name(api, name):
        raise BoxError(f"„{name}“ ist nach dem Löschen noch da.")
    return f"WireGuard-Verbindung „{name}“ gelöscht."

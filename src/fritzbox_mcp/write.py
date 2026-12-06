"""Schreiben in zwei Schritten: planen (Token) → ausführen. Plus Aktionstabelle (Task 10)."""
from __future__ import annotations

import json
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable
from xml.sax.saxutils import escape

from fritzconnection.lib.fritzwlan import FritzGuestWLAN, FritzWLAN

from .box import BoxArgumentError, BoxError
from .format import _txt
from . import wireguard as wg


class PlanError(Exception):
    pass


@dataclass
class _Plan:
    action: str
    params_key: str
    expires: float
    identity: str = ""


class PlanStore:
    def __init__(self, ttl: float = 300.0, now: Callable[[], float] = time.time):
        self.ttl, self.now, self._plans = ttl, now, {}
        self._lock = threading.Lock()   # FastMCP führt synchrone Tools im Threadpool aus

    @staticmethod
    def _key(params: dict) -> str:
        return json.dumps(params, sort_keys=True, ensure_ascii=False)

    def issue(self, action: str, params: dict, identity: str = "") -> str:
        with self._lock:
            t = self.now()
            self._plans = {k: p for k, p in self._plans.items() if p.expires >= t}
            token = secrets.token_hex(6)
            self._plans[token] = _Plan(action, self._key(params), t + self.ttl, identity)
            return token

    def redeem(self, token: str, action: str, params: dict,
               identity: Callable[[], str] | None = None) -> None:
        """Token einmalig einlösen. `identity` wird erst NACH den Token-Prüfungen aufgerufen
        und muss zur Identität des Plans passen (Ziel darf sich nicht geändert haben)."""
        with self._lock:
            plan = self._plans.pop(token, None)
        if plan is None:
            raise PlanError("Freigabe-Token ungültig oder schon benutzt. Erst neu planen.")
        if self.now() > plan.expires:
            raise PlanError("Freigabe-Token abgelaufen (5 min). Erst neu planen.")
        if plan.action != action or plan.params_key != self._key(params):
            raise PlanError("Token passt nicht zu dieser Aktion/diesen Parametern. Erst neu planen.")
        if identity is not None and identity() != plan.identity:
            raise PlanError("Ziel hat sich seit dem Plan geändert — neu planen.")


TIER_ICON = {"gruen": "🟢 harmlos", "gelb": "🟡 spürbar", "rot": "🔴 kritisch"}
WLAN_SERVICE = {"2,4": 1, "5": 2}


@dataclass
class Action:
    tier: str
    folge: str
    umkehrbar: str
    read: Callable     # (box, **p) -> echter Ist-Zustand aus der Box
    apply: Callable    # (box, **p) -> Antwort der Box
    nachher: Callable  # (**p) -> Text des Soll-Zustands für den Plan
    identity: Callable | None = None      # (box, **p) -> str; PlanError, wenn das Ziel nicht existiert
    check: Callable | None = None         # (box, **p) -> None; PlanError bei verbotenem Ziel
    after: Callable | None = None         # (box, apply_result, **p) -> Ist-Zustand statt read
    folge_extra: Callable | None = None   # (**p) -> Zusatzwarnung abhängig von den Parametern


def plan_text(a: Action, vorher: str, nachher: str, token: str, p: dict | None = None) -> str:
    folge = a.folge
    extra = a.folge_extra(**p) if (a.folge_extra and p is not None) else ""
    if extra:
        folge = f"{folge} {extra}"
    head = ""
    if a.tier == "rot":
        head = (f"⛔ KRITISCHE AKTION — {folge}\n"
                f"Umkehrbar: {a.umkehrbar}. Nur ausführen, wenn der Mensch das ausdrücklich will.\n\n")
    return (f"{head}Stufe: {TIER_ICON[a.tier]}\nFolge: {folge}\n"
            f"Vorher: {vorher}\nNachher: {nachher}\n"
            f"Freigabe-Token: {token} (5 min gültig, einmalig). Ausführen nur nach Zustimmung des Menschen.")


def local_ips(address: str) -> set[str]:
    """IPv4-Adressen dieses Rechners (Hostname + Quell-IP Richtung Box). Fehler werden verschluckt."""
    ips: set[str] = set()
    try:
        ips.update(r[4][0] for r in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((address, 49000))   # UDP: sendet nichts, wählt nur die Route
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return ips


# --- Zielauflösung (alles echte Box-Abfragen) ---

def _host_by_mac(box, mac: str) -> dict:
    try:
        r = box.action("Hosts1", "GetSpecificHostEntry", NewMACAddress=mac)
    except BoxArgumentError:
        r = None
    if not r:
        raise PlanError(f"MAC {mac} unbekannt in der Box.")
    return r


def _host_by_ip(box, ip: str) -> dict:
    try:
        r = box.action("Hosts1", "X_AVM-DE_GetSpecificHostEntryByIP", NewIPAddress=ip)
    except BoxArgumentError:
        r = None
    if not r:
        raise PlanError(f"IP {ip} unbekannt in der Box.")
    return r


def _find_msg(box, ab: int, nachricht: int) -> dict | None:
    return next((m for m in box.tam_messages(ab) if m.get("Index") == str(nachricht)), None)


def _msg_text(m: dict) -> str:
    return f"{m.get('Date')} · {_txt(m.get('Name') or m.get('Number') or 'unbekannt')} · Dauer {m.get('Duration')}"


def _msg_identity(box, ab: int, nachricht: int) -> str:
    m = _find_msg(box, ab, nachricht)
    if m is None:
        raise PlanError(f"Nachricht #{nachricht} gibt es auf AB {ab} nicht.")
    return f"{m.get('Date')}|{m.get('Number')}|{m.get('Duration')}"


def _msg_read(box, ab, nachricht, **_) -> str:
    m = _find_msg(box, ab, nachricht)
    return f"Nachricht #{nachricht} nicht vorhanden" if m is None else f"Nachricht #{nachricht} vorhanden ({_msg_text(m)})"


def _gehoert_read(box, ab, nachricht, **_) -> str:
    m = _find_msg(box, ab, nachricht)
    if m is None:
        return f"Nachricht #{nachricht} nicht vorhanden"
    return f"Nachricht #{nachricht} ({_msg_text(m)}) ist {'neu' if m.get('New') == '1' else 'gehört'}"


def _wol_read(box, mac) -> str:
    h = _host_by_mac(box, mac)
    return f"Gerät {_txt(h.get('NewHostName') or mac)} ({h.get('NewIPAddress') or 'keine IP'}) ist {'aktiv' if h.get('NewActive') else 'inaktiv'}"


def _sperre_read(box, ip, sperren) -> str:
    h = _host_by_ip(box, ip)
    dis = box.action("X_AVM-DE_HostFilter1", "GetWANAccessByIP", NewIPv4Address=ip).get("NewDisallow")
    return f"{_txt(h.get('NewHostName') or '?')} ({ip}): Internet {'gesperrt' if dis else 'frei'}"


def _sperre_check(box, ip, sperren) -> None:
    if sperren and ip in local_ips(box.config.address):
        raise PlanError("Das ist die IP dieses Rechners — Sperre würde den Server selbst vom Internet trennen.")


def _sperre_identity(box, ip, sperren) -> str:
    return _host_by_ip(box, ip).get("NewMACAddress") or ""


def _neustart_read(box) -> str:
    up = box.action("DeviceInfo1", "GetInfo").get("NewUpTime")
    return f"Box läuft seit {int(up) // 60} min" if up is not None else "Laufzeit nicht gemeldet"


def _verbinden_read(box) -> str:
    try:
        r = box.action("WANIPConn1", "GetStatusInfo")
    except BoxError as e:
        try:
            r = box.action("WANPPPConnection1", "GetStatusInfo")   # DSL-Boxen ohne WANIPConn
        except BoxError:
            raise e from None
    up = r.get("NewUptime")
    return f"Internet {r.get('NewConnectionStatus')}" + (f", seit {int(up)} s" if up is not None else "")


def _pb_after(box, res, telefonbuch, name, nummer) -> str:
    uid = (res or {}).get("NewPhonebookEntryUniqueID")
    return "angelegt (die Box meldet keine UID)" if uid in (None, "") else f"angelegt mit UID {uid}"


def _tam_flag(box, index: int):
    return box.action("X_AVM-DE_TAM1", "GetInfo", NewIndex=index)


def _deflection_state(box, did: int) -> str:
    xml = box.action("X_AVM-DE_OnTel1", "GetDeflections")["NewDeflectionList"]
    for item in re.findall(r"<Item>(.*?)</Item>", xml, re.S):
        if f"<DeflectionId>{did}</DeflectionId>" in item:
            def tag(name):
                m = re.search(rf"<{name}>(.*?)</{name}>", item, re.S)
                return m.group(1) if m else ""
            quelle = f" ({tag('Type')} {tag('Number')})" if tag("Number") else ""
            ziel = tag("DeflectionToNumber") or "?"
            return f"Umleitung {did}{quelle}: {'an' if tag('Enable') == '1' else 'aus'} → {ziel}"
    return f"Umleitung {did} nicht gefunden"


def _wg_read(box, name: str) -> str:
    c = wg.find_by_name(box.api, name)
    return wg.describe(c) if c else f"keine WireGuard-Verbindung „{name}“"


def _wg_check_new(box, name: str) -> None:
    if not wg.NAME_RE.match(name):
        raise PlanError("Name: 1–32 Zeichen, Buchstaben, Ziffern, Leerzeichen, Punkt, Binde- und Unterstrich.")
    if box.config.download_dir is None:
        raise PlanError("FRITZ_DOWNLOAD_DIR ist nicht gesetzt — die Client-Konfiguration hätte kein Ziel.")
    if wg.find_by_name(box.api, name):
        raise PlanError(f"Es gibt schon eine WireGuard-Verbindung „{name}“.")


def _wg_identity(box, name: str) -> str:
    c = wg.find_by_name(box.api, name)
    if not c:
        raise PlanError(f"Keine WireGuard-Verbindung „{name}“.")
    return c["UID"]


def _phonebook_xml(name: str, nummer: str) -> str:
    return (f"<?xml version=\"1.0\" encoding=\"utf-8\"?><contact><category>0</category>"
            f"<person><realName>{escape(name)}</realName></person>"
            f"<telephony><number type=\"home\" prio=\"1\" id=\"0\">{escape(nummer)}</number></telephony></contact>")


ACTIONS: dict[str, Action] = {
    # 🟢
    "wake_on_lan": Action(
        "gruen", "Das Gerät wird per Netzwerk eingeschaltet.", "ja (Gerät wieder ausschalten)",
        read=_wol_read,
        apply=lambda box, mac: box.action("Hosts1", "X_AVM-DE_WakeOnLANByMACAddress", NewMACAddress=mac),
        nachher=lambda mac: f"Weckpaket an {mac} gesendet",
        identity=lambda box, mac: (_host_by_mac(box, mac), mac)[1]),
    "gast_wlan": Action(
        "gruen", "Gäste-WLAN wird ein- bzw. ausgeschaltet; verbundene Gäste fliegen beim Ausschalten raus.", "ja",
        read=lambda box, an: f"Gast-WLAN {'an' if box.lib(FritzGuestWLAN).is_enabled else 'aus'}",
        apply=lambda box, an: box.lib(FritzGuestWLAN).enable() if an else box.lib(FritzGuestWLAN).disable(),
        nachher=lambda an: f"Gast-WLAN {'an' if an else 'aus'}"),
    "ab_nachricht_gehoert": Action(
        "gruen", "Die Nachricht wird als gehört/ungehört markiert (Anzeige am Telefon ändert sich).", "ja",
        read=_gehoert_read,
        apply=lambda box, ab, nachricht, gehoert: box.action("X_AVM-DE_TAM1", "MarkMessage", NewIndex=ab,
                                                             NewMessageIndex=nachricht, NewMarkedAsRead=int(gehoert)),
        nachher=lambda ab, nachricht, gehoert: f"Nachricht #{nachricht} {'gehört' if gehoert else 'ungehört'}",
        identity=lambda box, ab, nachricht, gehoert: _msg_identity(box, ab, nachricht)),
    # 🟡
    "wlan_kanal": Action(
        "gelb", "Alle WLAN-Geräte dieses Bands trennen sich kurz und verbinden neu; Mesh-Repeater folgen dem Kanal.", "ja (alten Kanal wieder setzen)",
        read=lambda box, band, kanal: f"{band} GHz Kanal {box.lib(FritzWLAN, service=WLAN_SERVICE[band]).channel}",
        apply=lambda box, band, kanal: box.lib(FritzWLAN, service=WLAN_SERVICE[band]).set_channel(kanal),
        nachher=lambda band, kanal: f"{band} GHz Kanal {kanal}"),
    "wlan_funk_an": Action(
        "gelb", "Das Funkband wird eingeschaltet; Geräte dieses Bands können sich wieder verbinden.", "ja",
        read=lambda box, band: f"{band} GHz {'an' if box.lib(FritzWLAN, service=WLAN_SERVICE[band]).is_enabled else 'aus'}",
        apply=lambda box, band: box.lib(FritzWLAN, service=WLAN_SERVICE[band]).enable(),
        nachher=lambda band: f"{band} GHz an"),
    "anrufbeantworter": Action(
        "gelb", "Der Anrufbeantworter nimmt Anrufe an bzw. nicht mehr an.", "ja",
        read=lambda box, ab, an: f"AB {ab} {'an' if _tam_flag(box, ab).get('NewEnable') else 'aus'}",
        apply=lambda box, ab, an: box.action("X_AVM-DE_TAM1", "SetEnable", NewIndex=ab, NewEnable=int(an)),
        nachher=lambda ab, an: f"AB {ab} {'an' if an else 'aus'}"),
    "rufumleitung": Action(
        "gelb", "Anrufe werden umgeleitet bzw. nicht mehr umgeleitet.", "ja",
        read=lambda box, umleitung, an: _deflection_state(box, umleitung),
        apply=lambda box, umleitung, an: box.action("X_AVM-DE_OnTel1", "SetDeflectionEnable",
                                                    NewDeflectionId=umleitung, NewEnable=int(an)),
        nachher=lambda umleitung, an: f"Umleitung {umleitung}: {'an' if an else 'aus'}"),
    "internet_sperre": Action(
        "gelb", "Das Gerät verliert bzw. erhält den Internetzugang (LAN bleibt).", "ja",
        read=_sperre_read,
        apply=lambda box, ip, sperren: box.action("X_AVM-DE_HostFilter1", "DisallowWANAccessByIP",
                                                  NewIPv4Address=ip, NewDisallow=int(sperren)),
        nachher=lambda ip, sperren: f"{ip} Internet {'gesperrt' if sperren else 'frei'}",
        identity=_sperre_identity, check=_sperre_check),
    "telefonbuch_eintrag": Action(
        "gelb", "Ein NEUER Telefonbuch-Eintrag wird angelegt (Name/Nummer am Telefon). Bestehende Einträge werden nie überschrieben.",
        "nein (Eintrag danach am Telefon/in der Box löschen)",
        read=lambda box, telefonbuch, name, nummer: "neuer Eintrag",
        apply=lambda box, telefonbuch, name, nummer: box.action(
            "X_AVM-DE_OnTel1", "SetPhonebookEntryUID", NewPhonebookID=telefonbuch,
            NewPhonebookEntryData=_phonebook_xml(name, nummer)),
        nachher=lambda telefonbuch, name, nummer: f"neuer Eintrag {name}: {nummer}",
        after=_pb_after),
    "wireguard_anlegen": Action(
        "gelb", "Eine neue WireGuard-Verbindung (Einzelgerät) wird angelegt: Wer die erzeugte Konfiguration hat, "
                "kommt von außen ins Heimnetz. Die Konfiguration (geheim) landet nur als Datei (0600) in "
                "FRITZ_DOWNLOAD_DIR/wireguard/, nie im Chat."
                " ⚠️ Die Box verlangt dafür eine Bestätigung: Nach dem Ausführen innerhalb von 90 s eine Taste an der FRITZ!Box drücken (oder den angesagten Code am Telefon wählen). Ohne Bestätigung ändert sich nichts.",
        "ja (Verbindung wieder löschen)",
        read=lambda box, name: _wg_read(box, name),
        apply=lambda box, name: wg.create(box.api, box.config.download_dir, name),
        nachher=lambda name: f"neue WireGuard-Verbindung „{name}“ + Konfigurationsdatei und QR-Code",
        check=lambda box, name: _wg_check_new(box, name),
        after=lambda box, res, name: res),
    # 🔴
    "wireguard_loeschen": Action(
        "rot", "Die WireGuard-Verbindung wird gelöscht; ein Gerät, das sie gerade nutzt, verliert sofort den "
               "Zugang ins Heimnetz. Ist das der Weg, über den dieser Server gerade läuft, trennt er sich selbst."
               " ⚠️ Die Box verlangt dafür eine Bestätigung: Nach dem Ausführen innerhalb von 90 s eine Taste an der FRITZ!Box drücken (oder den angesagten Code am Telefon wählen). Ohne Bestätigung ändert sich nichts.",
        "nein (neu anlegen gibt neue Schlüssel; Gerät muss neu eingerichtet werden)",
        read=lambda box, name: _wg_read(box, name),
        apply=lambda box, name: wg.delete(box.api, name),
        nachher=lambda name: f"WireGuard-Verbindung „{name}“ gelöscht",
        identity=lambda box, name: _wg_identity(box, name),
        after=lambda box, res, name: res),
    "wlan_funk_aus": Action(
        "rot", "Das Funkband wird ausgeschaltet; alle Geräte dieses Bands verlieren die Verbindung. "
               "Läuft dieser Server über WLAN in diesem Band, trennt er sich damit selbst; "
               "zurück dann nur an der Box oder per LAN.", "ja (aber nur an der Box oder per LAN, wenn der Server selbst betroffen ist)",
        read=lambda box, band: f"{band} GHz {'an' if box.lib(FritzWLAN, service=WLAN_SERVICE[band]).is_enabled else 'aus'}",
        apply=lambda box, band: box.lib(FritzWLAN, service=WLAN_SERVICE[band]).disable(),
        nachher=lambda band: f"{band} GHz aus"),
    "neustart": Action(
        "rot", "Die FRITZ!Box startet neu: Internet, WLAN, Telefonie und Smart-Home-Geräte sind ca. 2–4 min weg, laufende Telefonate brechen ab.",
        "nein (läuft durch, sobald ausgelöst)",
        read=_neustart_read,
        apply=lambda box: box.action("DeviceConfig1", "Reboot"),
        nachher=lambda: "Box startet neu"),
    "neu_verbinden": Action(
        "rot", "Die Internetverbindung wird getrennt und neu aufgebaut: neue öffentliche IP, laufende Verbindungen, VPNs und Telefonate brechen ab.",
        "nein (neue IP bleibt)",
        read=lambda box: _verbinden_read(box),
        apply=lambda box: box.action("WANIPConn1", "ForceTermination"),
        nachher=lambda: "Internet neu verbunden"),
    "ab_nachricht_loeschen": Action(
        "rot", "Die Anrufbeantworter-Nachricht wird gelöscht.", "nein — gelöscht ist gelöscht",
        read=_msg_read,
        apply=lambda box, ab, nachricht: box.action("X_AVM-DE_TAM1", "DeleteMessage", NewIndex=ab, NewMessageIndex=nachricht),
        nachher=lambda ab, nachricht: f"Nachricht #{nachricht} gelöscht",
        identity=lambda box, ab, nachricht: _msg_identity(box, ab, nachricht)),
}

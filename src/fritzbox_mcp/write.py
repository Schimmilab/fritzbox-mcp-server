"""Schreiben in zwei Schritten: planen (Token) → ausführen. Plus Aktionstabelle (Task 10)."""
from __future__ import annotations

import json
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable
from xml.sax.saxutils import escape

from fritzconnection.lib.fritzwlan import FritzGuestWLAN, FritzWLAN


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
    read: Callable
    apply: Callable
    nachher: Callable  # (**p) -> Text des Soll-Zustands für den Plan


def plan_text(a: Action, vorher: str, nachher: str, token: str) -> str:
    head = ""
    if a.tier == "rot":
        head = (f"⛔ KRITISCHE AKTION — {a.folge}\n"
                f"Umkehrbar: {a.umkehrbar}. Nur ausführen, wenn der Mensch das ausdrücklich will.\n\n")
    return (f"{head}Stufe: {TIER_ICON[a.tier]}\nFolge: {a.folge}\n"
            f"Vorher: {vorher}\nNachher: {nachher}\n"
            f"Freigabe-Token: {token} (5 min gültig, einmalig). Ausführen nur nach Zustimmung des Menschen.")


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


def _phonebook_xml(uid: int | None, name: str, nummer: str) -> str:
    uid_tag = f"<uniqueid>{int(uid)}</uniqueid>" if uid else ""
    return (f"<?xml version=\"1.0\" encoding=\"utf-8\"?><contact><category>0</category>"
            f"<person><realName>{escape(name)}</realName></person>{uid_tag}"
            f"<telephony><number type=\"home\" prio=\"1\" id=\"0\">{escape(nummer)}</number></telephony></contact>")


ACTIONS: dict[str, Action] = {
    # 🟢
    "wake_on_lan": Action(
        "gruen", "Das Gerät wird per Netzwerk eingeschaltet.", "ja (Gerät wieder ausschalten)",
        read=lambda box, mac: f"Gerät {mac}",
        apply=lambda box, mac: box.action("Hosts1", "X_AVM-DE_WakeOnLANByMACAddress", NewMACAddress=mac),
        nachher=lambda mac: f"Weckpaket an {mac} gesendet"),
    "gast_wlan": Action(
        "gruen", "Gäste-WLAN wird ein- bzw. ausgeschaltet; verbundene Gäste fliegen beim Ausschalten raus.", "ja",
        read=lambda box, an: f"Gast-WLAN {'an' if box.lib(FritzGuestWLAN).is_enabled else 'aus'}",
        apply=lambda box, an: box.lib(FritzGuestWLAN).enable() if an else box.lib(FritzGuestWLAN).disable(),
        nachher=lambda an: f"Gast-WLAN {'an' if an else 'aus'}"),
    "ab_nachricht_gehoert": Action(
        "gruen", "Die Nachricht wird als gehört/ungehört markiert (Anzeige am Telefon ändert sich).", "ja",
        read=lambda box, ab, nachricht, gehoert: f"Nachricht #{nachricht} auf AB {ab}",
        apply=lambda box, ab, nachricht, gehoert: box.action("X_AVM-DE_TAM1", "MarkMessage", NewIndex=ab,
                                                             NewMessageIndex=nachricht, NewMarkedAsRead=int(gehoert)),
        nachher=lambda ab, nachricht, gehoert: f"Nachricht #{nachricht} {'gehört' if gehoert else 'ungehört'}"),
    # 🟡
    "wlan_kanal": Action(
        "gelb", "Alle WLAN-Geräte dieses Bands trennen sich kurz und verbinden neu; Mesh-Repeater folgen dem Kanal.", "ja (alten Kanal wieder setzen)",
        read=lambda box, band, kanal: f"{band} GHz Kanal {box.lib(FritzWLAN, service=WLAN_SERVICE[band]).channel}",
        apply=lambda box, band, kanal: box.lib(FritzWLAN, service=WLAN_SERVICE[band]).set_channel(kanal),
        nachher=lambda band, kanal: f"{band} GHz Kanal {kanal}"),
    "wlan_funk": Action(
        "gelb", "Das Funkband wird ein-/ausgeschaltet; beim Ausschalten verlieren alle Geräte dieses Bands die Verbindung.", "ja",
        read=lambda box, band, an: f"{band} GHz {'an' if box.lib(FritzWLAN, service=WLAN_SERVICE[band]).is_enabled else 'aus'}",
        apply=lambda box, band, an: (box.lib(FritzWLAN, service=WLAN_SERVICE[band]).enable() if an
                                     else box.lib(FritzWLAN, service=WLAN_SERVICE[band]).disable()),
        nachher=lambda band, an: f"{band} GHz {'an' if an else 'aus'}"),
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
        read=lambda box, ip, sperren: f"{ip} Internet {'gesperrt' if box.action('X_AVM-DE_HostFilter1', 'GetWANAccessByIP', NewIPv4Address=ip).get('NewDisallow') else 'frei'}",
        apply=lambda box, ip, sperren: box.action("X_AVM-DE_HostFilter1", "DisallowWANAccessByIP",
                                                  NewIPv4Address=ip, NewDisallow=int(sperren)),
        nachher=lambda ip, sperren: f"{ip} Internet {'gesperrt' if sperren else 'frei'}"),
    "telefonbuch_eintrag": Action(
        "gelb", "Ein Telefonbuch-Eintrag wird angelegt oder überschrieben (Name/Nummer am Telefon).", "teilweise (alter Eintrag steht im Plan)",
        read=lambda box, telefonbuch, uid, name, nummer: (
            "neuer Eintrag" if not uid else
            box.action("X_AVM-DE_OnTel1", "GetPhonebookEntryUID", NewPhonebookID=telefonbuch,
                       NewPhonebookEntryUniqueID=uid).get("NewPhonebookEntryData", "")[:300]),
        apply=lambda box, telefonbuch, uid, name, nummer: box.action(
            "X_AVM-DE_OnTel1", "SetPhonebookEntryUID", NewPhonebookID=telefonbuch,
            NewPhonebookEntryData=_phonebook_xml(uid, name, nummer)),
        nachher=lambda telefonbuch, uid, name, nummer: f"{name}: {nummer}"),
    # 🔴
    "neustart": Action(
        "rot", "Die FRITZ!Box startet neu: Internet, WLAN, Telefonie und Smart-Home-Geräte sind ca. 2–4 min weg, laufende Telefonate brechen ab.",
        "nein (läuft durch, sobald ausgelöst)",
        read=lambda box: f"{box.fc.modelname} läuft",
        apply=lambda box: box.fc.reboot(),
        nachher=lambda: "Box startet neu"),
    "neu_verbinden": Action(
        "rot", "Die Internetverbindung wird getrennt und neu aufgebaut: neue öffentliche IP, laufende Verbindungen, VPNs und Telefonate brechen ab.",
        "nein (neue IP bleibt)",
        read=lambda box: "Internet verbunden",
        apply=lambda box: box.fc.reconnect(),
        nachher=lambda: "Internet neu verbunden"),
    "ab_nachricht_loeschen": Action(
        "rot", "Die Anrufbeantworter-Nachricht wird gelöscht.", "nein — gelöscht ist gelöscht",
        read=lambda box, ab, nachricht: f"Nachricht #{nachricht} auf AB {ab} vorhanden",
        apply=lambda box, ab, nachricht: box.action("X_AVM-DE_TAM1", "DeleteMessage", NewIndex=ab, NewMessageIndex=nachricht),
        nachher=lambda ab, nachricht: f"Nachricht #{nachricht} gelöscht"),
}

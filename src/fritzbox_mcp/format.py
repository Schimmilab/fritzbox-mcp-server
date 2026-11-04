# src/fritzbox_mcp/format.py
"""Rohdaten der Box → verständliche deutsche Texte. Reine Funktionen, keine Box-Zugriffe."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _txt(s, maxlen: int = 64) -> str:
    """Freitext aus der Box (Namen, SSIDs, Protokoll) ist Daten: einzeilig, ohne Steuerzeichen und
    ohne führende Markdown-Marker (#, >), gekürzt. Das Modell liest jede Ausgabe."""
    s = re.sub(r"\s+", " ", _CTRL.sub(" ", str(s))).strip().lstrip("#> ").strip()
    return s if len(s) <= maxlen else s[:maxlen - 1] + "…"


BAND = {"2G": "2,4 GHz", "5G": "5 GHz", "6G": "6 GHz"}


def _band(iface: dict) -> str:
    """Band einer Mesh-Schnittstelle. Echte Namen heißen z. B. `AP:2G:0`; sind sie
    pseudonymisiert oder fehlen sie, entscheidet die Frequenz des Kanals."""
    m = re.search(r":(\dG):", iface.get("name") or "")
    if m:
        return BAND.get(m.group(1), "?")
    freq = (iface.get("current_channel_info") or {}).get("primary_freq")
    if not freq:
        return "?"
    mhz = freq / 1000
    return "2,4 GHz" if mhz < 3000 else "5 GHz" if mhz < 5925 else "6 GHz"


def _mbit(kbit) -> str:
    return "—" if not kbit else f"{kbit / 1000:.0f} Mbit/s"


def _width(info: dict) -> str:
    w = info.get("channel_width")
    if w in (None, ""):
        return "Breite ?"
    s = str(w)
    return s if "MHz" in s else f"{s} MHz"


def _ips(node) -> list[str]:
    return [a.get("value", "").split("/")[0] for a in (node.get("ip_addresses") or []) if a.get("value")]


def _links(node):
    for i in node.get("node_interfaces") or []:
        for l in i.get("node_links") or []:
            if l.get("state") == "CONNECTED":
                yield i, l


def _other(node, link) -> str:
    return link["node_2_uid"] if link["node_1_uid"] == node["uid"] else link["node_1_uid"]


def _is_uplink(iface: dict) -> bool:
    """is_upstream allein reicht nicht: der FRITZ!Repeater 3000 AX meldet seine Uplinks als
    „UPLINK:5G:1“ mit is_upstream=False (am Ist 04.11.2026)."""
    return bool(iface.get("is_upstream")) or (iface.get("name") or "").startswith("UPLINK")


def mesh_overview(mesh: dict) -> str:
    nodes = {n["uid"]: n for n in mesh.get("nodes", [])}
    aps = [n for n in nodes.values() if n.get("mesh_role") in ("master", "slave")]
    aps.sort(key=lambda n: (n.get("mesh_role") != "master", n.get("device_name") or ""))
    lines = []
    for ap in aps:
        role = "Mesh-Master" if ap["mesh_role"] == "master" else "Repeater"
        clients = sum(1 for _, l in _links(ap)
                      if nodes.get(_other(ap, l), {}).get("mesh_role") == "unknown")
        lines.append(f"## {_txt(ap.get('device_name'))} ({role}, {clients} Clients)")
        for i in ap.get("node_interfaces") or []:
            if i.get("type") == "WLAN" and i.get("opmode") in ("AP", "AP_GUEST"):
                width = _width(i.get("current_channel_info") or {})
                gast = " Gast" if i["opmode"] == "AP_GUEST" else ""
                lines.append(f"- Funk{gast} {_band(i)}: Kanal {i.get('current_channel')}, {width}, "
                             f"Auslastung {i.get('channel_utilization', '?')} %")
        for i, l in _links(ap):
            if _is_uplink(i):
                up = _txt(nodes.get(_other(ap, l), {}).get("device_name", "?"))
                lines.append(f"- Uplink {_band(i)} → {up}: rx {_mbit(l.get('cur_data_rate_rx'))}, "
                             f"tx {_mbit(l.get('cur_data_rate_tx'))}")
    return "\n".join(lines) or "Keine Mesh-Knoten gefunden."


def device(mesh: dict, hosts: list[dict], query: str) -> str:
    q = query.strip().lower()
    nodes = {n["uid"]: n for n in mesh.get("nodes", [])}
    hits = [n for n in nodes.values() if n.get("mesh_role") == "unknown" and (
        q in (n.get("device_name") or "").lower() or q in (n.get("device_mac_address") or "").lower()
        or q in _ips(n))]
    if not hits:
        h = [x for x in hosts if q in (x.get("name") or "").lower() or q == (x.get("ip") or "") or q == (x.get("mac") or "").lower()]
        if h:
            x = h[0]
            return (f"{_txt(x.get('name'))} · IP {x.get('ip')} · MAC {x.get('mac')} · "
                    f"{'aktiv' if x.get('status') else 'inaktiv'} · {x.get('interface_type') or 'LAN'} "
                    "(nicht in der Mesh-Liste, vermutlich LAN oder offline)")
        return f"Gerät „{query}“ nicht gefunden."
    out = []
    for n in hits[:5]:
        line = f"{_txt(n.get('device_name'))} · IP {', '.join(_ips(n)) or '—'} · MAC {n.get('device_mac_address')}"
        for i, l in _links(n):
            ap = _txt(nodes.get(_other(n, l), {}).get("device_name", "?"))
            rcpi = l.get("rx_rcpi")
            sig = f", Signal {rcpi} dBm" if rcpi is not None else ""
            band = _band(i)
            band = "" if band == "?" else f" {band}"
            line += (f"\n- AP {ap} ({i.get('type')}{band}{sig}), "
                     f"rx {_mbit(l.get('cur_data_rate_rx'))}, tx {_mbit(l.get('cur_data_rate_tx'))}")
        out.append(line)
    return "\n".join(out)


def wlan_status(wlans: list[dict]) -> str:
    names = {1: "2,4 GHz", 2: "5 GHz", 3: "Gast"}
    lines = []
    for w in wlans:
        band = "2,4 GHz" if str(w.get("NewX_AVM-DE_FrequencyBand")) == "2400" else "5 GHz"
        label = names.get(w["service"], f"WLAN {w['service']}")
        lines.append(
            f"- {label}: {'an' if w.get('enabled') else 'aus'} · SSID „{_txt(w.get('ssid'))}“ · {band} · "
            f"Kanal {w.get('NewChannel')} · Autokanal {'an' if w.get('NewX_AVM-DE_AutoChannelEnabled') else 'aus'} · "
            f"{w.get('hosts', '?')} Geräte · möglich: {w.get('NewPossibleChannels')}")
    return "\n".join(lines)


# --- Protokoll, DSL, Hosts, Anrufe, AB, Rechte ---

_LOGDATE = re.compile(r"^(\d{2})\.(\d{2})\.(\d{2}) (\d{2}):(\d{2}):(\d{2})")


def _logtime(line: str) -> datetime | None:
    m = _LOGDATE.match(line)
    if not m:
        return None
    d, mo, y, h, mi, s = map(int, m.groups())
    return datetime(2000 + y, mo, d, h, mi, s)


def log(lines: list[str], since: str | None = None, keyword: str | None = None, limit: int = 50) -> str:
    since_dt = datetime.fromisoformat(since) if since else None
    out = []
    for line in lines:
        if keyword and keyword.lower() not in line.lower():
            continue
        if since_dt:
            t = _logtime(line)
            if t is None or t < since_dt:
                continue
        out.append(_txt(line, 300))
        if len(out) >= limit:
            break
    return "\n".join(out) or "Keine passenden Protokollzeilen."


def dsl(d: dict) -> str:
    return (f"Status {d.get('NewStatus')} · Sync ↓ {d.get('NewDownstreamCurrRate')} / ↑ {d.get('NewUpstreamCurrRate')} kbit/s · "
            f"max ↓ {d.get('NewDownstreamMaxRate')} / ↑ {d.get('NewUpstreamMaxRate')} kbit/s\n"
            f"Marge ↓ {d.get('NewDownstreamNoiseMargin', 0) / 10:.1f} / ↑ {d.get('NewUpstreamNoiseMargin', 0) / 10:.1f} dB · "
            f"Dämpfung ↓ {d.get('NewDownstreamAttenuation', 0) / 10:.1f} / ↑ {d.get('NewUpstreamAttenuation', 0) / 10:.1f} dB · "
            f"CRC {d.get('NewCRCErrors', '?')} · FEC {d.get('NewFECErrors', '?')}")


def hosts(hs: list[dict], only_active: bool = False, name: str | None = None, limit: int = 100) -> str:
    rows = [h for h in hs if (not only_active or h.get("status"))
            and (not name or name.lower() in (h.get("name") or "").lower())]
    rows.sort(key=lambda h: (not h.get("status"), h.get("name") or ""))
    out = [f"{len(rows)} Geräte"] + [
        f"- {_txt(h.get('name'))} · {h.get('ip') or '—'} · {h.get('mac')} · {'aktiv' if h.get('status') else 'inaktiv'} · "
        f"{h.get('interface_type') or '—'}" for h in rows[:limit]]
    return "\n".join(out)


CALLTYPE = {"1": "eingehend", "2": "verpasst", "3": "ausgehend", "9": "eingehend aktiv",
            "10": "blockiert", "11": "ausgehend aktiv"}


def _calltype(c: dict) -> str:
    if (c.get("Device") or "").lower().startswith("anrufbeantworter") or c.get("Path"):
        return "AB"
    return CALLTYPE.get(str(c.get("Type")), f"Typ {c.get('Type')}")


def calls(cs: list[dict], kind: str | None = None, limit: int = 30) -> str:
    rows = [c for c in cs if not kind or _calltype(c) == kind]
    out = [f"{len(rows)} Anrufe" + (f" ({kind})" if kind else "")]
    for c in rows[:limit]:
        # Gegenstelle: ausgehend "Called", sonst "Caller". Fehlt sie (unterdrückte Rufnummer),
        # NIE auf die eigene Nummer ausweichen.
        if str(c.get("Type")) in ("3", "11"):
            nummer = c.get("Called") or "unbekannt"
        else:
            nummer = c.get("Caller") or "unterdrückt"
        out.append(f"- {c.get('Date')} · {_calltype(c)} · {_txt(c.get('Name') or nummer)} ({nummer}) · Dauer {c.get('Duration')}")
    return "\n".join(out)


def tam_messages(xml_text: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    return [{child.tag: (child.text or "") for child in m} for m in root.iter("Message")]


def tam(info: dict, xml_text: str) -> str:
    msgs = tam_messages(xml_text)
    head = (f"Anrufbeantworter „{_txt(info.get('NewName'))}“: {'an' if info.get('NewEnable') else 'aus'} · "
            f"Modus {info.get('NewMode')} · {len(msgs)} Nachrichten")
    rows = [f"- #{m.get('Index')} · {m.get('Date')} · {_txt(m.get('Name') or m.get('Number') or 'unbekannt')} · "
            f"Dauer {m.get('Duration')} · {'NEU' if m.get('New') == '1' else 'gehört'}" for m in msgs]
    return "\n".join([head] + rows)


def rights(model: str, os_version: str, rights_xml: str, write_enabled: bool) -> str:
    pairs = re.findall(r"<path>(.*?)</path>\s*<access>(.*?)</access>", rights_xml)
    out = [f"{model} · FRITZ!OS {os_version}", "Rechte des Benutzers:"] + [f"- {p}: {a}" for p, a in pairs]
    admin = any(p == "BoxAdmin" and a == "readwrite" for p, a in pairs)
    if admin and not write_enabled:
        out.append("Hinweis: Der Benutzer hat volle Schreibrechte, der Server läuft aber nur lesend. "
                   "Für reinen Lesebetrieb einen Benutzer mit weniger Rechten anlegen.")
    if write_enabled and not admin:
        out.append("Hinweis: FRITZ_WRITE ist an, dem Benutzer fehlt aber „FRITZ!Box Einstellungen“ (BoxAdmin readwrite).")
    return "\n".join(out)

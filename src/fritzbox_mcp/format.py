# src/fritzbox_mcp/format.py
"""Rohdaten der Box → verständliche deutsche Texte. Reine Funktionen, keine Box-Zugriffe."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime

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


def mesh_overview(mesh: dict) -> str:
    nodes = {n["uid"]: n for n in mesh.get("nodes", [])}
    aps = [n for n in nodes.values() if n.get("mesh_role") in ("master", "slave")]
    aps.sort(key=lambda n: (n.get("mesh_role") != "master", n.get("device_name") or ""))
    lines = []
    for ap in aps:
        role = "Mesh-Master" if ap["mesh_role"] == "master" else "Repeater"
        clients = sum(1 for _, l in _links(ap)
                      if nodes.get(_other(ap, l), {}).get("mesh_role") == "unknown")
        lines.append(f"## {ap.get('device_name')} ({role}, {clients} Clients)")
        for i in ap.get("node_interfaces") or []:
            if i.get("type") == "WLAN" and i.get("opmode") in ("AP", "AP_GUEST"):
                width = _width(i.get("current_channel_info") or {})
                gast = " Gast" if i["opmode"] == "AP_GUEST" else ""
                lines.append(f"- Funk{gast} {_band(i)}: Kanal {i.get('current_channel')}, {width}, "
                             f"Auslastung {i.get('channel_utilization', '?')} %")
        for i, l in _links(ap):
            if i.get("is_upstream"):
                up = nodes.get(_other(ap, l), {}).get("device_name", "?")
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
            return (f"{x.get('name')} · IP {x.get('ip')} · MAC {x.get('mac')} · "
                    f"{'aktiv' if x.get('status') else 'inaktiv'} · {x.get('interface_type') or 'LAN'} "
                    "(nicht in der Mesh-Liste, vermutlich LAN oder offline)")
        return f"Gerät „{query}“ nicht gefunden."
    out = []
    for n in hits[:5]:
        line = f"{n.get('device_name')} · IP {', '.join(_ips(n)) or '—'} · MAC {n.get('device_mac_address')}"
        for i, l in _links(n):
            ap = nodes.get(_other(n, l), {}).get("device_name", "?")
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
            f"- {label}: {'an' if w.get('enabled') else 'aus'} · SSID „{w.get('ssid')}“ · {band} · "
            f"Kanal {w.get('NewChannel')} · Autokanal {'an' if w.get('NewX_AVM-DE_AutoChannelEnabled') else 'aus'} · "
            f"{w.get('hosts', '?')} Geräte · möglich: {w.get('NewPossibleChannels')}")
    return "\n".join(lines)

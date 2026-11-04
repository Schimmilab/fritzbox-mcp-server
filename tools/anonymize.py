# tools/anonymize.py
"""Anonymisierung der aufgenommenen Box-Antworten. Rein funktional, KEIN Netzwerk.

Ersetzt: MAC-Adressen (alle Schreibweisen, inkl. Cisco-LLDP-Namen SEP<12 hex>), Rufnummern,
Gerätenamen/SSIDs/Hostnamen (auch im Freitext), Anbieter-LineID und Breitband-PoP,
öffentliche IPv4 (-> 203.0.113.x) und IPv6 (-> 2001:db8::, fd00:db8::, fe80::N; Präfixlänge bleibt),
Session-IDs und Zugangsdaten (über fritzbox_mcp.redact).

Private IPv4-Adressen (10/8, 172.16/12, 192.168/16, Link-Local, Loopback) bleiben unverändert,
damit die Filter-Tests an der echten Netzstruktur laufen. Öffentliche werden neu nummeriert.

MAC-Pseudonyme: HMAC-SHA256 mit einem Zufallsgeheimnis pro Lauf. Nicht rückrechenbar, nicht
zwischen Läufen vergleichbar. Ausgabe immer lokal administriert (02:xx:xx:xx:xx:xx).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets as _secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from fritzbox_mcp.redact import redact  # noqa: E402

_SECRET: bytes = _secrets.token_bytes(32)
_map: dict[str, str] = {}
_count: dict[str, int] = {}


def reset(secret: bytes | None = None) -> None:
    """Zustand leeren (für Tests); optional ein festes Geheimnis setzen."""
    global _SECRET
    _SECRET = secret if secret is not None else _secrets.token_bytes(32)
    _map.clear()
    _count.clear()


def _norm_mac(value: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", value).lower()


def pseudo(kind: str, value: str) -> str:
    if not value:
        return value
    if kind == "mac":
        value = _norm_mac(value)
    key = f"{kind}:{value}"
    if key not in _map:
        _count[kind] = _count.get(kind, 0) + 1
        n = _count[kind]
        if kind == "mac":
            h = hmac.new(_SECRET, value.encode(), hashlib.sha256).hexdigest()[:10]
            _map[key] = "02:" + ":".join(h[i:i + 2] for i in range(0, 10, 2))
        elif kind == "num":
            _map[key] = f"09990{n:05d}"  # 0999x ist keine vergebene Vorwahl
        elif kind == "lineid":
            _map[key] = f"LINEID-{n}"
        else:
            _map[key] = f"{kind}-{n}"
    return _map[key]


# ---- Muster ---------------------------------------------------------------------------------
MAC_SEP = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
MAC_DOT = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f])")
SEP_NAME = re.compile(r"(?<![A-Za-z0-9])SEP([0-9A-Fa-f]{12})(?![0-9A-Za-z])")
LINEID = re.compile(r"(LineID:\s*)([^,\s)]+)")
# Anbieter-Domain im Freitext („über Beispiel.de“): Hinweis auf den VoIP-/Internetanbieter
PROVIDER = re.compile(r"(?<![\w-])(über\s+)((?:[A-Za-z0-9-]+\.)+(?:de|com|net|org|eu|at|ch|info|tv))(?![\w-])")
POP = re.compile(r"(?<![A-Za-z0-9])esl[0-9a-z]+(?![A-Za-z0-9])", re.I)
XML_NAME = re.compile(r"(<Name>)([^<]+)(</Name>)")
NUM_TAGS = "Number|Called|Caller|CallerNumber|CalledNumber"
XML_NUM = re.compile(rf"(<(?:{NUM_TAGS})>)([^<]+)(</(?:{NUM_TAGS})>)")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\w)")
IPV6 = re.compile(r"(?<![0-9A-Za-z:])((?:2[0-9a-f]{3}|f[cd][0-9a-f]{2}|fe80):[0-9a-f:]*)(/\d{1,3})?", re.I)
BRACKET_TAG = re.compile(r"(?<![\w\]])\[([^\]\s\[]+)\]")
# Rufnummer: beginnt mit + oder 0, Ziffern, Leerzeichen, /, -, Klammern
PHONE = re.compile(r"(?<![\w.:/+])[+0]\d[\d ()/-]*")
DATE_SHAPE = re.compile(r"\d{1,2}[-/]\d{1,2}[-/]\d{2,4}")

NAME_KEYS = {"device_name", "device_friendly_name", "name", "ssid", "newname", "newssid", "hostname",
             "newhostname", "newx_avm-de_friendlyname", "device"}
NUM_KEYS = {"caller", "called", "callernumber", "callednumber", "number"}
_PSEUDO_NAME = re.compile(r"name-\d+")
_GENERIC = {"name", "ssid", "device", "hostname", "ip4", "ip6", "num", "mac", "pop", "lineid", "anbieter"}


def _keep4(ip: ipaddress.IPv4Address) -> bool:
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


def _sub_ipv4(m: re.Match) -> str:
    try:
        ip = ipaddress.IPv4Address(m.group(0))
    except ValueError:
        return m.group(0)
    if _keep4(ip):
        return m.group(0)
    n = int(pseudo("ip4", str(ip)).split("-")[1])
    if n > 254:
        raise ValueError("mehr als 254 öffentliche IPv4-Adressen, Dokumentationsbereich erschöpft")
    return f"203.0.113.{n}"


def _sub_ipv6(m: re.Match) -> str:
    addr, plen = m.group(1), m.group(2) or ""
    tail = ""
    if addr.endswith(":") and not addr.endswith("::"):
        addr, tail = addr[:-1], ":"
    if addr.count(":") < 2:
        return m.group(0)
    low = addr.lower()
    if low.startswith(("2001:db8:", "fd00:db8:")) or re.fullmatch(r"fe80::\d{1,4}", low):
        return m.group(0)  # schon Pseudonym
    try:
        norm = str(ipaddress.IPv6Address(addr))
    except ValueError:
        return m.group(0)
    n = pseudo("ip6", norm).split("-")[1]
    if low.startswith("fe80"):
        head = "fe80::"
    elif low.startswith(("fc", "fd")):
        head = "fd00:db8::"
    else:
        head = "2001:db8::"
    return f"{head}{n}{plen}{tail}"


def _sub_phone(m: re.Match) -> str:
    run = m.group(0)
    core = run.rstrip(" ()/-")
    tail = run[len(core):]
    digits = re.sub(r"\D", "", core)
    separated = bool(re.search(r"[^\d]", core.lstrip("+")))
    if len(digits) < (7 if separated else 6):
        return run
    if not tail and re.match(r"\w|[.:]\d", m.string[m.end():m.end() + 2]):
        return run
    if DATE_SHAPE.match(core):
        return run
    if digits.startswith("09990") and not separated:
        return run
    key = ("+" if core.startswith("+") else "") + digits
    return pseudo("num", key) + tail


def _scrub_str(s: str) -> str:
    s = SEP_NAME.sub(lambda m: "SEP" + pseudo("mac", m.group(1)).replace(":", "").upper(), s)
    s = MAC_SEP.sub(lambda m: pseudo("mac", m.group(0)), s)
    s = MAC_DOT.sub(lambda m: pseudo("mac", m.group(0)), s)
    # XML-Antworten (TAM, Rufumleitungen): Namen und Nummern stecken in Tags, nicht in Schlüsseln
    s = XML_NAME.sub(lambda m: m.group(1) + pseudo("name", m.group(2)) + m.group(3), s)
    s = XML_NUM.sub(lambda m: m.group(1) + pseudo("num", m.group(2)) + m.group(3), s)
    s = LINEID.sub(lambda m: m.group(1) + (m.group(2) if re.fullmatch(r"LINEID-\d+", m.group(2))
                                           else pseudo("lineid", m.group(2))), s)
    s = PROVIDER.sub(lambda m: m.group(1) + pseudo("anbieter", m.group(2).lower()), s)
    s = POP.sub(lambda m: pseudo("pop", m.group(0).lower()), s)
    s = IPV4.sub(_sub_ipv4, s)
    s = IPV6.sub(_sub_ipv6, s)
    s = BRACKET_TAG.sub(lambda m: m.group(0) if m.group(1).isdigit() or _PSEUDO_NAME.fullmatch(m.group(1))
                        else "[" + pseudo("name", m.group(1)) + "]", s)
    return PHONE.sub(_sub_phone, s)


# Technische Schnittstellennamen der Box (z. B. „AP:2G:0“, „LAN:1“, „UPLINK:5G:0“) sind
# keine persönlichen Angaben und werden für die Band-Erkennung gebraucht. Hostnamen
# können keinen Doppelpunkt enthalten, die Regel trifft also keine Gerätenamen.
_IFACE_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
_IFACE_NAME = re.compile(r"[A-Z0-9_]+(?::[A-Z0-9_]+)+")


def _name(v: str) -> str:
    if _PSEUDO_NAME.fullmatch(v):
        return v
    if _IFACE_NAME.fullmatch(v):
        # MLD-Schnittstellen tragen eine MAC im Namen („AP_MLD_FE:23:…“) — die wird pseudonymisiert
        return _IFACE_MAC.sub(lambda m: pseudo("mac", m.group(0)), v)
    return pseudo("name", v)


def scrub(obj):
    """Pass 1: Struktur. Schlüssel-Regeln für Namen/Nummern, Muster-Regeln für jeden String."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = k.lower() if isinstance(k, str) else ""
            nk = _scrub_str(k) if isinstance(k, str) else k
            if isinstance(v, str) and kl == "device_name_lldp":
                s = _scrub_str(v)
                out[nk] = s if s != v else _name(v)
            elif isinstance(v, str) and kl in NAME_KEYS:
                out[nk] = _name(v)
            elif isinstance(v, str) and kl in NUM_KEYS:
                out[nk] = pseudo("num", re.sub(r"[^\d+]", "", v) or v)
            elif isinstance(v, str) and "phonenumbers" in kl:
                # eigene Rufnummern (MSN), kommagetrennt, z. B. TAM NewPhoneNumbers
                out[nk] = ",".join(pseudo("num", x.strip()) for x in v.split(",") if x.strip())
            else:
                out[nk] = scrub(v)
        return out
    if isinstance(obj, list):
        return [scrub(x) for x in obj]
    if isinstance(obj, str):
        return _scrub_str(obj)
    return obj


def _walk(obj, f):
    if isinstance(obj, dict):
        return {(f(k) if isinstance(k, str) else k): _walk(v, f) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_walk(x, f) for x in obj]
    if isinstance(obj, str):
        return f(obj)
    return obj


def anonymize(data: dict, secrets=()) -> dict:
    """Pass 1 scrub (sammelt Namen), Pass 2 bekannte Namen im Freitext + Zugangsdaten schwärzen."""
    out = scrub(data)
    names = {}
    for key, pseud in _map.items():
        if key.startswith("name:"):
            orig = key[5:]
            if len(orig) >= 3 and orig.lower() not in _GENERIC and not _PSEUDO_NAME.fullmatch(orig):
                names.setdefault(orig.lower(), pseud)
    pattern = None
    if names:
        alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
        pattern = re.compile(rf"(?<![\w-])(?:{alt})(?![\w-])", re.I)

    def second(s: str) -> str:
        if pattern:
            s = pattern.sub(lambda m: names[m.group(0).lower()], s)
        return redact(s, secrets=list(secrets))

    return _walk(out, second)

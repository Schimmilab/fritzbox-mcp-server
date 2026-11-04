# tools/record_fixtures.py
"""Box-Antworten aufnehmen und ANONYMISIEREN. Nur lesend.

Aufruf: FRITZ_USER=... FRITZ_PASSWORD=... python tools/record_fixtures.py
Ersetzt: MAC-Adressen, Telefonnummern, Namen, SSIDs, sid. IP-Struktur bleibt (für Filtertests),
letztes Oktett wird neu nummeriert.
"""
import hashlib, json, re, sys, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from fritzconnection import FritzConnection
from fritzconnection.lib.fritzcall import FritzCall
from fritzconnection.lib.fritzhosts import FritzHosts
from fritzconnection.lib.fritzwlan import FritzWLAN
from fritzbox_mcp.config import load

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
_map: dict[str, str] = {}


def pseudo(kind: str, value: str) -> str:
    if not value:
        return value
    key = f"{kind}:{value}"
    if key not in _map:
        n = len([k for k in _map if k.startswith(kind + ":")]) + 1
        if kind == "mac":
            h = hashlib.sha1(value.encode()).hexdigest()[:10].upper()
            _map[key] = "02:" + ":".join(h[i:i + 2] for i in range(0, 10, 2))
        elif kind == "num":
            _map[key] = f"09990{n:05d}"  # 0999x ist keine vergebene Vorwahl
        else:
            _map[key] = f"{kind}-{n}"
    return _map[key]


MAC = re.compile(r"\b([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
XML_NAME = re.compile(r"(<Name>)([^<]+)(</Name>)")
NUM_TAGS = "Number|Called|Caller|CallerNumber|CalledNumber"
XML_NUM = re.compile(rf"(<(?:{NUM_TAGS})>)([^<]+)(</(?:{NUM_TAGS})>)")
# Öffentliche Adressen (WAN, DNS, IPv6 inkl. EUI-64-Suffix aus der WAN-MAC) → Dokumentationsbereiche
IPV4 = re.compile(r"\b(?!(?:10|127)\.)(?!192\.168\.)(?!172\.(?:1[6-9]|2\d|3[01])\.)(?!169\.254\.)(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6 = re.compile(r"\b(2[0-9a-f]{3}|fd[0-9a-f]{2}|fe80):[0-9a-f:]*[0-9a-f](?:::)?(?:/\d+)?", re.I)
IPV6_DOC = {"fe80": "fe80::", "fd": "fd00:db8::"}  # global → 2001:db8::
# Rufnummern im Freitext; bereits vergebene Pseudonummern (Präfix 09990) bleiben stehen
PHONE = re.compile(r"(?<![\w.:/])(?!09990)(?:\+\d{6,}|0\d{5,})(?![\w.:/])")  # Rufnummern beginnen mit 0 oder +, Frequenzen/Zeitstempel nicht


def _doc6(head: str) -> str:
    if head == "fe80":
        return IPV6_DOC["fe80"]
    if head.startswith("fd"):
        return IPV6_DOC["fd"]
    return "2001:db8::"


def scrub(obj, kind_for_key=None):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = k.lower()
            if isinstance(v, str) and kl in {"device_name", "device_friendly_name", "name", "ssid", "device_model", "device_manufacturer"}:
                out[k] = pseudo("name", v)
            elif isinstance(v, str) and kl in {"caller", "called", "callernumber", "callednumber", "number"}:
                out[k] = pseudo("num", v)
            elif isinstance(v, str) and "phonenumbers" in kl:
                # eigene Rufnummern (MSN), kommagetrennt, z. B. TAM NewPhoneNumbers
                out[k] = ",".join(pseudo("num", x.strip()) for x in v.split(",") if x.strip())
            else:
                out[k] = scrub(v)
        return out
    if isinstance(obj, list):
        return [scrub(x) for x in obj]
    if isinstance(obj, str):
        s = MAC.sub(lambda m: pseudo("mac", m.group(0)), obj)
        # XML-Antworten (TAM, Rufumleitungen): Namen und Nummern stecken in Tags, nicht in Schlüsseln
        s = XML_NAME.sub(lambda m: m.group(1) + pseudo("name", m.group(2)) + m.group(3), s)
        s = XML_NUM.sub(lambda m: m.group(1) + pseudo("num", m.group(2)) + m.group(3), s)
        s = IPV4.sub(lambda m: "203.0.113." + pseudo("ip4", m.group(0)).split("-")[1], s)
        s = IPV6.sub(lambda m: _doc6(m.group(1).lower()) + pseudo("ip6", m.group(0)).split("-")[1], s)
        # Freitext (Protokoll): Rufnummern ab 6 Ziffern, auch mit +49
        s = PHONE.sub(lambda m: pseudo("num", m.group(0)), s)
        return re.sub(r"(sid=)[0-9a-fA-F]+", r"\1FIXTURESID0000", s)
    return obj


def main():
    c = load()
    fc = FritzConnection(address=c.address, user=c.user, password=c.password, timeout=c.timeout)
    data = {
        "mesh": FritzHosts(fc).get_mesh_topology(),
        "hosts": FritzHosts(fc).get_hosts_info(),
        "wlan": [dict(service=i, ssid=FritzWLAN(fc, service=i).ssid, enabled=FritzWLAN(fc, service=i).is_enabled,
                      hosts=FritzWLAN(fc, service=i).total_host_number, **FritzWLAN(fc, service=i).channel_info())
                 for i in (1, 2, 3) if f"WLANConfiguration{i}" in fc.services],
        "log": fc.call_action("DeviceInfo1", "GetDeviceLog")["NewDeviceLog"].splitlines()[:60],
        "dsl": {**fc.call_action("WANDSLInterfaceConfig1", "GetInfo"),
                **fc.call_action("WANDSLInterfaceConfig1", "GetStatisticsTotal")},
        "calls": [{k: v for k, v in vars(x).items() if not k.startswith("_")} for x in FritzCall(fc).get_calls(num=40)],
        "tam_info": fc.call_action("X_AVM-DE_TAM1", "GetInfo", NewIndex=0),
        "tam_messages": urllib.request.urlopen(
            fc.call_action("X_AVM-DE_TAM1", "GetMessageList", NewIndex=0)["NewURL"], timeout=10).read().decode(),
        "deflections": fc.call_action("X_AVM-DE_OnTel1", "GetDeflections")["NewDeflectionList"],
        "rights": fc.call_action("LANConfigSecurity1", "X_AVM-DE_GetCurrentUser")["NewX_AVM-DE_CurrentUserRights"],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    for name, value in data.items():
        (OUT / f"{name}.json").write_text(json.dumps(scrub(value), ensure_ascii=False, indent=1, default=str))
    print("geschrieben:", ", ".join(sorted(data)))


if __name__ == "__main__":
    main()

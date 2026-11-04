"""Box-Antworten aufnehmen und ANONYMISIEREN. Nur lesend.

Aufruf: FRITZ_USER=... FRITZ_PASSWORD=... python tools/record_fixtures.py
Die Anonymisierung steckt in tools/anonymize.py (ohne Netzwerk, getestet).
Private IPv4-Adressen bleiben unverändert, öffentliche werden zu 203.0.113.x bzw. 2001:db8::.
"""
import json, sys, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fritzconnection import FritzConnection
from fritzconnection.lib.fritzcall import FritzCall
from fritzconnection.lib.fritzhosts import FritzHosts
from fritzconnection.lib.fritzwlan import FritzWLAN
from fritzbox_mcp.config import load
from anonymize import anonymize

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures"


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
    # EIN Aufruf über alle Antworten: Namen aus hosts/mesh werden auch im Protokoll gefunden
    clean = anonymize(json.loads(json.dumps(data, default=str)), secrets=[c.user, c.password])
    for name, value in clean.items():
        (OUT / f"{name}.json").write_text(json.dumps(value, ensure_ascii=False, indent=1))
    print("geschrieben:", ", ".join(sorted(data)))


if __name__ == "__main__":
    main()

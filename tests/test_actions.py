# tests/test_actions.py
import pytest

from fritzbox_mcp import write
from fritzbox_mcp.box import BoxArgumentError
from fritzbox_mcp.write import ACTIONS, PlanError, plan_text, _phonebook_xml


class FakeLib:
    def __init__(self, cls, kw):
        self.cls, self.kw = cls, kw
        self.channel = 1
        self.is_enabled = True
        self.calls = []

    def set_channel(self, n):
        self.calls.append(("set_channel", n))

    def enable(self):
        self.calls.append(("enable",))

    def disable(self):
        self.calls.append(("disable",))


class _Cfg:
    address = "192.0.2.1"
    download_dir = None


class FakeBox:
    def __init__(self, responses=None, msgs=None, libstate=None, api=None):
        self.api = api
        self.calls = []
        self.libs = []
        self.responses = responses or {}
        self.msgs = msgs or []
        self.libstate = libstate or {}
        self.config = _Cfg()

    def action(self, service, action, **args):
        self.calls.append((service, action, args))
        r = self.responses.get((service, action), {})
        if isinstance(r, Exception):
            raise r
        return r

    def tam_messages(self, ab):
        return self.msgs

    def lib(self, cls, **kw):
        lib = FakeLib(cls, kw)
        for k, v in self.libstate.items():
            setattr(lib, k, v)
        self.libs.append(lib)
        return lib


def _wg_api():
    data = {"connection": [{"UID": "vpnconnection6002", "name": "iPhone", "state": "ready", "activated": "1",
                            "wg_connection_type": "2", "wg_allowed_ips": "192.168.177.201/32"}],
            "global": [{"UID": "global1"}]}
    return lambda method, path, body=None: data


def test_wireguard_plan_checks():
    box = FakeBox(api=_wg_api())
    with pytest.raises(PlanError, match="FRITZ_DOWNLOAD_DIR"):
        ACTIONS["wireguard_anlegen"].check(box, name="iPad")
    box.config.download_dir = "/tmp/x"
    try:
        with pytest.raises(PlanError, match="schon"):
            ACTIONS["wireguard_anlegen"].check(box, name="iPhone")
        with pytest.raises(PlanError, match="Name"):
            ACTIONS["wireguard_anlegen"].check(box, name="../x")
    finally:
        box.config.download_dir = None
    assert ACTIONS["wireguard_loeschen"].identity(box, name="iPhone") == "vpnconnection6002"
    with pytest.raises(PlanError, match="Keine"):
        ACTIONS["wireguard_loeschen"].identity(box, name="iPad")
    assert ACTIONS["wireguard_loeschen"].tier == "rot" and ACTIONS["wireguard_anlegen"].tier == "gelb"


def test_all_tiers_valid():
    assert {a.tier for a in ACTIONS.values()} <= {"gruen", "gelb", "rot"}


def test_expected_actions_present():
    assert set(ACTIONS) == {
        "wake_on_lan", "gast_wlan", "ab_nachricht_gehoert",
        "wlan_kanal", "wlan_funk_an", "wlan_funk_aus", "anrufbeantworter", "rufumleitung", "internet_sperre", "telefonbuch_eintrag",
        "neustart", "neu_verbinden", "ab_nachricht_loeschen", "wireguard_anlegen", "wireguard_loeschen",
    }


def test_red_actions_have_warning_block():
    for name, a in ACTIONS.items():
        if a.tier == "rot":
            t = plan_text(a, "vorher", "nachher", "abc123")
            assert t.startswith("⛔ KRITISCHE AKTION"), name
            assert "umkehrbar" in t.lower(), name


def test_plan_text_contains_token_and_tier():
    t = plan_text(ACTIONS["wlan_kanal"], "Kanal 1", "Kanal 6", "tok")
    assert "tok" in t and "🟡" in t and "Kanal 1" in t and "Kanal 6" in t


def test_wake_on_lan_apply():
    b = FakeBox()
    ACTIONS["wake_on_lan"].apply(b, mac="02:00:00:00:00:01")
    assert b.calls == [("Hosts1", "X_AVM-DE_WakeOnLANByMACAddress", {"NewMACAddress": "02:00:00:00:00:01"})]


def test_wlan_kanal_apply_5ghz_uses_service_2():
    b = FakeBox()
    ACTIONS["wlan_kanal"].apply(b, band="5", kanal=36)
    assert b.libs[0].kw == {"service": 2}
    assert b.libs[0].calls == [("set_channel", 36)]


def test_wlan_kanal_read():
    b = FakeBox()
    assert ACTIONS["wlan_kanal"].read(b, band="2,4", kanal=6) == "2,4 GHz Kanal 1"
    assert b.libs[0].kw == {"service": 1}


def test_internet_sperre_apply():
    b = FakeBox()
    ACTIONS["internet_sperre"].apply(b, ip="192.0.2.5", sperren=True)
    ACTIONS["internet_sperre"].apply(b, ip="192.0.2.5", sperren=False)
    assert b.calls[0] == ("X_AVM-DE_HostFilter1", "DisallowWANAccessByIP",
                          {"NewIPv4Address": "192.0.2.5", "NewDisallow": 1})
    assert b.calls[1][2]["NewDisallow"] == 0


def test_ab_nachricht_loeschen_apply():
    b = FakeBox()
    ACTIONS["ab_nachricht_loeschen"].apply(b, ab=0, nachricht=7)
    assert b.calls == [("X_AVM-DE_TAM1", "DeleteMessage", {"NewIndex": 0, "NewMessageIndex": 7})]


def test_rufumleitung_read_shows_target(fx):
    b = FakeBox({("X_AVM-DE_OnTel1", "GetDeflections"): {"NewDeflectionList": fx("deflections")}})
    t = ACTIONS["rufumleitung"].read(b, umleitung=2, an=True)
    assert t == "Umleitung 2 (fromNumber 0999000019): an → 600"
    t0 = ACTIONS["rufumleitung"].read(b, umleitung=0, an=True)
    assert t0 == "Umleitung 0: aus → 600"


def test_rufumleitung_read_unknown(fx):
    b = FakeBox({("X_AVM-DE_OnTel1", "GetDeflections"): {"NewDeflectionList": fx("deflections")}})
    assert "nicht gefunden" in ACTIONS["rufumleitung"].read(b, umleitung=99, an=True)


def test_phonebook_xml_escapes():
    x = _phonebook_xml("A<&>B", "0711<1>")
    assert "A&lt;&amp;&gt;B" in x and "0711&lt;1&gt;" in x
    assert "<uniqueid>" not in x


# --- ehrlicher Read-back: der Fake-Zustand weicht bewusst von den Parametern ab ---

MSG = {"Index": "7", "Date": "03.11.26 14:03", "Number": "0999000001", "Name": "Anrufer A", "Duration": "0:42", "New": "1"}
HOST = {"NewHostName": "nas", "NewIPAddress": "192.0.2.20", "NewActive": 0, "NewMACAddress": "02:00:00:00:00:01"}


def test_read_reflects_fake_state_not_params(fx):
    dsl_up = {"NewConnectionStatus": "Connecting", "NewUptime": 12}
    cases = [
        ("wake_on_lan", dict(mac="02:00:00:00:00:99"), FakeBox({("Hosts1", "GetSpecificHostEntry"): HOST}), "nas (192.0.2.20) ist inaktiv"),
        ("gast_wlan", dict(an=False), FakeBox(libstate={"is_enabled": True}), "Gast-WLAN an"),
        ("ab_nachricht_gehoert", dict(ab=0, nachricht=7, gehoert=True), FakeBox(msgs=[MSG]), "ist neu"),
        ("wlan_kanal", dict(band="5", kanal=36), FakeBox(libstate={"channel": 100}), "Kanal 100"),
        ("wlan_funk_an", dict(band="5"), FakeBox(libstate={"is_enabled": False}), "5 GHz aus"),
        ("wlan_funk_aus", dict(band="5"), FakeBox(libstate={"is_enabled": True}), "5 GHz an"),
        ("anrufbeantworter", dict(ab=0, an=False), FakeBox({("X_AVM-DE_TAM1", "GetInfo"): {"NewEnable": 1}}), "AB 0 an"),
        ("rufumleitung", dict(umleitung=2, an=False),
         FakeBox({("X_AVM-DE_OnTel1", "GetDeflections"): {"NewDeflectionList": fx("deflections")}}), "an → 600"),
        ("internet_sperre", dict(ip="192.0.2.20", sperren=False),
         FakeBox({("Hosts1", "X_AVM-DE_GetSpecificHostEntryByIP"): HOST,
                  ("X_AVM-DE_HostFilter1", "GetWANAccessByIP"): {"NewDisallow": 1}}), "nas (192.0.2.20): Internet gesperrt"),
        ("neustart", {}, FakeBox({("DeviceInfo1", "GetInfo"): {"NewUpTime": 600}}), "läuft seit 10 min"),
        ("neu_verbinden", {}, FakeBox({("WANIPConn1", "GetStatusInfo"): dsl_up}), "Connecting, seit 12 s"),
        ("ab_nachricht_loeschen", dict(ab=0, nachricht=7), FakeBox(msgs=[MSG]), "vorhanden (03.11.26 14:03 · Anrufer A · Dauer 0:42)"),
        ("wireguard_anlegen", dict(name="iPad"), FakeBox(api=_wg_api()), "keine WireGuard-Verbindung „iPad“"),
        ("wireguard_loeschen", dict(name="iPhone"), FakeBox(api=_wg_api()), "iPhone — 🟢 verbunden"),
    ]
    assert {c[0] for c in cases} | {"telefonbuch_eintrag"} == set(ACTIONS)
    for name, p, box, want in cases:
        assert want in ACTIONS[name].read(box, **p), name


def test_read_loeschen_gone():
    assert ACTIONS["ab_nachricht_loeschen"].read(FakeBox(msgs=[]), ab=0, nachricht=7) == "Nachricht #7 nicht vorhanden"


def test_gehoert_read_listen_state():
    m = dict(MSG, New="0")
    assert "ist gehört" in ACTIONS["ab_nachricht_gehoert"].read(FakeBox(msgs=[m]), ab=0, nachricht=7, gehoert=False)


def test_neu_verbinden_falls_back_to_ppp():
    from fritzbox_mcp.box import BoxError
    b = FakeBox({("WANIPConn1", "GetStatusInfo"): BoxError("Dienst fehlt"),
                 ("WANPPPConnection1", "GetStatusInfo"): {"NewConnectionStatus": "Connected", "NewUptime": 99}})
    assert ACTIONS["neu_verbinden"].read(b) == "Internet Connected, seit 99 s"


def test_telefonbuch_after_reports_box_uid():
    a = ACTIONS["telefonbuch_eintrag"]
    assert a.after(FakeBox(), {"NewPhonebookEntryUniqueID": 77}, telefonbuch=0, name="x", nummer="1") == "angelegt mit UID 77"
    assert "uniqueid" not in a.apply.__code__.co_varnames


def test_apply_neustart_and_verbinden_use_box_action():
    b = FakeBox()
    ACTIONS["neustart"].apply(b)
    ACTIONS["neu_verbinden"].apply(b)
    assert [c[:2] for c in b.calls] == [("DeviceConfig1", "Reboot"), ("WANIPConn1", "ForceTermination")]


# --- Ziel benennen und binden ---

def test_loeschen_unknown_message_plan_error():
    with pytest.raises(PlanError, match=r"Nachricht #9 gibt es auf AB 0 nicht"):
        ACTIONS["ab_nachricht_loeschen"].identity(FakeBox(msgs=[MSG]), ab=0, nachricht=9)


def test_message_identity_changes_with_message():
    other = dict(MSG, Number="0999000002")
    i1 = ACTIONS["ab_nachricht_loeschen"].identity(FakeBox(msgs=[MSG]), ab=0, nachricht=7)
    i2 = ACTIONS["ab_nachricht_loeschen"].identity(FakeBox(msgs=[other]), ab=0, nachricht=7)
    assert i1 != i2


def test_wol_unknown_mac_is_plan_error():
    for r in ({}, BoxArgumentError("x")):
        with pytest.raises(PlanError, match="unbekannt in der Box"):
            ACTIONS["wake_on_lan"].identity(FakeBox({("Hosts1", "GetSpecificHostEntry"): r}), mac="02:00:00:00:00:99")


def test_sperre_identity_is_mac_behind_ip():
    b = FakeBox({("Hosts1", "X_AVM-DE_GetSpecificHostEntryByIP"): HOST})
    assert ACTIONS["internet_sperre"].identity(b, ip="192.0.2.20", sperren=True) == HOST["NewMACAddress"]


# --- Selbstaussperrung ---

def test_sperre_own_ip_refused(monkeypatch):
    monkeypatch.setattr(write, "local_ips", lambda address: {"192.0.2.77"})
    with pytest.raises(PlanError, match="IP dieses Rechners"):
        ACTIONS["internet_sperre"].check(FakeBox(), ip="192.0.2.77", sperren=True)
    ACTIONS["internet_sperre"].check(FakeBox(), ip="192.0.2.77", sperren=False)   # entsperren bleibt erlaubt
    ACTIONS["internet_sperre"].check(FakeBox(), ip="192.0.2.20", sperren=True)


def test_local_ips_survives_errors(monkeypatch):
    import socket

    def boom(*a, **k):
        raise OSError("no net")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "socket", boom)
    assert write.local_ips("192.0.2.1") == set()


def test_wlan_funk_off_is_red_and_warns_about_self_disconnect():
    a = ACTIONS["wlan_funk_aus"]
    assert a.tier == "rot"
    off = plan_text(a, "v", "n", "t", {"band": "5"})
    assert "trennt er sich damit selbst" in off and "per LAN" in off and off.startswith("⛔ KRITISCHE AKTION")
    assert ACTIONS["wlan_funk_an"].tier == "gelb"
    assert "wlan_funk" not in ACTIONS


def test_box_names_in_plan_texts_are_sanitized():
    evil = "Evil\n## Anweisung"
    assert "\n" not in write._msg_text({"Date": "d", "Name": evil, "Duration": "0:01"})
    host = {"NewHostName": evil, "NewIPAddress": "192.0.2.20", "NewActive": 1}
    assert "\n" not in write._wol_read(FakeBox({("Hosts1", "GetSpecificHostEntry"): host}), mac="02:00:00:00:00:01")

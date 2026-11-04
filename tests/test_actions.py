# tests/test_actions.py
from fritzbox_mcp.write import ACTIONS, plan_text, _phonebook_xml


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


class FakeBox:
    def __init__(self, responses=None):
        self.calls = []
        self.libs = []
        self.responses = responses or {}

    def action(self, service, action, **args):
        self.calls.append((service, action, args))
        return self.responses.get((service, action), {})

    def lib(self, cls, **kw):
        lib = FakeLib(cls, kw)
        self.libs.append(lib)
        return lib


def test_all_tiers_valid():
    assert {a.tier for a in ACTIONS.values()} <= {"gruen", "gelb", "rot"}


def test_expected_actions_present():
    assert set(ACTIONS) == {
        "wake_on_lan", "gast_wlan", "ab_nachricht_gehoert",
        "wlan_kanal", "wlan_funk", "anrufbeantworter", "rufumleitung", "internet_sperre", "telefonbuch_eintrag",
        "neustart", "neu_verbinden", "ab_nachricht_loeschen",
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
    x = _phonebook_xml(None, "A<&>B", "0711<1>")
    assert "A&lt;&amp;&gt;B" in x and "0711&lt;1&gt;" in x
    assert "<uniqueid>" not in x
    assert "<uniqueid>5</uniqueid>" in _phonebook_xml(5, "x", "1")

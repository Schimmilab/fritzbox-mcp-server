# tests/test_server.py
import asyncio
import json
import re

import pytest
from fastmcp import Client
from fritzconnection.core.exceptions import FritzAuthorizationError

from fritzbox_mcp import server
from fritzbox_mcp.box import Box, BoxError
from fritzbox_mcp.config import Config
from fritzbox_mcp.write import ACTIONS

READ = {"zugang_pruefen", "mesh_uebersicht", "geraet", "wlan_status", "protokoll", "dsl_status", "hosts",
        "anrufliste", "anrufbeantworter", "anrufbeantworter_audio"}
MAC = "02:00:00:00:00:01"


def cfg(write=False, critical=False, password="p"):
    return Config(address="fritz.box", user="u", password=password, download_dir=None, write=write,
                  write_critical=critical)


def tool_names(c):
    app = server.build(c)
    return {t.name for t in asyncio.run(app.list_tools())} if hasattr(app, "list_tools") else set(asyncio.run(app.get_tools()))


class FakeFC:
    modelname = "FRITZ!Box 7690"
    system_version = "8.50"

    def __init__(self, raises=None, fail_after_apply=False, rights="", responses=None, readback_raises=None):
        self.calls, self.raises, self.rights = [], raises, rights
        self.fail_after_apply = fail_after_apply
        self.responses = responses or {}          # (service, action) -> dict | Exception | callable(kw)
        self.readback_raises = readback_raises    # (service, action) -> Exception, erst nach einem Schreibaufruf
        self.services = {"LANConfigSecurity1": object(), "Hosts1": object()}

    def call_action(self, service, action, **kw):
        if self.raises:
            raise self.raises
        if self.fail_after_apply and self.calls:
            raise OSError("down")
        written = any(c[1] in ("SetEnable", "DeleteMessage", "MarkMessage") for c in self.calls)
        if written and self.readback_raises and (service, action) in self.readback_raises:
            raise self.readback_raises[(service, action)]
        self.calls.append((service, action, kw))
        if action == "X_AVM-DE_GetCurrentUser":
            return {"NewX_AVM-DE_CurrentUserRights": self.rights}
        r = self.responses.get((service, action), {})
        if isinstance(r, Exception):
            raise r
        return r(kw) if callable(r) else r

    def reboot(self):
        self.calls.append(("reboot",))


def make(c, **kw):
    fc = FakeFC(**kw)
    return server.build(c, Box(c, factory=lambda _: fc)), fc


def call(app, tool, **args):
    async def run():
        async with Client(app) as cl:
            r = await cl.call_tool(tool, args, raise_on_error=False)
            return r
    return asyncio.run(run())


def text(app, tool, **args):
    r = call(app, tool, **args)
    assert not r.is_error, r
    return r.content[0].text


def test_read_only_has_no_write_tools():
    names = tool_names(cfg())
    assert READ <= names
    assert not any(n.endswith("_planen") or n.endswith("_ausfuehren") for n in names)   # Muss-rot


def test_write_without_critical():
    names = tool_names(cfg(write=True))
    assert "wlan_kanal_planen" in names and "wake_on_lan_ausfuehren" in names
    assert "neustart_planen" not in names                                                 # Muss-rot


def test_write_with_critical():
    names = tool_names(cfg(write=True, critical=True))
    assert {"neustart_planen", "neu_verbinden_planen", "ab_nachricht_loeschen_planen"} <= names


def test_instructions_mention_explicit_order():
    assert "ausdrücklichen Auftrag" in server.instructions(cfg(write=True))
    assert "ausdrücklichen Auftrag" not in server.instructions(cfg())


def test_every_action_param_has_a_type():
    import inspect
    for name, a in ACTIONS.items():
        for p in inspect.signature(a.apply).parameters:
            assert p == "box" or p in server.PARAM_TYPES, (name, p)


def test_missing_type_fails_loudly(monkeypatch):
    monkeypatch.delitem(server.PARAM_TYPES, "mac")
    with pytest.raises(RuntimeError, match="mac"):
        server.build(cfg(write=True))


def test_schemas_typed_and_token_required():
    app = server.build(cfg(write=True, critical=True))
    tools = {t.name: t for t in asyncio.run(app.list_tools())}
    expected = {"mac": "string", "an": "boolean", "band": "string", "kanal": "integer", "ab": "integer",
                "nachricht": "integer", "gehoert": "boolean", "umleitung": "integer", "ip": "string",
                "sperren": "boolean", "telefonbuch": "integer", "name": "string", "nummer": "string"}
    import inspect
    for name, a in ACTIONS.items():
        params = [p for p in inspect.signature(a.apply).parameters if p != "box"]
        for suffix in ("_planen", "_ausfuehren"):
            sch = tools[name + suffix].parameters
            for p in params:
                assert p in sch["properties"], (name, p)
                if p == "uid":
                    assert {"integer", "null"} == {x["type"] for x in sch["properties"]["uid"]["anyOf"]}
                    assert "uid" not in sch.get("required", [])
                else:
                    assert sch["properties"][p].get("type") == expected[p], (name, p, sch["properties"][p])
                    assert p in sch["required"]
        sch = tools[name + "_ausfuehren"].parameters
        assert sch["properties"]["token"]["type"] == "string" and "token" in sch["required"]
        assert "token" not in tools[name + "_planen"].parameters["properties"]


def test_band_documented():
    app = server.build(cfg(write=True))
    tools = {t.name: t for t in asyncio.run(app.list_tools())}
    for n in ("wlan_kanal_planen", "wlan_funk_planen"):
        assert '"2,4"' in tools[n].description and '"5"' in tools[n].description
        assert '"2,4"' in tools[n].parameters["properties"]["band"]["description"]


def test_invalid_band_is_german_error():
    app, fc = make(cfg(write=True))
    out = text(app, "wlan_kanal_planen", band="6", kanal=36)
    assert out.startswith("Fehler:") and "2,4" in out and "KeyError" not in out
    out = text(app, "wlan_funk_ausfuehren", token="x", band="6", an=True)
    assert out.startswith("Fehler:")
    assert fc.calls == []


def test_roundtrip_wake_on_lan():
    app, fc = make(cfg(write=True))
    plan = text(app, "wake_on_lan_planen", mac=MAC)
    assert "Freigabe-Token" in plan and "🟢" in plan
    token = re.search(r"Freigabe-Token: (\w+)", plan).group(1)
    assert fc.calls == []                                                   # planen schreibt nichts
    assert text(app, "wake_on_lan_ausfuehren", token=token, mac=MAC).startswith("Ausgeführt")
    assert [c for c in fc.calls if c[1] == "X_AVM-DE_WakeOnLANByMACAddress"] == [
        ("Hosts1", "X_AVM-DE_WakeOnLANByMACAddress", {"NewMACAddress": MAC})]
    again = text(app, "wake_on_lan_ausfuehren", token=token, mac=MAC)       # Muss-rot: Wiederverwendung
    assert again.startswith("Fehler:")
    assert len(fc.calls) == 1


def test_token_bound_to_params():
    app, fc = make(cfg(write=True))
    token = re.search(r"Freigabe-Token: (\w+)", text(app, "wake_on_lan_planen", mac=MAC)).group(1)
    out = text(app, "wake_on_lan_ausfuehren", token=token, mac="02:00:00:00:00:99")
    assert out.startswith("Fehler:")                                        # Muss-rot
    assert fc.calls == []


def test_optional_uid_omitted_works():
    app, fc = make(cfg(write=True))
    args = dict(telefonbuch=0, name="Oma", nummer="0711123")
    token = re.search(r"Freigabe-Token: (\w+)", text(app, "telefonbuch_eintrag_planen", **args)).group(1)
    assert text(app, "telefonbuch_eintrag_ausfuehren", token=token, **args).startswith("Ausgeführt")
    assert fc.calls[0][1] == "SetPhonebookEntryUID"


def test_zugang_pruefen_reads_rights():
    xml = "<rights><path>BoxAdmin</path><access>readonly</access></rights>"
    app, _ = make(cfg(), rights=xml)
    out = text(app, "zugang_pruefen")
    assert "FRITZ!Box 7690" in out and "BoxAdmin: readonly" in out


def test_password_never_reaches_output():
    c = cfg(password="geheim123")
    app, _ = make(c, raises=FritzAuthorizationError("bad geheim123"))
    out = text(app, "zugang_pruefen")
    assert out.startswith("Fehler:") and "geheim123" not in out


def test_password_redacted_in_tool_result():
    from fritzbox_mcp import server as s
    c = cfg(password="geheim123")
    wrapped = s._safe(c)(lambda: "Antwort mit geheim123")
    assert "geheim123" not in wrapped()


def test_readback_failure_does_not_hide_apply():
    c = cfg(write=True, critical=True)
    fc = FakeFC()
    box = Box(c, factory=lambda _: fc)
    app = server.build(c, box)
    token = re.search(r"Freigabe-Token: (\w+)", text(app, "neustart_planen")).group(1)

    type(fc).modelname = property(lambda self: (_ for _ in ()).throw(BoxError("Verbindung zur FRITZ!Box abgebrochen (OSError).")) if ("reboot",) in self.calls else "FRITZ!Box 7690")
    try:
        out = text(app, "neustart_ausfuehren", token=token)
    finally:
        type(fc).modelname = "FRITZ!Box 7690"
    assert out.startswith("Ausgeführt. Ist-Zustand nicht lesbar:")
    assert ("reboot",) in fc.calls


def test_unexpected_exception_is_redacted():
    c = cfg(password="geheim123")
    app, _ = make(c, raises=ValueError("boom geheim123 http://fritz.box/x?sid=abcdef0123"))
    out = text(app, "zugang_pruefen")
    assert out.startswith("Fehler (unerwartet): ValueError:")
    assert "geheim123" not in out and "abcdef0123" not in out


def test_lib_exception_in_tool_is_translated():
    app, _ = make(cfg(), raises=OSError("down"))
    out = text(app, "hosts")
    assert out.startswith("Fehler:") and "unerwartet" not in out


def test_readback_oserror_does_not_hide_apply():
    c = cfg(write=True)
    resp = {("WLANConfiguration2", "GetInfo"): {"NewEnable": True}}
    app, fc = make(c, responses=resp, readback_raises={("WLANConfiguration2", "GetInfo"): OSError("down")})
    fc.services["WLANConfiguration2"] = object()
    plan = text(app, "wlan_funk_planen", band="5", an=False)
    token = re.search(r"Freigabe-Token: (\w+)", plan).group(1)
    out = text(app, "wlan_funk_ausfuehren", token=token, band="5", an=False)
    assert out.startswith("Ausgeführt.") and "nicht lesbar" in out
    assert any(c_[1] == "SetEnable" for c_ in fc.calls)


def test_tam_url_must_point_to_box(monkeypatch):
    import urllib.request
    opened = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: opened.append(a) or (_ for _ in ()).throw(AssertionError))
    resp = {("X_AVM-DE_TAM1", "GetMessageList"): {"NewURL": "file:///etc/passwd"},
            ("X_AVM-DE_TAM1", "GetInfo"): {"NewName": "AB", "NewEnable": 1, "NewMode": 0}}
    app, _ = make(cfg(), responses=resp)
    for tool, kw in (("anrufbeantworter", {}), ("anrufbeantworter_audio", {"nachricht": 1})):
        out = text(app, tool, **kw)
        assert out.startswith("Fehler:"), out
    assert opened == []


def test_tam_url_foreign_host_refused(monkeypatch):
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    resp = {("X_AVM-DE_TAM1", "GetMessageList"): {"NewURL": "http://evil.example/x?sid=1"},
            ("X_AVM-DE_TAM1", "GetInfo"): {}}
    app, _ = make(cfg(), responses=resp)
    assert text(app, "anrufbeantworter").startswith("Fehler:")


def test_protokoll_invalid_date_is_german_error():
    app, _ = make(cfg(), responses={("DeviceInfo1", "GetDeviceLog"): {"NewDeviceLog": "x"}})
    out = text(app, "protokoll", seit="gestern")
    assert out.startswith("Fehler: seit: ungültiges Datum") and "ValueError" not in out


def test_wlan_status_counts_per_band():
    resp = {}
    for i, (n, ch) in enumerate(((3, 6), (7, 36), (1, 1)), start=1):
        svc = f"WLANConfiguration{i}"
        resp[(svc, "GetTotalAssociations")] = {"NewTotalAssociations": n}
        resp[(svc, "GetSSID")] = {"NewSSID": f"net{i}"}
        resp[(svc, "GetInfo")] = {"NewEnable": True}
        resp[(svc, "GetChannelInfo")] = {"NewChannel": ch, "NewPossibleChannels": "1-13"}
    app, fc = make(cfg(), responses=resp)
    fc.services.update({f"WLANConfiguration{i}": object() for i in (1, 2, 3)})
    out = text(app, "wlan_status").splitlines()
    assert "3 Geräte" in out[0] and "7 Geräte" in out[1] and "1 Geräte" in out[2]


def test_failed_execute_consumes_token():
    app, fc = make(cfg(write=True))
    token = re.search(r"Freigabe-Token: (\w+)", text(app, "wake_on_lan_planen", mac=MAC)).group(1)
    fc.raises = OSError("down")                       # apply schlägt fehl
    assert text(app, "wake_on_lan_ausfuehren", token=token, mac=MAC).startswith("Fehler:")
    fc.raises = None
    assert "ungültig" in text(app, "wake_on_lan_ausfuehren", token=token, mac=MAC)
    assert not any(c[1] == "X_AVM-DE_WakeOnLANByMACAddress" for c in fc.calls)


def test_token_of_other_action_refused_at_server_level():
    app, fc = make(cfg(write=True), responses={("X_AVM-DE_TAM1", "GetInfo"): {"NewEnable": 1}})
    token = re.search(r"Freigabe-Token: (\w+)", text(app, "anrufbeantworter_planen", ab=0, an=True)).group(1)
    out = text(app, "wlan_funk_ausfuehren", token=token, band="5", an=True)
    assert out.startswith("Fehler:") and "passt nicht" in out
    assert not any(c[1] == "SetEnable" for c in fc.calls)

# tests/test_wireguard.py
"""WireGuard über /api/v0 — Protokoll abgeleitet am 05.12.2026 (FRITZ!Box 7690, FRITZ!OS 8.50).
Die Antworten sind Struktur-Nachbauten des Mitschnitts, ohne echte Schlüssel."""
import stat

import pytest

from fritzbox_mcp import wireguard as wg
from fritzbox_mcp.box import ApiError, BoxError
from fritzbox_mcp.redact import redact

KEY = "Q" * 43 + "="
CONF = f"[Interface]\nPrivateKey = {KEY}\nAddress = 192.168.177.202/24\n\n[Peer]\nPublicKey = {KEY}\nPresharedKey = {KEY}\nEndpoint = x.myfritz.net:53056\n"
GLOBAL = [{"wg_public_key": KEY, "wg_mtu_mode": "automatic", "UID": "global6081"}]


def conn(uid, name, state="", wgtype="2", conf=CONF, **kw):
    c = {"UID": uid, "name": name, "state": state, "activated": "1", "wg_connection_type": wgtype,
         "remote_ip": "", "connected_since": "0", "wg_allowed_ips": "192.168.177.201/32",
         "wg_endpoint_own": "x.myfritz.net:53056", "wg_slave_config": conf, "wg_preshared_key": KEY,
         "wg_master_config": CONF, "wg_error_params": ""}
    c.update(kw)
    return c


class FakeApi:
    """Zustandsbehaftete Box: Liste, Anlegen, Löschen, Zwei-Faktor."""

    def __init__(self, conns=None, need_2fa=True, confirm_after=2, conf_after=0, rights_error=""):
        self.conns = list(conns or [])
        self.need_2fa, self.confirm_after, self.conf_after = need_2fa, confirm_after, conf_after
        self.rights_error = rights_error
        self.calls, self.polls, self.confirmed, self.started, self.cancelled = [], 0, False, False, False
        self.next_uid, self.list_calls_since_create = 6002, 0

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path == "generic/vpn" and method == "GET":
            out = []
            for c in self.conns:
                c = dict(c)
                if c.get("_pending"):
                    self.list_calls_since_create += 1
                    if self.list_calls_since_create <= self.conf_after:
                        c["wg_slave_config"] = ""
                out.append(c)
            return {"connection": out, "global": GLOBAL}
        if path == "generic/rights" and method == "PUT":
            if body.get("twofactor_auth_start"):
                self.started = True
            if body.get("twofactor_auth_cancel"):
                self.cancelled = True
            return {}
        if path == "generic/rights" and method == "GET":
            self.polls += 1
            if self.rights_error:
                return {"twofactor_auth_state": "", "twofactor_auth_start_error": self.rights_error}
            if self.confirm_after is not None and self.polls > self.confirm_after:
                self.confirmed = True
                return {"twofactor_auth_state": "", "twofactor_auth_active": "1"}
            return {"twofactor_auth_state": "button,dtmf;1234", "twofactor_auth_active": "1"}
        if method in ("POST", "DELETE"):
            if self.need_2fa and not self.confirmed:
                raise ApiError("2fa", 400, [3008, 2000])
            if method == "POST":
                uid = f"vpnconnection{self.next_uid}"
                self.conns.append(dict(conn(uid, body["name"]), _pending=True))
                return {"newUids": [{"newUid": uid, "path": "vpn/connection"}]}
            uid = path.rsplit("/", 1)[1]
            self.conns = [c for c in self.conns if c["UID"] != uid]
            return {}
        raise AssertionError(f"unerwartet: {method} {path}")


def clock():
    t = [0.0]
    return (lambda s: t.__setitem__(0, t[0] + s)), (lambda: t[0])


# --- lesen -----------------------------------------------------------------

def test_overview_zeigt_nur_wireguard_und_keine_schluessel():
    api = FakeApi([conn("vpnconnection6002", "iPhone", state="ready", remote_ip="46.0.0.1:6000",
                        connected_since="1796493481"),
                   conn("vpnconnection7", "Altes IPsec", wgtype="0", wg_allowed_ips="", wg_endpoint_own="")])
    out = wg.overview(api)
    assert "iPhone — 🟢 verbunden" in out and "von 46.0.0.1:6000" in out
    assert "IPsec" not in out
    assert KEY not in out and "PrivateKey" not in out


def test_overview_leer():
    assert wg.overview(FakeApi()) == "Keine WireGuard-Verbindung eingerichtet."


def test_unerwartete_struktur_wird_gemeldet():
    with pytest.raises(BoxError, match="Schnittstelle hat sich geändert"):
        wg.connections(lambda *a, **k: {"irgendwas": 1})


# --- Zwei-Faktor -------------------------------------------------------------

def test_zwei_faktor_bestaetigt_dann_wiederholt():
    api = FakeApi(confirm_after=2)
    sleep, now = clock()
    wg.with_two_factor(api, "DELETE", "generic/vpn/connection/x", sleep=sleep, now=now)
    assert api.started and api.confirmed
    assert [c[0] for c in api.calls].count("DELETE") == 2


def test_MUSS_ROT_ohne_bestaetigung_nichts_geaendert_und_abgebrochen():
    api = FakeApi([conn("vpnconnection6002", "iPhone")], confirm_after=None)
    sleep, now = clock()
    with pytest.raises(wg.TwoFactorError, match="Keine Bestätigung"):
        wg.delete(api, "iPhone", sleep=sleep, now=now, wait_s=10)
    assert api.cancelled
    assert [c["name"] for c in api.conns] == ["iPhone"]


def test_MUSS_ROT_active_allein_loest_keine_wiederholung_aus():
    """twofactor_auth_active=1 ohne vorheriges „wartet“ darf nicht als Bestätigung gelten."""
    api = FakeApi(confirm_after=None)
    api_get = api.__call__

    def fake(method, path, body=None):
        if path == "generic/rights" and method == "GET":
            return {"twofactor_auth_state": "", "twofactor_auth_active": "1"}
        return api_get(method, path, body)

    sleep, now = clock()
    with pytest.raises(wg.TwoFactorError):
        wg.with_two_factor(fake, "DELETE", "generic/vpn/connection/x", sleep=sleep, now=now, wait_s=6)
    assert [c[0] for c in api.calls].count("DELETE") == 1


def test_zwei_faktor_gesperrt():
    api = FakeApi(rights_error="92")
    sleep, now = clock()
    with pytest.raises(wg.TwoFactorError, match="abgelehnt"):
        wg.with_two_factor(api, "DELETE", "generic/vpn/connection/x", sleep=sleep, now=now)


def test_anderer_fehler_wird_nicht_als_zwei_faktor_behandelt():
    def api(method, path, body=None):
        raise ApiError("kaputt", 400, [2000])
    with pytest.raises(ApiError):
        wg.with_two_factor(api, "POST", "generic/vpn/connection", {})


# --- anlegen -----------------------------------------------------------------

def test_anlegen_schreibt_conf_und_qr_mit_0600(tmp_path):
    api = FakeApi(conf_after=2)
    sleep, now = clock()
    out = wg.create(api, tmp_path, "iPad alt", sleep=sleep, now=now)
    conf = tmp_path / "wireguard" / "iPad-alt.conf"
    qr = tmp_path / "wireguard" / "iPad-alt-qr.png"
    assert conf.read_text() == CONF
    assert qr.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    for p in (conf, qr):
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "wireguard").stat().st_mode) == 0o700
    assert KEY not in out and "PrivateKey" not in out
    post = [c for c in api.calls if c[0] == "POST"][-1][2]
    assert post["name"] == "iPad alt" and post["access_type"] == "4"
    assert post["wg_master_config"] == "" and post["wg_mastered_slave_config"] == ""


def test_MUSS_ROT_doppelter_name_wird_abgelehnt(tmp_path):
    api = FakeApi([conn("vpnconnection6002", "iPhone")])
    with pytest.raises(BoxError, match="schon"):
        wg.create(api, tmp_path, "iPhone")
    assert not any(c[0] == "POST" for c in api.calls)


def test_MUSS_ROT_ohne_downloadordner_kein_anlegen():
    api = FakeApi()
    with pytest.raises(BoxError, match="FRITZ_DOWNLOAD_DIR"):
        wg.create(api, None, "iPad")
    assert not any(c[0] == "POST" for c in api.calls)


def test_MUSS_ROT_ungueltiger_name(tmp_path):
    with pytest.raises(BoxError, match="Name"):
        wg.create(FakeApi(), tmp_path, "a/../../etc")


def test_keine_konfiguration_nach_wartezeit(tmp_path):
    api = FakeApi(conf_after=99)
    sleep, now = clock()
    with pytest.raises(BoxError, match="keine Client-Konfiguration"):
        wg.create(api, tmp_path, "iPad", sleep=sleep, now=now)
    assert not (tmp_path / "wireguard" / "iPad.conf").exists()


# --- löschen -----------------------------------------------------------------

def test_loeschen_nach_bestaetigung():
    api = FakeApi([conn("vpnconnection6002", "iPhone"), conn("vpnconnection6003", "iPad")])
    sleep, now = clock()
    out = wg.delete(api, "iPad", sleep=sleep, now=now)
    assert "gelöscht" in out and [c["name"] for c in api.conns] == ["iPhone"]
    assert ("DELETE", "generic/vpn/connection/vpnconnection6003", None) in api.calls


def test_MUSS_ROT_unbekannter_name_loescht_nichts():
    api = FakeApi([conn("vpnconnection6002", "iPhone")])
    with pytest.raises(BoxError, match="Keine"):
        wg.delete(api, "iphone")
    assert not any(c[0] == "DELETE" for c in api.calls)


# --- Schwärzung --------------------------------------------------------------

def test_redact_schwaerzt_wireguard_schluessel():
    out = redact(CONF)
    assert KEY not in out and "PrivateKey = ***" in out and "Endpoint = x.myfritz.net:53056" in out


def test_sabotage_ohne_filter_wuerde_ipsec_zeigen():
    """Gegenprobe: Der IPsec-Filter muss etwas wegnehmen, sonst prüft der Test nichts."""
    api = FakeApi([conn("a", "WG"), conn("b", "IPsec", wgtype="0", wg_allowed_ips="", wg_endpoint_own="")])
    assert len(api("GET", "generic/vpn")["connection"]) == 2
    assert [c["name"] for c in wg.connections(api)] == ["WG"]


def test_wireguard_mit_typ_null_wird_gezeigt():
    """Am Ist 06.12.2026 (FRITZ!OS 8.50): ALLE drei WireGuard-Verbindungen melden wg_connection_type "0".
    Der alte Filter (Typ != 0) zeigte erst eine, dann keine. Merkmal ist die Tunnel-IP, nicht der Typ."""
    api = FakeApi([conn("vpnconnection6002", "iPhone", state="ready", wgtype="0"),
                   conn("vpnconnection6004", "Macbook Air", wgtype="0", wg_allowed_ips="192.168.177.202/32"),
                   conn("vpnconnection6007", "Macbook", wgtype="0", wg_allowed_ips="192.168.177.203/32"),
                   conn("vpnconnection7", "Altes IPsec", wgtype="0", wg_allowed_ips="", wg_endpoint_own="")])
    assert [c["name"] for c in wg.connections(api)] == ["iPhone", "Macbook Air", "Macbook"]
    assert "WireGuard-Verbindungen (3)" in wg.overview(api)


def test_anlegen_mit_typ_null_erkennt_doppelten_namen():
    """Folge des alten Filters: find_by_name sah bestehende Verbindungen nicht → Doppelanlage möglich."""
    api = FakeApi([conn("vpnconnection6007", "Macbook", wgtype="0")])
    with pytest.raises(BoxError, match="schon"):
        wg.create(api, None, "Macbook")


class AutoStart(FakeApi):
    """FRITZ!OS 8.50 am Ist (06.12.2026): Der mit 3008 abgelehnte POST startet die Bestätigung SELBST
    (Box blinkt); ein zusätzliches PUT twofactor_auth_start antwortet HTTP 400 "busy".
    Der Bestätigungs-Status ist in generic/rights dabei NICHT sichtbar (state leer, active 0)."""

    def __init__(self, *a, press_after=None, **kw):
        super().__init__(*a, need_2fa=True, confirm_after=None, **kw)
        self.press_after, self.busy_seen = press_after, False

    def __call__(self, method, path, body=None):
        if path == "generic/rights" and method == "PUT" and body.get("twofactor_auth_start"):
            self.busy_seen = True
            raise ApiError("two-factor authentication busy", 400, [])
        if path == "generic/rights" and method == "GET":
            self.polls += 1
            if self.press_after is not None and self.polls > self.press_after:
                self.confirmed = True
            return {"twofactor_auth_state": "", "twofactor_auth_active": "0", "twofactor_auth_start_error": "0"}
        return super().__call__(method, path, body)


def test_zwei_faktor_selbst_gestartet_wartet_auf_taste(tmp_path):
    api = AutoStart([], press_after=5)
    sleep, now = clock()
    out = wg.create(api, tmp_path, "rauchtest", sleep=sleep, now=now)
    assert api.busy_seen and "angelegt" in out
    assert [c["name"] for c in wg.connections(api)] == ["rauchtest"]


def test_zwei_faktor_selbst_gestartet_ohne_taste_aendert_nichts(tmp_path):
    api = AutoStart([], press_after=None)
    sleep, now = clock()
    with pytest.raises(wg.TwoFactorError, match="Keine Bestätigung"):
        wg.create(api, tmp_path, "rauchtest", sleep=sleep, now=now)
    assert wg.connections(api) == []

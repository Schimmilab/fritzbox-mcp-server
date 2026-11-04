# tests/test_redact.py
from fritzbox_mcp.redact import redact


def test_sid_in_url():
    s = "http://192.168.178.1:49000/download.lua?path=/data/tam/rec/rec.0.000&sid=4f2a9c0e1b3d5a77"
    out = redact(s)
    assert "4f2a9c0e1b3d5a77" not in out and "sid=***" in out


def test_password_literal():
    assert "geheim123" not in redact("Fehler bei geheim123 beim Login", secrets=["geheim123"])


def test_url_credentials():
    assert "pw" not in redact("http://user:pw@fritz.box:49000/")


def test_empty_secret_ignored():
    assert redact("abc", secrets=[""]) == "abc"


# ---- Härtung ---------------------------------------------------------------------------------

import html
from urllib.parse import quote

import pytest


@pytest.mark.parametrize("text", [
    "x?sid=4f2a9c0e1b3d5a77&y=1",
    "x?SID=4F2A9C0E1B3D5A77",
    "x?Sid=4f2a9c0e1b3d5a77",
    "<SID>4f2a9c0e1b3d5a77</SID>",
    "<sid>4f2a9c0e1b3d5a77</sid>",
    '{"sid": "4f2a9c0e1b3d5a77"}',
    '{"SID":"4f2a9c0e1b3d5a77"}',
])
def test_sid_variants(text):
    out = redact(text)
    assert "4f2a9c0e1b3d5a77" not in out.lower() and "***" in out


def test_ssid_is_not_a_sid():
    for s in ["ssid=abc123", "ssid=deadbeef", '{"ssid": "cafe"}', "<SSID>beef</SSID>", "newssid=ab12"]:
        assert redact(s) == s, s


def test_sid_keeps_surrounding_text():
    assert redact("a&sid=4f2a9c0e1b3d5a77&b=2") == "a&sid=***&b=2"


def test_url_credentials_at_in_password():
    out = redact("http://u:p@ss123@fritz.box:49000/", secrets=[])
    assert out == "http://***@fritz.box:49000/"


def test_url_credentials_slash_in_password():
    out = redact("http://u:pa/ss@fritz.box/")
    assert out == "http://***@fritz.box/"


def test_url_without_credentials_untouched():
    for s in ["http://fritz.box:49000/path?x=a@b", "https://fritz.box/", "ftp://host:21/x", "mail me@x.de"]:
        assert redact(s) == s, s


def test_secrets_longest_first():
    # Kurzes Geheimnis ist Teilstück des langen: sonst bliebe ein Rest des langen stehen
    out = redact("pw=geheim123xyz", secrets=["geheim", "geheim123xyz"])
    assert out == "pw=***"


def test_secret_url_encoded_variant():
    pw = "pa ss/w&rd@1"
    out = redact(f"GET /x?p={quote(pw, safe='')} und roh {pw}", secrets=[pw])
    assert quote(pw, safe="") not in out and pw not in out


def test_secret_xml_escaped_variant():
    pw = "a<b>&\"c'd"
    out = redact(f"<Password>{html.escape(pw)}</Password>", secrets=[pw])
    assert html.escape(pw) not in out and "a&lt;b" not in out


def test_short_secrets_ignored():
    # unter 4 Zeichen würde 'box' auch fritz.box zerschießen
    assert redact("http://fritz.box/", secrets=["box"]) == "http://fritz.box/"
    assert redact("abc abc", secrets=["abc"]) == "abc abc"
    assert redact("abcd", secrets=["abcd"]) == "***"


def test_harmless_text_byte_identical():
    s = ("Internetverbindung wurde erfolgreich hergestellt. IP-Adresse: 192.168.0.115, "
         "WLAN 2,4 GHz, Kanal 36, Rate 57600/23227 kbit/s, ssid=Heim, 03.11.26 23:59:55 [3 Meldungen], "
         "Umlaute äöüß € und\ttabs\n")
    assert redact(s, secrets=["geheim123"]) == s

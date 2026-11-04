# tests/test_anonymize.py
"""Anonymisierung: jede Regel mit Positivfall UND Muss-bleibt-Fall."""
import hashlib
import re
from pathlib import Path

import pytest

import anonymize as anon


@pytest.fixture(autouse=True)
def frisch():
    anon.reset(b"\x01" * 32)
    yield


MAC_PSEUDO = re.compile(r"^02(:[0-9a-f]{2}){5}$")


# ---- 1. MAC-Pseudonyme -------------------------------------------------------

def test_mac_pseudonym_form():
    out = anon.scrub("aa:bb:cc:dd:ee:ff")
    assert MAC_PSEUDO.match(out), out


def test_mac_not_the_old_sha1_scheme():
    old = "02:" + ":".join(hashlib.sha1(b"AA:BB:CC:DD:EE:FF").hexdigest()[:10].upper()[i:i + 2] for i in range(0, 10, 2))
    assert anon.scrub("AA:BB:CC:DD:EE:FF").lower() != old.lower()


def test_mac_four_spellings_one_pseudonym():
    spellings = ["AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff", "Aa:bB:Cc:dD:Ee:fF"]
    outs = {anon.scrub(s) for s in spellings}
    assert len(outs) == 1
    assert MAC_PSEUDO.match(outs.pop())


def test_mac_bare_12hex_gives_same_pseudonym_via_pseudo():
    assert anon.pseudo("mac", "aabbccddeeff") == anon.pseudo("mac", "AA-BB-CC-DD-EE-FF")


def test_mac_different_secrets_different_pseudonyms():
    anon.reset(b"\x01" * 32)
    a = anon.scrub("aa:bb:cc:dd:ee:ff")
    anon.reset(b"\x02" * 32)
    b = anon.scrub("aa:bb:cc:dd:ee:ff")
    assert a != b


def test_mac_same_secret_stable():
    anon.reset(b"\x05" * 32)
    a = anon.scrub("aa:bb:cc:dd:ee:ff")
    anon.reset(b"\x05" * 32)
    assert anon.scrub("aa:bb:cc:dd:ee:ff") == a


def test_secret_is_random_per_import():
    assert isinstance(anon._SECRET, bytes) and len(anon._SECRET) == 32


def test_different_macs_different_pseudonyms():
    assert anon.scrub("aa:bb:cc:dd:ee:01") != anon.scrub("aa:bb:cc:dd:ee:02")


def test_mac_in_sentence_replaced_and_original_gone():
    out = anon.scrub("Gerät aa:bb:cc:dd:ee:ff verbunden, Gateway 192.168.0.1")
    assert "aa:bb" not in out and "192.168.0.1" in out


def test_non_mac_stay():
    for s in ["23:59:55", "17:10:21", "03.11.26 05:48:27", "uid 4f2a9c0e1b3d5a77", "aabbccddeeff", "12:34:56:78"]:
        assert anon.scrub(s) == s, s


# ---- 2. SEP-Gerätenamen ----------------------------------------------------------

def test_sep_name_replaced_keeps_prefix():
    out = anon.scrub("SEP001122334455")
    assert re.fullmatch(r"SEP02[0-9A-F]{10}", out), out
    assert "001122334455" not in out


def test_sep_matches_mac_pseudonym():
    mac = anon.scrub("00:11:22:33:44:55").replace(":", "").upper()
    assert anon.scrub("SEP001122334455") == "SEP" + mac


def test_sep_must_stay():
    for s in ["SEPARATOR", "SEP12345", "SEPT 2026", "SEP00112233445566"]:
        assert anon.scrub(s) == s, s


def test_arbitrary_12hex_not_a_mac():
    for s in ["4f2a9c0e1b3d", "deadbeef0123", "id=0123456789ab"]:
        assert anon.scrub(s) == s, s


# ---- 3. LineID und PoP ------------------------------------------------------------

def test_lineid_and_pop():
    s = "Breitband-PoP: esl9999test001, LineID: TESTISP.DEU.XXXX.ABCDE"
    out = anon.scrub(s)
    assert "esl9999" not in out and "ABCDE" not in out and "TESTISP" not in out
    assert "pop-1" in out and "LineID: LINEID-1" in out


def test_lineid_other_provider_formats():
    out = anon.scrub("Anmeldung (LineID: TNET/12345-abc), danach LineID: xyz789 ok")
    assert "12345" not in out and "xyz789" not in out
    assert "(LineID: LINEID-1)" in out and "LineID: LINEID-2 ok" in out


def test_lineid_same_value_same_pseudonym():
    out = anon.scrub("LineID: A1, LineID: A1")
    assert out == "LineID: LINEID-1, LineID: LINEID-1"


def test_pop_same_token_same_pseudonym():
    out = anon.scrub("esl9999abc und esl9999abc und esl9998xyz")
    assert out == "pop-1 und pop-1 und pop-2"


def test_lineid_pop_must_stay():
    for s in ["Line ID fehlt", "Vesla 3", "Tesla0001abc", "LineID unbekannt"]:
        assert anon.scrub(s) == s, s


# ---- 4. Namens-Schlüssel -------------------------------------------------------------

@pytest.mark.parametrize("key", ["NewName", "NewSSID", "HostName", "NewX_AVM-DE_FriendlyName", "device", "Device",
                                 "device_name", "ssid", "name"])
def test_name_keys_pseudonymised(key):
    out = anon.scrub({key: "Wohnzimmer-Geheim"})
    assert re.fullmatch(r"name-\d+", out[key]), out


def test_name_same_value_same_pseudonym():
    out = anon.scrub([{"name": "Foo"}, {"hostname": "Foo"}, {"name": "Bar"}])
    assert out[0]["name"] == out[1]["hostname"] != out[2]["name"]


def test_lldp_name_with_sep():
    out = anon.scrub({"device_name_lldp": "SEP001122334455"})
    assert re.fullmatch(r"SEP02[0-9A-F]{10}", out["device_name_lldp"])


def test_lldp_name_plain():
    out = anon.scrub({"device_name_lldp": "mein-switch"})
    assert re.fullmatch(r"name-\d+", out["device_name_lldp"])


def test_model_and_manufacturer_stay():
    d = {"device_model": "FRITZ!Box 7690", "device_manufacturer": "AVM", "uid": "n-1", "device_class": "ROUTER"}
    assert anon.scrub(d) == d


def test_empty_and_none_names_stay():
    assert anon.scrub({"name": "", "ssid": None}) == {"name": "", "ssid": None}


# ---- 5. Freitext --------------------------------------------------------------------------

def test_known_names_replaced_in_freetext():
    data = {
        "hosts": [{"name": "wohnzimmer-tv"}],
        "log": ["12:00:00 Gerät wohnzimmer-tv hat sich angemeldet.", "x wohnzimmer-tv2 bleibt", "Wohnzimmer-TV, ok"],
    }
    out = anon.anonymize(data)
    p = out["hosts"][0]["name"]
    assert out["log"][0] == f"12:00:00 Gerät {p} hat sich angemeldet."
    assert out["log"][1] == "x wohnzimmer-tv2 bleibt"
    assert out["log"][2] == f"{p}, ok"


def test_short_names_not_replaced_in_freetext():
    out = anon.anonymize({"hosts": [{"name": "tv"}], "log": ["tv läuft"]})
    assert out["log"] == ["tv läuft"]


def test_bracketed_host_tag():
    out = anon.anonymize({"log": ["03.11.26 23:59:55 [repeaterwohnzimmer3] WLAN erhöht. [3 Meldungen seit 02.11.26 23:40:48]"]})
    line = out["log"][0]
    assert "repeaterwohnzimmer3" not in line
    assert re.search(r"\[name-\d+\] WLAN erhöht", line)
    assert "[3 Meldungen seit 02.11.26 23:40:48]" in line


def test_bracketed_tag_same_name_same_pseudonym_as_structure():
    out = anon.anonymize({"hosts": [{"name": "repeater1"}], "log": ["[repeater1] x"]})
    assert out["log"][0] == f"[{out['hosts'][0]['name']}] x"


def test_names_found_in_a_later_key_still_replace_earlier_strings():
    out = anon.anonymize({"log": ["Gerät abcdefg verbunden"], "hosts": [{"name": "abcdefg"}]})
    assert "abcdefg" not in out["log"][0]


# ---- 6. Zugangsdaten -------------------------------------------------------------------------

def test_credentials_removed_everywhere():
    data = {"a": "Login geheim123pw fehlgeschlagen für benutzerx", "b": ["http://benutzerx:geheim123pw@fritz.box/"]}
    out = anon.anonymize(data, secrets=["benutzerx", "geheim123pw"])
    flat = str(out)
    assert "geheim123pw" not in flat and "benutzerx" not in flat


def test_sid_uses_redact_form():
    out = anon.anonymize({"u": "download.lua?path=/x&sid=4f2a9c0e1b3d5a77"})
    assert out["u"].endswith("sid=***")
    assert "FIXTURESID" not in str(out)


def test_no_local_sid_regex():
    src = (Path(anon.__file__)).read_text()
    assert "sid=" not in src.replace("sid=***", "")


def test_harmless_text_stays():
    d = {"x": "Alles in Ordnung, ssid=Heim bleibt, Kanal 36"}
    # ssid= ohne Hex-Wert wird von redact nicht berührt
    assert anon.anonymize(d)["x"] == d["x"]


# ---- 7. IPv6 ----------------------------------------------------------------------------------

def test_ipv6_prefix_length_kept():
    out = anon.scrub("Präfix 2a01:1234:5678::/56 und Adresse 2a01:1234:5678:1:aaaa:bbff:fecc:dd01/64")
    assert re.search(r"2001:db8::\d+/56 ", out), out
    assert out.endswith("/64") and "2a01" not in out
    assert "ff:fe" not in out


def test_ipv6_ula_covered():
    for a in ["fd12:3456:789a::1", "fc00::5", "fdab:cdef:1234:5678::9"]:
        out = anon.scrub(f"IP {a}/48")
        assert out.startswith("IP fd00:db8::") and out.endswith("/48"), out
        assert a not in out


def test_ipv6_link_local_without_mac_leak():
    out = anon.scrub("fe80::1a2b:3cff:fe4d:5e6f")
    assert re.fullmatch(r"fe80::\d+", out), out


def test_ipv6_no_double_double_colon():
    for s in ["2a01:1:2::", "2a01:1:2::/64", "2a01:1:2:3:4:5:6:7", "Adresse: 2a01:db9:1::5."]:
        out = anon.scrub(s)
        assert out.count("::") <= 1, out
        assert "2a01" not in out


def test_ipv6_same_address_same_pseudonym_and_doc_forms_stable():
    out = anon.scrub("2a01:1::5 und 2a01:1::5")
    a, b = out.split(" und ")
    assert a == b
    assert anon.scrub("2001:db8::12") == "2001:db8::12"
    assert anon.scrub("fe80::12") == "fe80::12"


def test_ipv6_must_stay():
    for s in ["23:59:55", "Zeit 05:48:27 Uhr", "Verhältnis 2000:1", "2412000"]:
        assert anon.scrub(s) == s, s


# ---- IPv4 --------------------------------------------------------------------------------------

def test_ipv4_public_replaced():
    out = anon.scrub("WAN 84.123.45.67, DNS 84.123.45.68 und 84.123.45.67")
    assert "84.123" not in out
    assert out.count("203.0.113.1") == 2


def test_ipv4_cgnat_replaced():
    assert "100.64" not in anon.scrub("IP 100.64.1.1")


def test_ipv4_must_stay():
    for s in ["192.168.0.115", "10.0.0.1", "127.0.0.1", "172.16.5.4", "169.254.1.1", "255.255.255.0",
              "203.0.113.9", "FRITZ!OS 285.08.50", "0.0.0.0"]:
        assert anon.scrub(s) == s, s


# ---- 8. Rufnummern -----------------------------------------------------------------------------

def test_phone_xml_tags_and_freetext():
    out = anon.scrub("<Name>Max</Name><Number>0711123456</Number> und Anruf von 0171123456 und +4917112345678")
    assert "Max" not in out and "0711123456" not in out and "0171123456" not in out and "+49171" not in out


def test_phone_comma_list():
    out = anon.scrub({"NewPhoneNumbers": "0711123456, 0711654321"})["NewPhoneNumbers"]
    assert out == "0999000001,0999000002"


def test_phone_with_spaces_and_slash():
    for s in ["+49 711 1234567", "0711/123 45", "0711 123-456", "+49 (0) 711 123456", "0711 / 1234567"]:
        out = anon.scrub(f"Anruf {s} ok")
        assert re.fullmatch(r"Anruf 09990\d{5} ok", out), (s, out)


def test_phone_sentence_end_period():
    assert re.fullmatch(r"Nr 09990\d{5}\.", anon.scrub("Nr 0711 1234567."))


def test_phone_pseudonumbers_stay():
    assert anon.scrub("0999000001 über Anbieter") == "0999000001 über Anbieter"


def test_provider_domain_after_ueber():
    out = anon.scrub("Internettelefonie mit 0999000001 über Beispiel.de war nicht erfolgreich")
    assert "Beispiel" not in out
    assert out == "Internettelefonie mit 0999000001 über anbieter-1 war nicht erfolgreich"
    anon.reset()
    out = anon.scrub("über sipgate.de und über Beispiel.de und über www.andere.com")
    assert out == "über anbieter-1 und über anbieter-2 und über anbieter-3"


def test_provider_domain_must_stay():
    for s in ["über Nacht", "über anbieter-1", "über 192.168.0.1", "über das Netz.Danach", "Das geht über Ende.Nächster Satz",
              "über anbieter-1"]:
        assert anon.scrub(s) == s, s


def test_phone_must_stay():
    for s in ["Frequenz 2412000 kHz", "23:59:55", "03.11.26 17:10:21", "03-11-2026 17:10", "03/11/26 17:10",
              "0:02", "0 / 0 kbit/s", "57600/23227 kbit/s", "Id 3707", "uid 4f2a9c0e1b3d5a77", "192.168.0.115",
              "[3 Meldungen seit 02.11.26 23:40:48]", "Port 40", "0711 12", "5 12345"]:
        assert anon.scrub(s) == s, s


# ---- Ende-zu-Ende -----------------------------------------------------------------------------------

def test_docstring_mentions_private_ips_stay():
    assert "unverändert" in anon.__doc__ and "203.0.113" in anon.__doc__


def test_module_has_no_network_imports():
    src = Path(anon.__file__).read_text()
    assert "fritzconnection" not in src and "urllib.request" not in src


def test_interface_names_kept():
    import anonymize as a
    out = a.anonymize({"nodes": [{"device_name": "Mein-PC", "node_interfaces": [{"name": "AP:2G:0"}, {"name": "LAN:1"}]}]})
    ifs = out["nodes"][0]["node_interfaces"]
    assert [i["name"] for i in ifs] == ["AP:2G:0", "LAN:1"]
    assert out["nodes"][0]["device_name"] != "Mein-PC"  # Gegenprobe: Gerätename wird weiter pseudonymisiert


def test_hostname_without_colon_still_pseudonymised():
    import anonymize as a
    assert a.anonymize({"name": "NAS"})["name"] != "NAS"


def test_interface_name_with_mac_is_scrubbed():
    import anonymize as a
    out = a.anonymize({"node_interfaces": [{"name": "AP_MLD_FE:23:A2:6B:F3:C0"}]})["node_interfaces"][0]["name"]
    assert out.startswith("AP_MLD_") and "FE:23:A2:6B:F3:C0" not in out

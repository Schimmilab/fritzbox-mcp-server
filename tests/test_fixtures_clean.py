# tests/test_fixtures_clean.py
"""Wächter über die eingecheckten Fixtures: nichts Personenbezogenes darf drinstehen.

find_leaks() ist bewusst unabhängig von tools/anonymize.py geschrieben: ein Wächter, der die
Annahmen der Anonymisierung teilt, findet genau das nicht, was sie übersieht.
Die Funde nennen Art und Ort, nur einen maskierten Ausschnitt, nie den vollen Wert.
"""
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path

import pytest

FIXTURES = sorted((Path(__file__).parent / "fixtures").glob("*.json"))

HEX = "0-9A-Fa-f"
MAC_SEP = re.compile(rf"(?<![{HEX}])[{HEX}]{{2}}([:-])(?:[{HEX}]{{2}}\1){{4}}[{HEX}]{{2}}(?![{HEX}])")
MAC_DOT = re.compile(rf"(?<![{HEX}])[{HEX}]{{4}}\.[{HEX}]{{4}}\.[{HEX}]{{4}}(?![{HEX}])")
SEP = re.compile(rf"SEP([{HEX}]{{12}})")
LINEID = re.compile(r"LineID:(?!\s*LINEID-)")
POP = re.compile(r"\besl[0-9a-z]{4,}", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
IPV6_CAND = re.compile(r"(?<![0-9A-Za-z:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,}(?![0-9A-Za-z:])")
PHONE = re.compile(r"(?<![\w.:/+])[+0]\d[\d ()/-]*")
SID = re.compile(r"sid=(?!\*\*\*)[0-9a-fA-F]+", re.I)


def _mask(v: str) -> str:
    return f"{v[:2]}...({len(v)} Zeichen)"


def _ipv6_leak(cand: str) -> bool:
    if "::" not in cand and cand.count(":") != 7:
        return False  # Uhrzeiten, MAC-Pseudonyme u. ä.
    try:
        ipaddress.IPv6Address(cand)
    except ValueError:
        return False
    low = cand.lower()
    if "ff:fe" in low or "fffe" in low:
        return True
    return not (low.startswith(("2001:db8:", "fd00:db8:")) or re.fullmatch(r"fe80::\d{1,4}", low) is not None)


def _ipv4_leak(cand: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(cand)
    except ValueError:
        return False
    harmless = (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified)
    return not harmless


def _phone_leak(m: re.Match) -> bool:
    run = m.group(0).rstrip(" ()/-")
    digits = re.sub(r"\D", "", run)
    separated = bool(re.search(r"\D", run.lstrip("+")))
    if len(digits) < (7 if separated else 6):
        return False
    if re.match(r"\w|[.:]\d", m.string[m.end():m.end() + 2]) and m.group(0) == run:
        return False  # Teil eines längeren Tokens, Zeitstempels o. ä.
    if re.match(r"\d{1,2}[-/]\d{1,2}[-/]\d{2,4}", run):
        return False  # Datum
    return not (digits.startswith("09990") and not run.startswith("+"))


def _scan(s: str):
    for m in MAC_SEP.finditer(s):
        if not re.sub(r"\W", "", m.group(0)).lower().startswith("02"):
            yield "mac", m.group(0)
    for m in MAC_DOT.finditer(s):
        if not m.group(0).lower().startswith("02"):
            yield "mac", m.group(0)
    for m in SEP.finditer(s):
        if not m.group(1).startswith("02"):
            yield "sep", m.group(0)
    for m in LINEID.finditer(s):
        yield "lineid", s[m.start():m.end() + 8]
    for m in POP.finditer(s):
        yield "pop", m.group(0)
    for m in IPV6_CAND.finditer(s):
        if _ipv6_leak(m.group(0)):
            yield "ipv6", m.group(0)
    for m in IPV4.finditer(s):
        if _ipv4_leak(m.group(0)):
            yield "ipv4", m.group(0)
    for m in PHONE.finditer(s):
        if _phone_leak(m):
            yield "phone", m.group(0).strip()
    for m in SID.finditer(s):
        yield "sid", m.group(0)


def find_leaks(obj, path: str = "$") -> list[str]:
    """Alle Strings (Schlüssel UND Werte, rekursiv) prüfen. Rückgabe: 'art @ ort: ausschnitt'."""
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                found += [f"{kind} @ {path}[key]: {_mask(val)}" for kind, val in _scan(k)]
            found += find_leaks(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            found += find_leaks(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        found += [f"{kind} @ {path}: {_mask(val)}" for kind, val in _scan(obj)]
    return found


def _kinds(findings: list[str]) -> Counter:
    return Counter(f.split(" @ ")[0] for f in findings)


# ---- Negativkontrolle: der Wächter MUSS rot werden können -------------------------------------

PLANTED = {
    "mac": "Gerät aa:bb:cc:dd:ee:ff gefunden",
    "sep": "LLDP SEP001122334455",
    "lineid": "Anmeldung, LineID: TESTISP.DEU.XXXX.ABCDE",
    "pop": "Breitband-PoP: esl9999test001",
    "ipv6": "Adresse 2a01:1234:5678:1:aaaa:bbff:fecc:dd01",
    "ipv4": "WAN 84.123.45.67",
    "phone": "Anruf von +49 711 1234567",
    "sid": "download.lua?sid=4f2a9c0e1b3d5a77",
}

CLEAN = {
    "mac": "02:3a:4b:5c:6d:7e",
    "sep": "SEP02ABCDEF0123",
    "lineid": "LineID: LINEID-1, pop-1",
    "ipv6": ["2001:db8::12/56", "fd00:db8::3", "fe80::7", "23:59:55"],
    "ipv4": ["192.168.0.115", "10.0.0.1", "203.0.113.9", "255.255.255.0", "169.254.1.1"],
    "phone": ["0999000001", "Frequenz 2412000 kHz", "03.11.26 17:10:21", "03-11-2026 17:10", "0:02", "Id 3707"],
    "sid": "sid=***",
    "misc": {"uid": "n-1", "hash": "4f2a9c0e1b3d5a77", "model": "FRITZ!Box 7690", "rate": "57600/23227 kbit/s"},
}


def test_negative_control_each_planted_leak_found_once():
    findings = find_leaks({"a": list(PLANTED.values())})
    assert _kinds(findings) == Counter({k: 1 for k in PLANTED}), findings


@pytest.mark.parametrize("kind", sorted(PLANTED))
def test_negative_control_single_kind(kind):
    assert _kinds(find_leaks(PLANTED[kind])) == Counter({kind: 1})


@pytest.mark.parametrize("spelling", ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff"])
def test_negative_control_mac_spellings(spelling):
    assert _kinds(find_leaks(f"x {spelling} y")) == Counter({"mac": 1})


def test_negative_control_leak_in_key_and_xml_string():
    assert _kinds(find_leaks({"aa:bb:cc:dd:ee:ff": 1})) == Counter({"mac": 1})
    assert _kinds(find_leaks("<Item><Number>0711123456</Number></Item>")) == Counter({"phone": 1})


def test_clean_object_has_no_findings():
    assert find_leaks(CLEAN) == []


def test_findings_never_contain_full_value():
    assert not any("ABCDE" in f or "4f2a9c0e1b3d5a77" in f for f in find_leaks(PLANTED))


# ---- Die eigentliche Prüfung der eingecheckten Fixtures ---------------------------------------

@pytest.mark.fixtures
@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda p: p.name)
def test_fixture_is_clean(fixture):
    findings = find_leaks(json.loads(fixture.read_text()))
    assert not findings, f"{fixture.name}: {len(findings)} Fund(e) {dict(_kinds(findings))}\n" + "\n".join(findings[:20])

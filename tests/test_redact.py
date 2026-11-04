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

# tests/test_format_misc.py
from fritzbox_mcp import format as f


def test_log_filter_keyword(fx):
    lines = fx("log")
    word = lines[0].split()[-1]
    out = f.log(lines, keyword=word, limit=5)
    assert word in out and len(out.splitlines()) <= 5


def test_log_since_excludes_old(fx):
    assert f.log(fx("log"), since="2099-01-01") == "Keine passenden Protokollzeilen."


def test_log_since_real_date(fx):
    lines = fx("log")
    out = f.log(lines, since="2026-11-01", limit=1000).splitlines()
    assert out and all(l[6:8] == "26" and l[3:5] == "11" for l in out)
    assert any(l.startswith("04.11.26") for l in out)
    assert not any(l.startswith("30.10.26") for l in out)


def test_dsl(fx):
    out = f.dsl(fx("dsl"))
    assert "Sync" in out and "Marge" in out and "CRC" in out


def test_dsl_units(fx):
    # Fixture: Marge 70/90, Dämpfung 290/220 in 0,1 dB
    out = f.dsl(fx("dsl"))
    assert "Marge ↓ 9.0 / ↑ 7.0 dB" in out and "Dämpfung ↓ 22.0 / ↑ 29.0 dB" in out


def test_hosts_active_filter(fx):
    out = f.hosts(fx("hosts"), only_active=True)
    assert "inaktiv" not in out


def test_calls_filter_missed(fx):
    out = f.calls(fx("calls"), kind="verpasst", limit=10)
    assert all("verpasst" in l for l in out.splitlines()[1:]) or "Keine" in out


def test_calls_voicemail_detected_by_path(fx):
    out = f.calls(fx("calls"), kind="AB", limit=10)
    assert out.startswith("3 Anrufe (AB)")


def test_tam_messages(fx):
    out = f.tam(fx("tam_info"), fx("tam_messages"))
    assert "Anrufbeantworter" in out and "FIXTURESID0000" not in out


def test_rights_admin_warning(fx):
    out = f.rights("FRITZ!Box 7690", "8.50", fx("rights"), write_enabled=False)
    assert "BoxAdmin" in out
    if "readwrite" in fx("rights"):
        assert "Hinweis" in out


def test_calls_suppressed_caller_not_own_number():
    from fritzbox_mcp import format as fmt
    c = {"Id": "3676", "Type": "2", "Called": "0999000002", "Caller": None, "CalledNumber": "0999000002",
         "Name": None, "Date": "04.09.26 19:40", "Duration": "0:00"}
    out = fmt.calls([c])
    assert "unterdrückt" in out and "0999000002" not in out

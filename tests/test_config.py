# tests/test_config.py
import pytest
from fritzbox_mcp import config as cfg


def env(**kw):
    base = {"FRITZ_USER": "leser", "FRITZ_PASSWORD": "geheim"}
    base.update(kw)
    return base


def test_defaults():
    c = cfg.load(env())
    assert c.address == "fritz.box"
    assert c.user == "leser" and c.password == "geheim"
    assert c.write is False and c.write_critical is False
    assert c.download_dir is None


@pytest.mark.parametrize("val", ["1", "true", "TRUE", "yes", "Yes"])
def test_write_truthy(val):
    assert cfg.load(env(FRITZ_WRITE=val)).write is True


@pytest.mark.parametrize("val", ["", "0", "false", "no", "nein", "2"])
def test_write_falsy(val):
    assert cfg.load(env(FRITZ_WRITE=val)).write is False


def test_critical_needs_write():
    # Muss-rot: kritisch ohne FRITZ_WRITE bleibt aus
    assert cfg.load(env(FRITZ_WRITE_CRITICAL="1")).write_critical is False
    assert cfg.load(env(FRITZ_WRITE="1", FRITZ_WRITE_CRITICAL="1")).write_critical is True


def test_missing_user_raises():
    with pytest.raises(cfg.ConfigError, match="FRITZ_USER"):
        cfg.load({"FRITZ_PASSWORD": "x"})


def test_keychain_fallback(monkeypatch):
    monkeypatch.setattr(cfg, "_keychain", lambda service, account: "aus-keychain")
    c = cfg.load({"FRITZ_USER": "leser", "FRITZ_KEYCHAIN_SERVICE": "fritz-tr064"})
    assert c.password == "aus-keychain"


def test_missing_password_raises(monkeypatch):
    monkeypatch.setattr(cfg, "_keychain", lambda service, account: None)
    with pytest.raises(cfg.ConfigError, match="FRITZ_PASSWORD"):
        cfg.load({"FRITZ_USER": "leser"})


def test_download_dir(tmp_path):
    c = cfg.load(env(FRITZ_DOWNLOAD_DIR=str(tmp_path)))
    assert c.download_dir == tmp_path


def test_repr_hides_password():
    assert "geheim" not in repr(cfg.load(env()))


# ---- Keychain / Adresse -----------------------------------------------------------------------

import subprocess
from types import SimpleNamespace


def _darwin(monkeypatch):
    monkeypatch.setattr(cfg.sys, "platform", "darwin")


def test_keychain_call_arguments(monkeypatch):
    _darwin(monkeypatch)
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["kw"] = cmd, kw
        assert cmd[:2] == ["security", "find-generic-password"]
        assert cmd[cmd.index("-s") + 1] == "fritz-tr064"
        assert cmd[cmd.index("-a") + 1] == "leser"
        assert "-w" in cmd
        return SimpleNamespace(returncode=0, stdout="pw\n")

    monkeypatch.setattr(cfg.subprocess, "run", fake_run)
    assert cfg._keychain("fritz-tr064", "leser") == "pw"
    assert seen["kw"]["timeout"] == 5


def test_keychain_timeout_returns_none(monkeypatch):
    _darwin(monkeypatch)

    def boom(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 5)

    monkeypatch.setattr(cfg.subprocess, "run", boom)
    assert cfg._keychain("s", "a") is None


def test_keychain_missing_binary_returns_none(monkeypatch):
    _darwin(monkeypatch)

    def boom(cmd, **kw):
        raise FileNotFoundError("security")

    monkeypatch.setattr(cfg.subprocess, "run", boom)
    assert cfg._keychain("s", "a") is None


def test_keychain_nonzero_returns_none(monkeypatch):
    _darwin(monkeypatch)
    monkeypatch.setattr(cfg.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=44, stdout="x\n"))
    assert cfg._keychain("s", "a") is None


def test_keychain_only_single_trailing_newline_stripped(monkeypatch):
    _darwin(monkeypatch)
    monkeypatch.setattr(cfg.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="  pa ss  \n"))
    assert cfg._keychain("s", "a") == "  pa ss  "
    monkeypatch.setattr(cfg.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="pw\n\n"))
    assert cfg._keychain("s", "a") == "pw\n"


def test_keychain_empty_returns_none(monkeypatch):
    _darwin(monkeypatch)
    monkeypatch.setattr(cfg.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="\n"))
    assert cfg._keychain("s", "a") is None


def test_keychain_not_on_other_platforms(monkeypatch):
    monkeypatch.setattr(cfg.sys, "platform", "linux")
    monkeypatch.setattr(cfg.subprocess, "run", lambda *a, **k: pytest.fail("darf nicht laufen"))
    assert cfg._keychain("s", "a") is None


def test_load_passes_service_and_user_to_keychain(monkeypatch):
    def fake(service, account):
        assert (service, account) == ("fritz-tr064", "leser")
        return "aus-keychain"

    monkeypatch.setattr(cfg, "_keychain", fake)
    assert cfg.load({"FRITZ_USER": "leser", "FRITZ_KEYCHAIN_SERVICE": "fritz-tr064"}).password == "aus-keychain"


@pytest.mark.parametrize("val", ["", " ", "\t\n", "   "])
def test_blank_address_falls_back_to_default(val):
    assert cfg.load(env(FRITZ_ADDRESS=val)).address == "fritz.box"


def test_address_is_stripped():
    assert cfg.load(env(FRITZ_ADDRESS=" 192.168.178.1 ")).address == "192.168.178.1"

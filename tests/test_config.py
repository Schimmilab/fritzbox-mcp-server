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

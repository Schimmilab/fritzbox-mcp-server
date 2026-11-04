# tests/test_box.py
import pytest
from fritzconnection.core.exceptions import FritzAuthorizationError, FritzServiceError, FritzConnectionException
from fritzbox_mcp.box import Box, BoxError
from fritzbox_mcp.config import Config

CFG = Config(address="fritz.box", user="leser", password="geheim", download_dir=None, write=False, write_critical=False)


class FakeFC:
    def __init__(self, exc=None, result=None):
        self.exc, self.result = exc, result or {}
        self.modelname, self.system_version = "FRITZ!Box 7690", "8.50"

    def call_action(self, service, action, **kw):
        if self.exc:
            raise self.exc
        return self.result


def test_lazy_connection_created_once():
    made = []
    box = Box(CFG, factory=lambda c: made.append(1) or FakeFC())
    box.fc; box.fc
    assert made == [1]


def test_auth_error_german_no_secret():
    box = Box(CFG, factory=lambda c: FakeFC(exc=FritzAuthorizationError("401 for geheim")))
    with pytest.raises(BoxError) as e:
        box.action("DeviceInfo1", "GetInfo")
    assert "Anmeldung" in str(e.value) and "geheim" not in str(e.value)


def test_service_missing():
    box = Box(CFG, factory=lambda c: FakeFC(exc=FritzServiceError("no X")))
    with pytest.raises(BoxError, match="nicht verfügbar"):
        box.action("X_AVM-DE_TAM1", "GetInfo")


def test_unreachable():
    def boom(c):
        raise FritzConnectionException("timeout")
    with pytest.raises(BoxError, match="nicht erreichbar"):
        Box(CFG, factory=boom).fc


def test_action_passthrough():
    box = Box(CFG, factory=lambda c: FakeFC(result={"NewX": 1}))
    assert box.action("S1", "A") == {"NewX": 1}

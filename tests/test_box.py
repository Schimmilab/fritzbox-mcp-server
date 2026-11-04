# tests/test_box.py
import pytest
import requests
from fritzconnection.core.exceptions import (FritzAuthorizationError, FritzServiceError, FritzConnectionException,
                                            FritzArrayIndexError, FritzArgumentValueError)
from fritzbox_mcp.box import Box, BoxError, BoxArgumentError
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


class Lib:
    """Wie eine fritzconnection-Bibliotheksklasse: Methode UND Property rufen fc.call_action."""
    def __init__(self, fc, **kw):
        self.fc = fc

    def get_thing(self):
        return self.fc.call_action("S1", "A")

    @property
    def prop(self):
        return self.fc.call_action("S1", "B")


@pytest.mark.parametrize("exc,match", [
    (FritzAuthorizationError("401 for geheim"), "Anmeldung abgelehnt"),
    (FritzServiceError("x"), "nicht verfügbar"),
    (FritzConnectionException("timeout"), "Verbindung"),
    (OSError("geheim down"), "Verbindung"),
    (requests.exceptions.ReadTimeout("geheim sid=abcdef0123"), "Verbindung"),
])
def test_lib_method_and_property_translate(exc, match):
    lib = Box(CFG, factory=lambda c: FakeFC(exc=exc)).lib(Lib)
    for access in (lambda: lib.get_thing(), lambda: lib.prop):
        with pytest.raises(BoxError, match=match) as e:
            access()
        assert "geheim" not in str(e.value) and "abcdef0123" not in str(e.value)


def test_lib_passthrough_and_ctor_kwargs():
    lib = Box(CFG, factory=lambda c: FakeFC(result={"NewX": 1})).lib(Lib)
    assert lib.get_thing() == {"NewX": 1} and lib.prop == {"NewX": 1}


@pytest.mark.parametrize("exc", [FritzArrayIndexError("i"), FritzArgumentValueError("v")])
def test_argument_errors_are_not_connection_errors(exc):
    box = Box(CFG, factory=lambda c: FakeFC(exc=exc))
    with pytest.raises(BoxArgumentError, match="Ungültiger Wert/Index für S1/A") as e:
        box.action("S1", "A")
    assert "abgebrochen" not in str(e.value)
    with pytest.raises(BoxArgumentError, match="Ungültiger Wert/Index"):
        box.lib(Lib).get_thing()


def test_requests_exception_in_action():
    box = Box(CFG, factory=lambda c: FakeFC(exc=requests.exceptions.ConnectTimeout("t")))
    with pytest.raises(BoxError, match="abgebrochen"):
        box.action("S1", "A")


def test_attr_translates():
    class BadFC:
        @property
        def modelname(self):
            raise OSError("down")
    with pytest.raises(BoxError, match="abgebrochen"):
        Box(CFG, factory=lambda c: BadFC()).attr("modelname")


def test_session_requests_get_default_timeout_and_retry_once():
    """fritzconnection ruft z. B. die Mesh-Liste per session.get(url) OHNE Timeout ab.
    Hängt die Box auf einer Keep-alive-Verbindung, wartete das ewig (Rauchtest 04.11.)."""
    import requests
    seen = []

    class FakeSession:
        def __init__(self):
            self.closed = 0

        def request(self, method, url, **kw):
            seen.append(kw.get("timeout"))
            if len(seen) == 1:
                raise requests.exceptions.ReadTimeout("hängt")
            return "ok"

        def close(self):
            self.closed += 1

    class FC(FakeFC):
        def __init__(self):
            super().__init__()
            self.session = FakeSession()

    box = Box(CFG, factory=lambda c: FC())
    s = box.fc.session
    assert s.request("GET", "http://x/mesh") == "ok"
    assert seen == [CFG.timeout, CFG.timeout]   # Muss-rot ohne Patch: [None]
    assert s.closed == 1                         # vor der Wiederholung frische Verbindung


def test_session_explicit_timeout_kept():
    class FakeSession:
        def request(self, method, url, **kw):
            return kw.get("timeout")

        def close(self):
            pass

    class FC(FakeFC):
        def __init__(self):
            super().__init__()
            self.session = FakeSession()

    assert Box(CFG, factory=lambda c: FC()).fc.session.request("GET", "u", timeout=3) == 3


def test_session_post_timeout_is_not_retried():
    """Sicherheitsprüfung W2: SOAP-Schreibaktionen sind POSTs. Ein ReadTimeout heißt
    „Befehl ist raus, Antwort fehlt“ — eine Wiederholung könnte doppelt schreiben."""
    import pytest
    import requests
    calls = []

    class FakeSession:
        def request(self, method, url, **kw):
            calls.append(method)
            raise requests.exceptions.ReadTimeout("hängt")

        def close(self):
            pass

    class FC(FakeFC):
        def __init__(self):
            super().__init__()
            self.session = FakeSession()

    s = Box(CFG, factory=lambda c: FC()).fc.session
    with pytest.raises(requests.exceptions.ReadTimeout):
        s.request("POST", "http://x/upnp/control/x_tam")
    assert calls == ["POST"]   # Muss-rot mit altem Code: ["POST", "POST"]

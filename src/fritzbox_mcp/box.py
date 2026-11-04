# src/fritzbox_mcp/box.py
"""Dünne Hülle um fritzconnection: eine Verbindung, deutsche Fehler, keine Geheimnisse."""
from __future__ import annotations

import inspect
import socket
import urllib.parse
import urllib.request
from typing import Any, Callable

import requests
from fritzconnection import FritzConnection
from fritzconnection.core.exceptions import (
    FritzActionError, FritzArgumentError, FritzArrayIndexError, FritzAuthorizationError,
    FritzConnectionException, FritzInternalError, FritzLookUpError, FritzServiceError,
)

from .config import Config
from .redact import redact


class BoxError(Exception):
    """Für das Modell bestimmte Fehlermeldung (Deutsch, geschwärzt)."""


class BoxArgumentError(BoxError):
    """Die Box hat Wert/Index der Anfrage abgelehnt (z. B. unbekannte MAC)."""


def _default_factory(c: Config) -> FritzConnection:
    return FritzConnection(address=c.address, user=c.user, password=c.password, timeout=c.timeout)


def _harden_session(fc, timeout: float) -> None:
    """Jede HTTP-Anfrage über die gemeinsame Session bekommt einen Timeout.

    fritzconnection setzt den Timeout nur für SOAP; Bibliotheksaufrufe wie
    FritzHosts.get_mesh_topology() rufen session.get(url) OHNE Timeout auf. Antwortet
    die Box auf einer wiederverwendeten Keep-alive-Verbindung nicht, hing der Aufruf
    ewig (Rauchtest 04.11.2026). Bei einem Timeout einmal mit frischer Verbindung
    wiederholen; der zweite Timeout geht als Fehler weiter.
    """
    session = getattr(fc, "session", None)
    if session is None or getattr(session, "_fritzbox_mcp_hardened", False):
        return
    original = session.request

    def request(method, url, **kw):
        kw.setdefault("timeout", timeout)
        try:
            return original(method, url, **kw)
        except requests.exceptions.Timeout:
            # Nur lesende GETs wiederholen. SOAP-Aktionen (auch alle Schreibaktionen) sind
            # POSTs: ein Timeout heißt dort „Befehl ist raus, Antwort fehlt“ — eine
            # Wiederholung könnte doppelt schreiben (Sicherheitsprüfung 04.11., W2).
            if str(method).upper() != "GET":
                raise
            session.close()
            return original(method, url, **kw)

    session.request = request
    session._fritzbox_mcp_hardened = True


class Box:
    def __init__(self, config: Config, factory: Callable[[Config], Any] = _default_factory):
        self.config = config
        self._factory = factory
        self._fc = None

    def _fail(self, msg: str, cls=BoxError) -> BoxError:
        return cls(redact(msg, secrets=[self.config.password]))

    @property
    def fc(self):
        if self._fc is None:
            try:
                self._fc = self._factory(self.config)
                _harden_session(self._fc, self.config.timeout)
            except FritzAuthorizationError:
                raise self._fail("Anmeldung an der FRITZ!Box fehlgeschlagen: Benutzer/Passwort prüfen.") from None
            except (FritzConnectionException, OSError, requests.exceptions.RequestException) as e:
                raise self._fail(f"FRITZ!Box unter {self.config.address} nicht erreichbar ({type(e).__name__}).") from None
        return self._fc

    def translate(self, exc: BaseException, service: str, action: str) -> BoxError | None:
        """fritzconnection-/requests-/OSError → BoxError (deutsch, geschwärzt); None = nicht unsere Klasse."""
        if isinstance(exc, FritzAuthorizationError):
            return self._fail(
                f"Anmeldung abgelehnt oder Recht fehlt für {service}/{action}. "
                "Benutzer braucht in der Box das passende Recht (z. B. „FRITZ!Box Einstellungen“).")
        if isinstance(exc, FritzServiceError):
            return self._fail(f"Dienst {service} ist auf dieser Box nicht verfügbar (Modell/FRITZ!OS zu alt?).")
        if isinstance(exc, FritzActionError):
            return self._fail(f"Aktion {action} wird von {service} nicht unterstützt.")
        if isinstance(exc, (FritzArrayIndexError, FritzArgumentError, FritzLookUpError)):
            return self._fail(f"Ungültiger Wert/Index für {service}/{action} — Box hat die Anfrage abgelehnt.",
                              BoxArgumentError)
        if isinstance(exc, FritzInternalError):
            return self._fail(f"Die Box meldet einen internen Fehler bei {service}/{action}.")
        if isinstance(exc, (FritzConnectionException, OSError, requests.exceptions.RequestException)):
            return self._fail(f"Verbindung zur FRITZ!Box abgebrochen ({type(exc).__name__}).")
        return None

    def action(self, service: str, action: str, **args) -> dict:
        try:
            return self.fc.call_action(service, action, **args)
        except BoxError:
            raise
        except Exception as e:
            t = self.translate(e, service, action)
            if t is None:
                raise
            raise t from None

    def attr(self, name: str):
        """Attribut der fritzconnection-Verbindung (modelname, services …) mit Fehlerübersetzung."""
        return _Translating(self, self.fc, "FritzConnection").__getattr__(name)

    def lib(self, cls, **kw):
        """Instanz einer fritzconnection-Bibliotheksklasse auf der gemeinsamen Verbindung;
        Methoden- UND Property-Zugriffe übersetzen Ausnahmen wie `action`."""
        return _Translating(self, cls(fc=self.fc, **kw), cls.__name__)

    # --- Anrufbeantworter-Liste: URL nur zur Box selbst ---

    def _config_host(self) -> str:
        a = self.config.address
        return (a.rsplit(":", 1)[0] if a.count(":") == 1 else a).lower()

    def check_url(self, url: str) -> str:
        """Nur http(s) zur Box selbst: Host = konfigurierte Adresse oder deren aufgelöste IP
        (die Box nennt in URLs oft ihre IP, auch wenn man sie als fritz.box anspricht)."""
        p = urllib.parse.urlparse(url)
        host = (p.hostname or "").lower()
        ok = p.scheme in ("http", "https") and bool(host)
        if ok and host != self._config_host():
            try:
                ok = host in socket.gethostbyname_ex(self._config_host())[2]
            except OSError:
                ok = False
        if not ok:
            raise self._fail("Die Box lieferte eine URL zu einem fremden Ziel — wird nicht geöffnet.")
        return url

    def tam_url(self, ab: int) -> str:
        return self.check_url(self.action("X_AVM-DE_TAM1", "GetMessageList", NewIndex=ab)["NewURL"])

    def tam_xml(self, ab: int, url: str | None = None) -> str:
        url = url or self.tam_url(ab)
        try:
            return urllib.request.urlopen(self.check_url(url), timeout=self.config.timeout).read().decode()
        except BoxError:
            raise
        except Exception as e:
            t = self.translate(e, "X_AVM-DE_TAM1", "GetMessageList")
            if t is None:
                raise
            raise t from None

    def tam_messages(self, ab: int) -> list[dict]:
        from . import format as fmt
        return fmt.tam_messages(self.tam_xml(ab))


def _wrap_call(box: Box, fn: Callable, label: str, name: str):
    def call(*a, **kw):
        try:
            r = fn(*a, **kw)
        except BoxError:
            raise
        except Exception as e:
            t = box.translate(e, label, name)
            if t is None:
                raise
            raise t from None
        if inspect.isgenerator(r):
            return _wrap_gen(box, r, label, name)
        return r
    return call


def _wrap_gen(box: Box, gen, label: str, name: str):
    try:
        yield from gen
    except BoxError:
        raise
    except Exception as e:
        t = box.translate(e, label, name)
        if t is None:
            raise
        raise t from None


class _Translating:
    """Proxy: jeder Attributzugriff und jeder Aufruf übersetzt Ausnahmen wie Box.action."""

    def __init__(self, box: Box, obj, label: str):
        object.__setattr__(self, "_box", box)
        object.__setattr__(self, "_obj", obj)
        object.__setattr__(self, "_label", label)

    def __getattr__(self, name):
        box, obj, label = self._box, self._obj, self._label
        try:
            v = getattr(obj, name)
        except BoxError:
            raise
        except Exception as e:
            t = box.translate(e, label, name)
            if t is None:
                raise
            raise t from None
        return _wrap_call(box, v, label, name) if callable(v) else v

    def __setattr__(self, name, value):
        setattr(self._obj, name, value)

# src/fritzbox_mcp/box.py
"""Dünne Hülle um fritzconnection: eine Verbindung, deutsche Fehler, keine Geheimnisse."""
from __future__ import annotations

from typing import Any, Callable

from fritzconnection import FritzConnection
from fritzconnection.core.exceptions import (
    FritzAuthorizationError, FritzConnectionException, FritzServiceError, FritzActionError,
)

from .config import Config
from .redact import redact


class BoxError(Exception):
    """Für das Modell bestimmte Fehlermeldung (Deutsch, geschwärzt)."""


def _default_factory(c: Config) -> FritzConnection:
    return FritzConnection(address=c.address, user=c.user, password=c.password, timeout=c.timeout)


class Box:
    def __init__(self, config: Config, factory: Callable[[Config], Any] = _default_factory):
        self.config = config
        self._factory = factory
        self._fc = None

    def _fail(self, msg: str) -> BoxError:
        return BoxError(redact(msg, secrets=[self.config.password]))

    @property
    def fc(self):
        if self._fc is None:
            try:
                self._fc = self._factory(self.config)
            except FritzAuthorizationError:
                raise self._fail("Anmeldung an der FRITZ!Box fehlgeschlagen: Benutzer/Passwort prüfen.") from None
            except (FritzConnectionException, OSError) as e:
                raise self._fail(f"FRITZ!Box unter {self.config.address} nicht erreichbar ({type(e).__name__}).") from None
        return self._fc

    def action(self, service: str, action: str, **args) -> dict:
        try:
            return self.fc.call_action(service, action, **args)
        except FritzAuthorizationError:
            raise self._fail(
                f"Anmeldung abgelehnt oder Recht fehlt für {service}/{action}. "
                "Benutzer braucht in der Box das passende Recht (z. B. „FRITZ!Box Einstellungen“).") from None
        except FritzServiceError:
            raise self._fail(f"Dienst {service} ist auf dieser Box nicht verfügbar (Modell/FRITZ!OS zu alt?).") from None
        except FritzActionError:
            raise self._fail(f"Aktion {action} wird von {service} nicht unterstützt.") from None
        except (FritzConnectionException, OSError) as e:
            raise self._fail(f"Verbindung zur FRITZ!Box abgebrochen ({type(e).__name__}).") from None

    def lib(self, cls, **kw):
        """Instanz einer fritzconnection-Bibliotheksklasse auf der gemeinsamen Verbindung."""
        return cls(fc=self.fc, **kw)

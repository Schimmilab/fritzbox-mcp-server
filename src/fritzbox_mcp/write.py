"""Schreiben in zwei Schritten: planen (Token) → ausführen. Plus Aktionstabelle (Task 10)."""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass
from typing import Callable


class PlanError(Exception):
    pass


@dataclass
class _Plan:
    action: str
    params_key: str
    expires: float


class PlanStore:
    def __init__(self, ttl: float = 300.0, now: Callable[[], float] = time.time):
        self.ttl, self.now, self._plans = ttl, now, {}

    @staticmethod
    def _key(params: dict) -> str:
        return json.dumps(params, sort_keys=True, ensure_ascii=False)

    def issue(self, action: str, params: dict) -> str:
        t = self.now()
        self._plans = {k: p for k, p in self._plans.items() if p.expires >= t}
        token = secrets.token_hex(6)
        self._plans[token] = _Plan(action, self._key(params), t + self.ttl)
        return token

    def redeem(self, token: str, action: str, params: dict) -> None:
        plan = self._plans.pop(token, None)
        if plan is None:
            raise PlanError("Freigabe-Token ungültig oder schon benutzt. Erst neu planen.")
        if self.now() > plan.expires:
            raise PlanError("Freigabe-Token abgelaufen (5 min). Erst neu planen.")
        if plan.action != action or plan.params_key != self._key(params):
            raise PlanError("Token passt nicht zu dieser Aktion/diesen Parametern. Erst neu planen.")

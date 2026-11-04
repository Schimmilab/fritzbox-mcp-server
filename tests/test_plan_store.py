# tests/test_plan_store.py
import pytest
from fritzbox_mcp.write import PlanStore, PlanError


def test_token_roundtrip():
    s = PlanStore(ttl=300, now=lambda: 1000.0)
    t = s.issue("wlan_kanal", {"band": "2,4", "kanal": 6})
    assert s.redeem(t, "wlan_kanal", {"band": "2,4", "kanal": 6}) is None


def test_token_single_use():
    s = PlanStore(now=lambda: 1000.0)
    t = s.issue("wol", {"mac": "02:00"})
    s.redeem(t, "wol", {"mac": "02:00"})
    with pytest.raises(PlanError, match="ungültig"):
        s.redeem(t, "wol", {"mac": "02:00"})


def test_token_bound_to_params():
    s = PlanStore(now=lambda: 1000.0)
    t = s.issue("wlan_kanal", {"kanal": 6})
    with pytest.raises(PlanError, match="passt nicht"):
        s.redeem(t, "wlan_kanal", {"kanal": 11})


def test_token_bound_to_action():
    s = PlanStore(now=lambda: 1000.0)
    t = s.issue("wol", {"x": 1})
    with pytest.raises(PlanError, match="passt nicht"):
        s.redeem(t, "neustart", {"x": 1})


def test_token_expires():
    clock = [1000.0]
    s = PlanStore(ttl=300, now=lambda: clock[0])
    t = s.issue("wol", {})
    clock[0] += 301
    with pytest.raises(PlanError, match="abgelaufen"):
        s.redeem(t, "wol", {})


def test_issue_drops_expired_plans():
    clock = [1000.0]
    s = PlanStore(ttl=300, now=lambda: clock[0])
    s.issue("wol", {"a": 1})
    s.issue("wol", {"a": 2})
    clock[0] += 301
    s.issue("wol", {"a": 3})
    assert len(s._plans) == 1

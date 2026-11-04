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


def test_concurrent_redeem_exactly_one_wins():
    import threading
    s = PlanStore(now=lambda: 1000.0)
    t = s.issue("wol", {"a": 1})
    wins, barrier = [], threading.Barrier(8)

    def go():
        barrier.wait()
        try:
            s.redeem(t, "wol", {"a": 1})
            wins.append(1)
        except PlanError:
            pass
    ths = [threading.Thread(target=go) for _ in range(8)]
    [x.start() for x in ths]
    [x.join() for x in ths]
    assert len(wins) == 1


def test_identity_changed_refused():
    s = PlanStore(now=lambda: 1000.0)
    t = s.issue("del", {"n": 7}, identity="A")
    with pytest.raises(PlanError, match="Ziel hat sich seit dem Plan geändert"):
        s.redeem(t, "del", {"n": 7}, identity=lambda: "B")


def test_identity_same_ok_and_checked_after_params():
    s = PlanStore(now=lambda: 1000.0)
    t = s.issue("del", {"n": 7}, identity="A")
    s.redeem(t, "del", {"n": 7}, identity=lambda: "A")
    t = s.issue("del", {"n": 7}, identity="A")
    called = []
    with pytest.raises(PlanError, match="passt nicht"):
        s.redeem(t, "del", {"n": 8}, identity=lambda: called.append(1) or "A")
    assert called == []                                     # Box wird bei falschem Token nicht befragt

# tests/test_format_mesh.py
from fritzbox_mcp import format as f


def test_mesh_overview_lists_master_and_repeaters(fx):
    out = f.mesh_overview(fx("mesh"))
    assert "Mesh-Master" in out
    assert out.count("Repeater") >= 1
    assert "2,4 GHz" in out and "5 GHz" in out
    assert "Kanal" in out and "MHz" in out


def test_mesh_overview_shows_uplink_rates(fx):
    out = f.mesh_overview(fx("mesh"))
    assert "Uplink" in out and "Mbit/s" in out


def test_find_device_by_ip(fx):
    mesh = fx("mesh")
    ip = next(a["value"].split("/")[0] for n in mesh["nodes"] if n.get("mesh_role") == "unknown"
              for a in (n.get("ip_addresses") or []) if a.get("value"))
    out = f.device(mesh, fx("hosts"), ip)
    assert ip in out and "AP" in out


def test_find_device_unknown(fx):
    assert "nicht gefunden" in f.device(fx("mesh"), fx("hosts"), "10.255.255.254")


def test_wlan_status(fx):
    out = f.wlan_status(fx("wlan"))
    assert "2,4 GHz" in out and "Kanal" in out and "Autokanal" in out

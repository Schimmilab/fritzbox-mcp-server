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


def test_uplink_by_interface_name_even_without_is_upstream(fx):
    """Rauchtest 04.11.: Der 3000 AX meldet seine Uplinks als UPLINK:5G:1 mit is_upstream=False.
    Ohne Namensregel fehlt genau die Strecke Box → 3000 AX in der Übersicht."""
    mesh = fx("mesh")
    kandidaten = [n for n in mesh["nodes"] for i in n.get("node_interfaces") or []
                  if (i.get("name") or "").startswith("UPLINK") and not i.get("is_upstream")
                  and any(l.get("state") == "CONNECTED" for l in i.get("node_links") or [])]
    assert kandidaten, "Fixture enthält keinen UPLINK ohne is_upstream — Test misst nichts"
    out = f.mesh_overview(mesh)
    for n in kandidaten:
        abschnitt = out.split(f"## {n['device_name']} (", 1)[1].split("\n## ", 1)[0]
        assert "Uplink" in abschnitt, n["device_name"]

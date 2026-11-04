# tests/conftest.py
import json
from pathlib import Path
import pytest

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def fx():
    return lambda name: json.loads((FIX / f"{name}.json").read_text())


@pytest.fixture(autouse=True)
def _no_local_network(monkeypatch):
    """Tests dürfen weder DNS noch Route zur Box anfassen."""
    from fritzbox_mcp import write
    monkeypatch.setattr(write, "local_ips", lambda address: set())

# tests/conftest.py
import json
from pathlib import Path
import pytest

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def fx():
    return lambda name: json.loads((FIX / f"{name}.json").read_text())

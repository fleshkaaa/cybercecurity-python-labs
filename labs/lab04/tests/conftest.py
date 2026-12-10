"""Спільні фікстури тестів ЛР №4."""

import copy
import json
from pathlib import Path

import pytest

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
CVE = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Видалити ключ зі середовища та заборонити справжні запити Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def payload():
    """Нова копія синтетичної відповіді NVD для кожного тесту."""
    return copy.deepcopy(json.loads(SAMPLE.read_text(encoding="utf-8")))

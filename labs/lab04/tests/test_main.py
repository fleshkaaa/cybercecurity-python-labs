"""Тести командного інтерфейсу (локальний режим та підміна клієнта)."""

import json
from unittest.mock import Mock

import pytest

from labs.lab04 import api_client, main

SAMPLE = main.__file__.replace("main.py", "data/nvd_sample.json")
CVE = "CVE-2099-10001"


def test_valid_file(capsys):
    """Валідний файл: код 0 і один JSON-об'єкт у stdout."""
    assert main.main(["--cve", CVE, "--input", SAMPLE]) == 0
    out, err = capsys.readouterr()
    report = json.loads(out)
    assert err == ""
    assert report["cve_id"] == CVE
    assert report["variant"] == 6
    assert report["decision"] == "review"
    assert report["rule"]["field"] == "integrityImpact"


def test_not_found_exit_zero(tmp_path, capsys):
    """not_found завершується кодом 0."""
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_insufficient_data_exit_zero(tmp_path, capsys):
    """insufficient_data завершується кодом 0."""
    data = json.loads(open(SAMPLE, encoding="utf-8").read())
    del data["vulnerabilities"][0]["cve"]["metrics"]
    path = tmp_path / "x.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "insufficient_data"


def test_missing_file(tmp_path, capsys):
    """Відсутній файл: код 1, stdout порожній, без traceback."""
    assert main.main(["--cve", CVE, "--input", str(tmp_path / "none.json")]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err.strip()
    assert "Traceback" not in err


@pytest.mark.parametrize("content", ["{broken", "", "[1, 2]", "null"])
def test_broken_json(tmp_path, capsys, content):
    """Битий JSON або не-об'єкт: код 1 і повідомлення в stderr."""
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err.strip()
    assert "Traceback" not in err


def test_invalid_utf8(tmp_path, capsys):
    """Файл не в UTF-8: код 1."""
    path = tmp_path / "bad.json"
    path.write_bytes(b"\xff\xfe\x00")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert capsys.readouterr().err.strip()


def test_load_response_ok(tmp_path):
    """load_response повертає розібраний словник."""
    path = tmp_path / "ok.json"
    path.write_text('{"a": "є"}', encoding="utf-8")
    assert main.load_response(str(path)) == {"a": "є"}


def test_data_validation_error(tmp_path, capsys):
    """Невідповідність cve.id: код 1 із поясненням у stderr."""
    path = tmp_path / "other.json"
    data = json.loads(open(SAMPLE, encoding="utf-8").read())
    data["vulnerabilities"][0]["cve"]["id"] = "CVE-2099-99999"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "Traceback" not in err
    assert err.strip()


@pytest.mark.parametrize(
    "cve",
    ["cve-2099-10001", "CVE-99-10001", "CVE-2099-123", "CVE-2099-10001x", "x", ""]
    + ["CVE-2099-10001\n", " CVE-2099-10001", "CVE-٢٠٩٩-10001"],
)
def test_invalid_cve(cve, capsys):
    """Невалідний --cve: SystemExit(2) без запитів."""
    with pytest.raises(SystemExit) as info:
        main.main(["--cve", cve, "--input", SAMPLE])
    assert info.value.code == 2
    assert capsys.readouterr().out == ""


def test_missing_cve_argument():
    """Без --cve argparse завершується кодом 2."""
    with pytest.raises(SystemExit) as info:
        main.main(["--input", SAMPLE])
    assert info.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "6", 6.0, None])
def test_invalid_variant_number(monkeypatch, capsys, variant):
    """Невалідний VARIANT_NUMBER: код 2 і порожній stdout."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    assert main.main(["--cve", CVE, "--input", SAMPLE]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err.strip()


def test_other_variant_changes_rule(monkeypatch, capsys):
    """Інший номер варіанта змінює правило і рішення."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", 8)
    assert main.main(["--cve", CVE, "--input", SAMPLE]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["rule"] == {"threshold": 9.0, "field": "scope", "expected": "CHANGED"}
    assert report["decision"] == "other"


def test_network_mode_uses_client(monkeypatch, capsys):
    """Без --input викликається fetch_response із --cve."""
    payload = json.loads(open(SAMPLE, encoding="utf-8").read())
    fake = Mock(return_value=payload)
    monkeypatch.setattr(api_client, "fetch_response", fake)
    assert main.main(["--cve", CVE]) == 0
    fake.assert_called_once_with(CVE)
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_input_mode_makes_no_request(monkeypatch):
    """У локальному режимі клієнт не викликається."""
    fake = Mock()
    monkeypatch.setattr(api_client, "fetch_response", fake)
    assert main.main(["--cve", CVE, "--input", SAMPLE]) == 0
    fake.assert_not_called()


def test_network_error_exit_one(monkeypatch, capsys):
    """ApiError: код 1, повідомлення в stderr, stdout порожній."""
    fake = Mock(side_effect=api_client.ApiError("Не вдалося встановити з'єднання."))
    monkeypatch.setattr(api_client, "fetch_response", fake)
    assert main.main(["--cve", CVE]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "з'єднання" in err

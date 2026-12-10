"""Тести HTTP-клієнта NVD з підміною requests.get."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE = "CVE-2099-10001"
SECRET = "test-key-123"


def _response(payload=None, status=200):
    response = Mock(spec=requests.Response)
    response.status_code = status
    response.json.return_value = payload
    return response


def test_headers_without_key():
    """Без ключа повертається лише Accept."""
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   ", "\t\n"])
def test_headers_with_blank_key(monkeypatch, value):
    """Порожній або пробільний ключ ігнорується."""
    monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_key_stripped(monkeypatch):
    """Непорожній ключ очищується від пробілів і йде в заголовок apiKey."""
    monkeypatch.setenv("NVD_API_KEY", f"  {SECRET}  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": SECRET,
    }


def test_key_is_read_at_call_time(monkeypatch):
    """Ключ читається під час виклику, а не при імпорті."""
    assert "apiKey" not in api_client.build_headers()
    monkeypatch.setenv("NVD_API_KEY", SECRET)
    assert api_client.build_headers()["apiKey"] == SECRET


def test_fetch_uses_expected_request(monkeypatch):
    """Один GET із очікуваними параметрами; результат — декодований JSON."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = _response(payload)
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response(CVE) == payload
    fake_get.assert_called_once_with(
        URL,
        params={"cveId": CVE},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_header_not_url(monkeypatch):
    """Ключ передається заголовком apiKey, а не параметром URL."""
    monkeypatch.setenv("NVD_API_KEY", SECRET)
    fake_get = Mock(return_value=_response({}))
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    api_client.fetch_response(CVE)
    kwargs = fake_get.call_args.kwargs
    assert kwargs["headers"] == {"Accept": "application/json", "apiKey": SECRET}
    assert kwargs["params"] == {"cveId": CVE}


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectTimeout("t"),
        requests.exceptions.ReadTimeout("t"),
        requests.exceptions.ConnectionError("c"),
        requests.exceptions.RequestException("r"),
    ],
)
def test_network_errors(monkeypatch, error):
    """Мережеві помилки перетворюються на ApiError без витоку ключа."""
    monkeypatch.setenv("NVD_API_KEY", SECRET)
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error))
    with pytest.raises(api_client.ApiError) as info:
        api_client.fetch_response(CVE)
    assert SECRET not in str(info.value)


def test_http_error_from_raise_for_status(monkeypatch):
    """HTTPError з raise_for_status повідомляє код статусу."""
    response = _response(status=404)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "404 SECRET-BODY", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiError, match="404") as info:
        api_client.fetch_response(CVE)
    assert "SECRET-BODY" not in str(info.value)
    response.json.assert_not_called()


@pytest.mark.parametrize("status", [204, 301, 202])
def test_unexpected_status(monkeypatch, status):
    """Успішний, але не 200 статус (зокрема редирект) є помилкою."""
    response = _response({}, status=status)
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiError, match=str(status)):
        api_client.fetch_response(CVE)
    response.json.assert_not_called()


def test_invalid_json(monkeypatch):
    """JSONDecodeError перетворюється на ApiError."""
    response = _response()
    response.json.side_effect = requests.exceptions.JSONDecodeError("Invalid", "{", 1)
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiError, match="JSON"):
        api_client.fetch_response(CVE)


def test_value_error_from_json(monkeypatch):
    """Звичайний ValueError під час декодування теж обробляється."""
    response = _response()
    response.json.side_effect = ValueError("bad")
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiError):
        api_client.fetch_response(CVE)


def test_real_network_is_blocked():
    """Фікстура isolated_environment забороняє справжні запити Requests."""
    with pytest.raises(AttributeError):
        requests.Session().request("GET", URL)

"""HTTP-клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

import os

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)


class ApiError(Exception):
    """Помилка отримання даних із NVD (повідомлення не містить секретів)."""


def build_headers() -> dict[str, str]:
    """Повернути заголовки запиту; ключ береться зі середовища під час виклику."""
    headers = {"Accept": "application/json"}
    key = os.getenv("NVD_API_KEY")
    if key is not None and key.strip():
        headers["apiKey"] = key.strip()
    return headers


def fetch_response(cve_id: str) -> dict:
    """Виконати один GET-запит до NVD і повернути декодований JSON-об'єкт.

    Raises:
        ApiError: мережева помилка, таймаут, HTTP-помилка, статус не 200
            або тіло відповіді не є коректним JSON.
    """
    try:
        response = requests.get(
            NVD_URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "?"
        raise ApiError(f"HTTP-помилка NVD (код статусу {status}).") from exc
    except requests.exceptions.Timeout as exc:
        raise ApiError("Перевищено час очікування відповіді NVD.") from exc
    except requests.exceptions.ConnectionError as exc:
        raise ApiError("Не вдалося встановити з'єднання з NVD.") from exc
    except requests.exceptions.RequestException as exc:
        raise ApiError("Помилка мережевого запиту до NVD.") from exc

    if response.status_code != 200:
        raise ApiError(
            f"Неочікуваний статус відповіді NVD (код статусу {response.status_code})."
        )
    try:
        return response.json()
    except ValueError as exc:  # включно з JSONDecodeError
        raise ApiError("Відповідь NVD не є коректним JSON.") from exc

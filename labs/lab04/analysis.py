"""Перевірка відповіді NVD та застосування правила варіанта (лише CVSS v3.1).

Формат внутрішнього запису, який повертає ``extract_record`` (або ``None``,
якщо запису немає)::

    {
        "cve_id": str,               # збігається із запитаним
        "vuln_status": str | None,   # vulnStatus
        "description": str | None,   # перший непорожній англійський опис
        "cvss_version": str | None,  # "3.1" або None
        "score": float | int | None,  # baseScore вибраної оцінки
        "score_source": str | None,  # source вибраної оцінки
        "vector": str | None,        # cvssData.vectorString
        "cvss_data": dict | None,    # копія cvssData вибраної оцінки
    }

Для статусу ``Rejected``, відсутнього статусу та відсутньої оцінки v3.1 поля
``cvss_version``, ``score``, ``score_source``, ``vector`` і ``cvss_data``
дорівнюють ``None``. Відсутнє ``baseScore`` або ``cvssData`` у наявній оцінці
вважається порушенням структури (``ValueError``).
"""

import copy
import math
import re

VARIANT_RULES = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

ALLOWED_VALUES = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

_ENGLISH = re.compile(r"en(-[A-Za-z]+)?", re.IGNORECASE)


def _optional_str(container: dict, key: str, label: str) -> str | None:
    """Повернути непорожній рядок або None, якщо ключа немає."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {label} має бути непорожнім рядком.")
    return value


def _pick_description(cve: dict) -> str | None:
    """Вибрати перший непорожній англійський опис."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Поле descriptions має бути списком.")
    chosen = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Елемент descriptions має бути об'єктом.")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("Опис має містити рядки lang і value.")
        if chosen is None and _ENGLISH.fullmatch(lang) and value.strip():
            chosen = value
    return chosen


def _pick_metric(cve: dict) -> dict | None:
    """Вибрати оцінку CVSS v3.1 або None, якщо її немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле metrics має бути об'єктом.")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("Поле cvssMetricV31 має бути списком.")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise ValueError("Елементи cvssMetricV31 мають бути об'єктами.")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _no_score(record: dict) -> dict:
    """Позначити запис як такий, що не має вибраної оцінки."""
    record.update(
        cvss_version=None, score=None, score_source=None, vector=None, cvss_data=None
    )
    return record


def extract_record(payload: dict, cve_id: str) -> dict | None:
    """Перевірити відповідь NVD і повернути внутрішній запис або None."""
    if not isinstance(payload, dict):
        raise ValueError("Відповідь має бути JSON-об'єктом.")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise ValueError("vulnerabilities має бути списком з 0 або 1 елемента.")
    if not vulnerabilities:
        return None
    item = vulnerabilities[0]
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        raise ValueError("Елемент vulnerabilities має містити об'єкт cve.")
    if cve.get("id") != cve_id:
        raise ValueError("Ідентифікатор у відповіді не збігається із запитаним.")

    record = {
        "cve_id": cve_id,
        "vuln_status": _optional_str(cve, "vulnStatus", "vulnStatus"),
        "description": _pick_description(cve),
    }
    if record["vuln_status"] is None or record["vuln_status"] == "Rejected":
        return _no_score(record)

    metric = _pick_metric(cve)
    if metric is None:
        return _no_score(record)
    data = metric.get("cvssData")
    if not isinstance(data, dict):
        raise ValueError("cvssData вибраної оцінки має бути об'єктом.")
    score = data.get("baseScore")
    valid_type = isinstance(score, (int, float)) and not isinstance(score, bool)
    if not valid_type or not math.isfinite(score) or not 0 <= score <= 10:
        raise ValueError("baseScore має бути скінченним числом від 0 до 10.")
    version = _optional_str(data, "version", "cvssData.version")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version має дорівнювати 3.1.")
    record.update(
        cvss_version=version,
        score=score,
        score_source=_optional_str(metric, "source", "source"),
        vector=_optional_str(data, "vectorString", "cvssData.vectorString"),
        cvss_data=copy.deepcopy(data),
    )
    return record


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Застосувати правило варіанта до запису та повернути звіт."""
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise ValueError("Номер варіанта має бути цілим числом.")
    if variant not in VARIANT_RULES:
        raise ValueError("Номер варіанта має бути від 1 до 15.")
    threshold, field, expected = VARIANT_RULES[variant]
    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report
    if not isinstance(record, dict):
        raise ValueError("Запис має бути словником або None.")

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    report["decision"] = "insufficient_data"
    if record["vuln_status"] is None or record["score"] is None:
        return report

    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]
    data = record["cvss_data"]
    if not isinstance(data, dict):
        raise ValueError("cvss_data має бути словником.")
    if field not in data:
        return report
    observed = data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"Недопустиме значення поля {field}.")
    report["observed"] = observed
    if record["score"] >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report

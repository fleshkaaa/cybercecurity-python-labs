"""Тести аналізу відповіді NVD для варіанта 6 (integrityImpact, поріг 7.0)."""

import copy
import math

import pytest

from labs.lab04 import analysis

CVE = "CVE-2099-10001"
VARIANT = 6


def _cve(payload):
    return payload["vulnerabilities"][0]["cve"]


def _metric(payload):
    return _cve(payload)["metrics"]["cvssMetricV31"][0]


def _report(payload, variant=VARIANT):
    record = analysis.extract_record(payload, CVE)
    return analysis.build_report(record, CVE, variant)


@pytest.mark.parametrize(
    ("score", "integrity", "decision"),
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (7.1, "HIGH", "review"),
        (9.8, "LOW", "other"),
        (9.8, "NONE", "other"),
        (0, "HIGH", "other"),
        (10, "HIGH", "review"),
    ],
)
def test_variant_rule(payload, score, integrity, decision):
    """Правило варіанта: поріг 7.0 і integrityImpact == HIGH."""
    metric = _metric(payload)
    metric["cvssData"]["baseScore"] = score
    metric["cvssData"]["integrityImpact"] = integrity
    report = _report(payload)
    assert report["decision"] == decision
    assert report["observed"] == integrity
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "integrityImpact",
        "expected": "HIGH",
    }


def test_full_report_for_sample(payload):
    """Повний звіт для синтетичного запису."""
    assert _report(payload) == {
        "cve_id": CVE,
        "variant": 6,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
        "observed": "HIGH",
        "decision": "review",
    }


@pytest.mark.parametrize("variant", range(1, 16))
def test_sample_decision_for_every_variant(payload, variant):
    """Синтетичний файл: review для 1-7 та other для 8-15."""
    expected = "review" if variant <= 7 else "other"
    assert _report(payload, variant)["decision"] == expected


def test_not_found(payload):
    """Порожній список vulnerabilities дає not_found із порожніми даними."""
    payload["vulnerabilities"] = []
    assert analysis.extract_record(payload, CVE) is None
    report = analysis.build_report(None, CVE, VARIANT)
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE
    assert report["variant"] == VARIANT
    assert report["rule"]["field"] == "integrityImpact"
    for key in ("description", "vuln_status", "cvss_version", "score", "vector"):
        assert report[key] is None
    assert report["score_source"] is None
    assert report["observed"] is None


def test_rejected_ignores_high_score(payload):
    """Rejected зберігає статус та опис і не аналізує оцінки."""
    _cve(payload)["vulnStatus"] = "Rejected"
    report = _report(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["observed"] is None
    assert report["cvss_version"] is None


def test_rejected_with_broken_metrics_is_not_analysed(payload):
    """Для Rejected некоректні метрики не перевіряються."""
    _cve(payload)["vulnStatus"] = "Rejected"
    _cve(payload)["metrics"] = None
    assert _report(payload)["decision"] == "rejected"


def test_missing_status_is_insufficient(payload):
    """Без vulnStatus рішення insufficient_data, оцінки не аналізуються."""
    del _cve(payload)["vulnStatus"]
    report = _report(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize("mode", ["no_metrics", "no_v31", "empty_v31"])
def test_missing_score_is_insufficient(payload, mode):
    """Відсутня оцінка v3.1 означає брак даних."""
    cve = _cve(payload)
    if mode == "no_metrics":
        del cve["metrics"]
    elif mode == "no_v31":
        cve["metrics"] = {"cvssMetricV40": [{"cvssData": {"baseScore": 9.0}}]}
    else:
        cve["metrics"]["cvssMetricV31"] = []
    report = _report(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["vuln_status"] == "Analyzed"


def test_missing_field_is_insufficient(payload):
    """Відсутнє поле варіанта означає insufficient_data, observed = None."""
    del _metric(payload)["cvssData"]["integrityImpact"]
    report = _report(payload)
    assert report["decision"] == "insufficient_data"
    assert report["observed"] is None
    assert report["score"] == 9.8


def test_optional_fields_absent_become_none(payload):
    """Відсутні version, vectorString та source записуються як None."""
    metric = _metric(payload)
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    report = _report(payload)
    assert report["cvss_version"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["decision"] == "review"


def test_description_selection(payload):
    """Береться перший непорожній англійський опис."""
    _cve(payload)["descriptions"] = [
        {"lang": "es", "value": "Hola"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First"},
        {"lang": "en", "value": "Second"},
    ]
    assert _report(payload)["description"] == "First"


def test_description_absent_or_not_english(payload):
    """Без англійського опису description дорівнює None."""
    _cve(payload)["descriptions"] = [{"lang": "es", "value": "Hola"}]
    assert _report(payload)["description"] is None
    del _cve(payload)["descriptions"]
    assert _report(payload)["description"] is None


def test_primary_preferred_over_earlier_secondary(payload):
    """Перший Primary має пріоритет над попереднім Secondary."""
    secondary = copy.deepcopy(_metric(payload))
    secondary["type"] = "Secondary"
    secondary["source"] = "other@example.test"
    secondary["cvssData"]["baseScore"] = 1.0
    secondary["cvssData"]["integrityImpact"] = "NONE"
    primary = _metric(payload)
    second_primary = copy.deepcopy(primary)
    second_primary["cvssData"]["baseScore"] = 2.0
    _cve(payload)["metrics"]["cvssMetricV31"] = [secondary, primary, second_primary]
    report = _report(payload)
    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "review"


def test_first_item_when_no_primary(payload):
    """Без Primary береться перший елемент списку."""
    first = _metric(payload)
    first["type"] = "Secondary"
    first["cvssData"]["baseScore"] = 5.5
    second = copy.deepcopy(first)
    second["cvssData"]["baseScore"] = 9.9
    _cve(payload)["metrics"]["cvssMetricV31"] = [first, second]
    report = _report(payload)
    assert report["score"] == 5.5
    assert report["decision"] == "other"


def test_other_versions_are_ignored(payload):
    """Оцінки інших версій CVSS не використовуються."""
    _cve(payload)["metrics"]["cvssMetricV40"] = [{"cvssData": {"baseScore": 1.0}}]
    assert _report(payload)["score"] == 9.8


@pytest.mark.parametrize(
    "bad_score", [True, False, "9.8", None, math.nan, math.inf, -0.1, 10.1, [9.8]]
)
def test_invalid_base_score(payload, bad_score):
    """Недопустимий baseScore (у тому числі bool) дає ValueError."""
    _metric(payload)["cvssData"]["baseScore"] = bad_score
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


def test_missing_base_score_is_error(payload):
    """Відсутній baseScore у наявній оцінці є порушенням структури."""
    del _metric(payload)["cvssData"]["baseScore"]
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


def _set(path, value):
    def apply(payload):
        target = payload
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return apply


V = ["vulnerabilities", 0, "cve"]
M = [*V, "metrics", "cvssMetricV31", 0]


@pytest.mark.parametrize(
    "mutate",
    [
        _set([*V, "vulnStatus"], ""),
        _set([*V, "vulnStatus"], None),
        _set([*V, "vulnStatus"], 5),
        _set([*V, "descriptions"], None),
        _set([*V, "descriptions"], "text"),
        _set([*V, "descriptions"], ["text"]),
        _set([*V, "descriptions"], [{"lang": "en"}]),
        _set([*V, "descriptions"], [{"lang": 1, "value": "x"}]),
        _set([*V, "metrics"], None),
        _set([*V, "metrics"], []),
        _set([*V, "metrics", "cvssMetricV31"], None),
        _set([*V, "metrics", "cvssMetricV31"], {}),
        _set([*V, "metrics", "cvssMetricV31"], ["text"]),
        _set([*V, "metrics", "cvssMetricV31"], [None]),
        _set([*M, "cvssData"], None),
        _set([*M, "cvssData"], []),
        _set([*M, "cvssData", "version"], "3.0"),
        _set([*M, "cvssData", "version"], None),
        _set([*M, "cvssData", "version"], 3.1),
        _set([*M, "cvssData", "vectorString"], ""),
        _set([*M, "cvssData", "vectorString"], None),
        _set([*M, "source"], ""),
        _set([*M, "source"], 5),
        _set([*V, "id"], "CVE-2099-99999"),
        _set([*V], None),
        _set(["vulnerabilities", 0], "text"),
        _set(["vulnerabilities"], None),
        _set(["vulnerabilities"], {}),
    ],
)
def test_invalid_structure_raises(payload, mutate):
    """Порушення структури чи типів дає ValueError."""
    mutate(payload)
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


def test_two_vulnerabilities_raise(payload):
    """Більше одного елемента vulnerabilities недопустимо."""
    payload["vulnerabilities"].append(copy.deepcopy(payload["vulnerabilities"][0]))
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


@pytest.mark.parametrize("bad", [None, [], "text", 1])
def test_payload_must_be_dict(bad):
    """Корінь відповіді має бути словником."""
    with pytest.raises(ValueError):
        analysis.extract_record(bad, CVE)


@pytest.mark.parametrize("value", [None, "", "high", "MEDIUM", 1, True])
def test_invalid_variant_field_value_raises(payload, value):
    """Наявне, але недопустиме значення поля варіанта дає ValueError."""
    _metric(payload)["cvssData"]["integrityImpact"] = value
    record = analysis.extract_record(payload, CVE)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE, VARIANT)


@pytest.mark.parametrize("variant", [0, 16, -1, True, 6.0, "6", None])
def test_invalid_variant_raises(payload, variant):
    """Номер варіанта поза 1..15 або не int дає ValueError."""
    record = analysis.extract_record(payload, CVE)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE, variant)


def test_functions_do_not_mutate_payload(payload):
    """extract_record і build_report не змінюють payload."""
    snapshot = copy.deepcopy(payload)
    record = analysis.extract_record(payload, CVE)
    record["cvss_data"]["integrityImpact"] = "NONE"
    analysis.build_report(record, CVE, VARIANT)
    assert payload == snapshot

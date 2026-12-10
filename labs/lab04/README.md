# Лабораторна робота №4 — Варіант 6
**Тема:** Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду

Утиліта шукає запис про вразливість у NVD (CVE API 2.0) за ідентифікатором CVE,
перевіряє відповідь, вибирає оцінку CVSS v3.1 і застосовує правило варіанта.
Код ЛР №4 не залежить від застосунку та бази даних ЛР №3.

## 1. Встановлення залежностей
З кореня репозиторію в активованому віртуальному середовищі (Python 3.12+):
```bash
source .venv/bin/activate
pip install -r requirements.txt
```
(`requests`, `pytest` і `ruff` зафіксовані в `requirements.txt`.)

## 2. Варіант і правило
Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER = 6`).

| Варіант | Напрямок відбору | Поріг | Поле `cvssData` | Очікуване значення |
|---|---|---|---|---|
| 6 | Високий вплив на цілісність | 7.0 | `integrityImpact` | `HIGH` |

Правило: `score >= 7.0` **і** `cvssData["integrityImpact"] == "HIGH"` у тій самій
вибраній оцінці. `integrityImpact` — метрика CVSS v3.1 про вплив експлуатації на
цілісність даних (`NONE`, `LOW`, `HIGH`). Стан `review` означає лише відповідність
навчальному правилу, а не пріоритет усунення; `other` та `insufficient_data` не
означають, що вразливість безпечна.

Оцінка вибирається лише з `metrics.cvssMetricV31`: перший елемент із
`type == "Primary"`, інакше перший елемент списку.

## 3. Запуск
Локальний режим (без мережі, синтетична відповідь для `CVE-2099-10001`):
```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```
Мережевий режим (один GET-запит до NVD; не запускайте його в циклі):
```bash
python -m labs.lab04.main --cve CVE-2021-44228
```
Необов'язковий ключ API читається зі змінної середовища `NVD_API_KEY` під час
запиту й передається заголовком `apiKey`; ключ не зберігайте у файлах проєкту:
```bash
export NVD_API_KEY="<ваш ключ>"
```

Коди завершення: `0` — звіт сформовано (також для `not_found` і
`insufficient_data`); `1` — помилка отримання, читання чи перевірки даних;
`2` — неправильні аргументи або невалідний номер варіанта. У `stdout` друкується
лише один JSON-об'єкт, повідомлення про помилки — у `stderr`.

## 4. Формат звіту
Ключі: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`,
`score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`,
`decision`. Відсутні значення — `null`.

Стани (у порядку пріоритету): `not_found` → `rejected` → `insufficient_data` →
`review` → `other`.

Приклад (локальний режим):
```json
{
  "cve_id": "CVE-2099-10001",
  "variant": 6,
  "description": "Synthetic vulnerability for offline API testing.",
  "vuln_status": "Analyzed",
  "cvss_version": "3.1",
  "score": 9.8,
  "score_source": "nvd@nist.gov",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "rule": {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
  "observed": "HIGH",
  "decision": "review"
}
```

## 5. Структура
- `api_client.py` — `build_headers()` і `fetch_response()` (один GET, `timeout=(3.05, 10)`, без редиректів, TLS увімкнено).
- `analysis.py` — `extract_record()` (перевірка відповіді) і `build_report()` (правило варіанта).
- `main.py` — CLI та `load_response()`.
- `data/nvd_sample.json` — синтетична відповідь.
- `tests/` — тести аналізу, клієнта та CLI; `conftest.py` видаляє `NVD_API_KEY` і блокує справжні запити Requests.

## 6. Перевірка
```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

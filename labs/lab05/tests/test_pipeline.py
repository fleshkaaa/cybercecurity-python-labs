"""Автоматизовані перевірки лабораторної №5 (без звернень до мережі)."""

import json
import math
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05 import analysis, main
from labs.lab05.parsing import PageStructureError, build_raw_table, parse_page

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_06"

PAGE = """<html><body>
<span class="x">777</span>
<main id="measurements">
<article class="measurement" data-id="T-1">
  <h2>Obs <span>1</span></h2>
  <time datetime="2026-10-19">Date: 2026-10-19</time>
  <span class="group"> group-1 </span>
  <span class="x"> 5 </span>
  <span class="y"> 12,5 </span>
</article>
</main>
<aside><article class="measurement" data-id="OUT"></article></aside>
</body></html>"""


def _raw(rows: list[tuple[str, str, str, str, str]]) -> pd.DataFrame:
    """Зібрати первинну таблицю з кортежів (id, дата, група, x, y)."""
    records = [
        {
            "source_file": "page_1.html",
            "card_index": index,
            "record_id": record_id,
            "observed_at": observed_at,
            "group": group,
            "x": x,
            "y": y,
        }
        for index, (record_id, observed_at, group, x, y) in enumerate(rows, start=1)
    ]
    return pd.DataFrame(records)


def test_parse_page_takes_card_in_container_and_skips_outside() -> None:
    """Картка в контейнері є в таблиці, елемент поза контейнером пропущено."""
    records = parse_page(PAGE, "page_1.html")
    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "T-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "5",
            "y": "12,5",
        }
    ]


def test_parse_page_without_container_is_error() -> None:
    """Відсутній контейнер повідомляється як помилка структури."""
    with pytest.raises(PageStructureError):
        parse_page("<html><body></body></html>", "page_1.html")


def test_build_raw_table_keeps_page_order() -> None:
    """Записи двох сторінок об'єднуються в порядку сторінок."""
    table = build_raw_table([("page_1.html", PAGE), ("page_2.html", PAGE)])
    assert list(table["source_file"]) == ["page_1.html", "page_2.html"]


def test_cleaning_decimal_comma_missing_and_error_in_y() -> None:
    """Кома перетворюється, пропуск y зберігається, помилковий текст відхиляється."""
    raw = _raw(
        [
            ("A", "2026-10-19", "group-1", "1", "12,5"),
            ("B", "2026-10-19", "group-1", "2", "—"),
            ("C", "2026-10-19", "group-1", "3", ""),
            ("D", "2026-10-19", "group-1", "4", "abc"),
            ("E", "2026-10-19", "group-1", "5", "0"),
        ]
    )
    clean, rejected, duplicates = analysis.clean_table(raw)
    assert list(clean["record_id"]) == ["A", "B", "C", "E"]
    assert clean.loc[0, "y"] == pytest.approx(12.5)
    assert clean["y"].isna().tolist() == [False, True, True, False]
    assert clean.loc[3, "y"] == 0
    assert list(rejected["record_id"]) == ["D"]
    assert rejected.loc[0, "reason"] == "y: неправильний числовий текст"
    assert duplicates == 0


@pytest.mark.parametrize(
    ("row", "reason"),
    [
        (("", "2026-10-19", "group-1", "1", "1"), "порожній record_id"),
        (("A", "2026-02-30", "group-1", "1", "1"), "неіснуюча календарна дата"),
        (("A", "2026-1-5", "group-1", "1", "1"), "дата не у форматі YYYY-MM-DD"),
        (("A", "2026-10-19", "group-9", "1", "1"), "невідома група"),
        (("A", "2026-10-19", "group-1", "-1", "1"), "x: від'ємне число"),
        (("A", "2026-10-19", "group-1", "", "1"), "x: неправильний числовий текст"),
        (("A", "2026-10-19", "group-1", "1", "-5"), "y: від'ємне число"),
        (("A", "2026-10-19", "group-1", "1", "nan"), "y: неправильний числовий текст"),
        (("A", "2026-10-19", "group-1", "1", "inf"), "y: неправильний числовий текст"),
    ],
)
def test_cleaning_rejects_invalid_rows(
    row: tuple[str, str, str, str, str], reason: str
) -> None:
    """Кожне порушення правил 3.3 дає відхилення з причиною."""
    clean, rejected, _ = analysis.clean_table(_raw([row]))
    assert clean.empty
    assert len(rejected) == 1
    assert rejected.iloc[0]["reason"] == reason


def test_duplicate_ids_keep_first_valid_and_count_separately() -> None:
    """Зберігається перший придатний запис; повторення враховується окремо."""
    raw = _raw(
        [
            ("A", "2026-10-19", "group-1", "1", "10"),
            ("A", "2026-10-20", "group-2", "9", "99"),
            ("B", "2026-10-19", "group-1", "2", "bad"),
            ("B", "2026-10-19", "group-1", "2", "20"),
        ]
    )
    clean, rejected, duplicates = analysis.clean_table(raw)
    assert list(clean["record_id"]) == ["A", "B"]
    assert clean.loc[0, "y"] == 10
    assert clean.loc[1, "y"] == 20
    assert (len(rejected), duplicates) == (1, 1)
    metrics = analysis.quality_metrics(4, len(rejected), duplicates, clean)
    assert metrics["clean_count"] == 2


def test_control_example_from_section_6_2() -> None:
    """Контрольний приклад: x=[1,2,3], y=[10, пропуск, 30], T=30."""
    raw = _raw(
        [
            ("A", "2026-10-19", "group-1", "1", "10"),
            ("B", "2026-10-19", "group-1", "2", ""),
            ("C", "2026-10-19", "group-1", "3", "30"),
        ]
    )
    result = analysis.analyze(raw, threshold=30, variant=1)
    row = result.group_summary.iloc[0]
    assert (row["rows"], row["known_y"], row["missing_y"]) == (3, 2, 1)
    assert row["mean_y"] == pytest.approx(20)
    assert row["median_y"] == pytest.approx(20)
    assert row["above_count"] == 1
    assert result.summary["numpy_summary"]["std_y"] == pytest.approx(10)
    assert result.summary["quality"]["missing_y_count"] == 1
    expected = {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert result.summary["correlation"]["overall"] == expected
    assert result.summary["correlation"]["by_group"]["group-1"] == expected


def test_correlation_perfect_negative() -> None:
    """Для x=[1,2,3], y=[3,2,1] коефіцієнт дорівнює -1."""
    result = analysis.correlation(pd.Series([1, 2, 3]), pd.Series([3, 2, 1]))
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1.0)


def test_correlation_constant_input_and_missing_pairs() -> None:
    """Сталий стовпець дає constant_input; пропуск y прибирає пару."""
    constant = analysis.correlation(pd.Series([7, 7, 7]), pd.Series([1, 2, 3]))
    assert constant == {"pairs": 3, "r": None, "status": "constant_input"}
    nan = math.nan
    few = analysis.correlation(pd.Series([1, 2, 3]), pd.Series([1, nan, 3]))
    assert few["status"] == "insufficient_data"
    assert few["pairs"] == 2


def test_all_y_missing_gives_null_statistics() -> None:
    """Якщо всі y пропущено, середнє й відхилення — None, кореляція — недостатньо."""
    raw = _raw([("A", "2026-10-19", "group-1", str(i), "—") for i in range(3)])
    raw["record_id"] = ["A", "B", "C"]
    result = analysis.analyze(raw, threshold=10, variant=6)
    assert result.summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert result.summary["correlation"]["overall"]["status"] == "insufficient_data"
    assert result.group_summary.loc[0, "above_count"] == 0


def test_no_valid_rows_is_error() -> None:
    """Відсутність придатних рядків — помилка аналізу."""
    raw = _raw([("", "2026-10-19", "group-1", "1", "1")])
    with pytest.raises(analysis.AnalysisError):
        analysis.analyze(raw, threshold=10, variant=6)


def test_full_run_on_variant_data(tmp_path: Path) -> None:
    """Повний запуск на даних варіанта дає контрольні кількості з розділу 6.1."""
    output = tmp_path / "run"
    code = main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(output)])
    assert code == 0
    assert sorted(path.name for path in output.iterdir()) == [
        "clean.csv",
        "group_summary.csv",
        "rejected.csv",
        "summary.json",
    ]
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 6
    assert summary["threshold"] == 20000
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
    group_summary = pd.read_csv(output / "group_summary.csv")
    assert group_summary["rows"].tolist() == [9, 9, 8, 8]
    assert group_summary["known_y"].tolist() == [8, 8, 8, 8]
    assert group_summary["above_count"].tolist() == [4, 4, 4, 5]


def test_refuses_non_empty_output_dir(tmp_path: Path) -> None:
    """Непорожній каталог результатів не перезаписується."""
    (tmp_path / "old.txt").write_text("x", encoding="utf-8")
    code = main.main(["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path)])
    assert code == 1
    assert [path.name for path in tmp_path.iterdir()] == ["old.txt"]


def test_missing_input_file_returns_error(tmp_path: Path) -> None:
    """Відсутній вхідний файл — ненульовий код і жодних вихідних файлів."""
    output = tmp_path / "out"
    code = main.main(["--input-dir", str(tmp_path), "--output-dir", str(output)])
    assert code == 1
    assert not output.exists()

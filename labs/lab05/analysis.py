"""Очищення даних, групові зведення та обчислення (pandas, NumPy, SciPy)."""

import math
import re
from dataclasses import dataclass
from datetime import datetime

import numpy as np
import pandas as pd
from scipy import stats

GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKS = ("", "—")
MIN_PAIRS = 3
NUMBER_PATTERN = re.compile(r"\d+(?:\.\d+)?")
DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")
REJECT_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
    "reason",
]


class AnalysisError(ValueError):
    """Помилка обчислення або порушення контролю якості."""


@dataclass
class AnalysisResult:
    """Результати аналізу, готові до запису у файли."""

    clean: pd.DataFrame
    rejected: pd.DataFrame
    group_summary: pd.DataFrame
    summary: dict


def parse_number(text: str) -> float:
    """Перетворити текст на скінченне невід'ємне число або кинути ValueError."""
    prepared = text.strip().replace(",", ".")
    if not NUMBER_PATTERN.fullmatch(prepared):
        if re.fullmatch(r"-\d+(?:\.\d+)?", prepared):
            raise ValueError("від'ємне число")
        raise ValueError("неправильний числовий текст")
    value = float(prepared)
    if not math.isfinite(value):
        raise ValueError("нескінченне число")
    return value


def _parse_date(text: str) -> datetime:
    """Перевірити, що текст — реальна дата у форматі YYYY-MM-DD."""
    if not DATE_PATTERN.fullmatch(text):
        raise ValueError("дата не у форматі YYYY-MM-DD")
    try:
        return datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise ValueError("неіснуюча календарна дата") from None


def _check_row(row: pd.Series) -> tuple[datetime, float, float]:
    """Застосувати правила 3.3 до рядка; повернути (дата, x, y) або ValueError."""
    if not str(row["record_id"]).strip():
        raise ValueError("порожній record_id")
    observed_at = _parse_date(str(row["observed_at"]).strip())
    if str(row["group"]).strip() not in GROUPS:
        raise ValueError("невідома група")
    try:
        x = parse_number(str(row["x"]))
    except ValueError as exc:
        raise ValueError(f"x: {exc}") from None
    y_text = str(row["y"]).strip()
    if y_text in MISSING_Y_MARKS:
        return observed_at, x, math.nan
    try:
        y = parse_number(y_text)
    except ValueError as exc:
        raise ValueError(f"y: {exc}") from None
    return observed_at, x, y


def clean_table(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, int]:
    """Очистити первинну таблицю.

    Повертає чисту таблицю, таблицю відхилень (з колонкою reason) та кількість
    видалених повторних появ record_id серед придатних рядків.
    """
    valid_rows: list[dict[str, object]] = []
    rejected_rows: list[dict[str, object]] = []
    for _, row in raw.iterrows():
        try:
            observed_at, x, y = _check_row(row)
        except ValueError as exc:
            rejected = {column: row[column] for column in raw.columns}
            rejected["reason"] = str(exc)
            rejected_rows.append(rejected)
            continue
        valid_rows.append(
            {
                "source_file": row["source_file"],
                "card_index": int(row["card_index"]),
                "record_id": str(row["record_id"]).strip(),
                "observed_at": observed_at,
                "group": str(row["group"]).strip(),
                "x": x,
                "y": y,
            }
        )
    columns = [column for column in REJECT_COLUMNS if column != "reason"]
    valid = pd.DataFrame(valid_rows, columns=columns)
    valid["observed_at"] = pd.to_datetime(valid["observed_at"])
    valid["x"] = valid["x"].astype("float64")
    valid["y"] = valid["y"].astype("float64")
    clean = valid.drop_duplicates(subset="record_id", keep="first").reset_index(
        drop=True
    )
    duplicate_count = len(valid) - len(clean)
    rejected_table = pd.DataFrame(rejected_rows, columns=REJECT_COLUMNS)
    return clean, rejected_table, duplicate_count


def quality_metrics(
    raw_count: int, rejected_count: int, duplicate_count: int, clean: pd.DataFrame
) -> dict[str, int]:
    """Порахувати показники якості та перевірити рівність балансу рядків."""
    metrics = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if raw_count != rejected_count + duplicate_count + len(clean):
        raise AnalysisError("raw_count не дорівнює rejected + duplicate + clean")
    return metrics


def build_group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Зведення за групами: кількості, середнє, медіана, відбір за y >= T."""
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    rows = []
    for group, part in clean.groupby("group", sort=True):
        known = part["y"].dropna()
        rows.append(
            {
                "group": group,
                "rows": int(part["y"].size),
                "known_y": int(known.size),
                "missing_y": int(part["y"].size - known.size),
                "mean_y": float(known.mean()) if known.size else None,
                "median_y": float(known.median()) if known.size else None,
                "above_count": int((known >= threshold).sum()),
            }
        )
    return pd.DataFrame(rows, columns=columns)


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    mean = float(np.mean(values))
    std = float(np.std(values, ddof=0))
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise AnalysisError("середнє або стандартне відхилення не є скінченним")
    return {"mean_y": mean, "std_y": std}


def correlation(x: pd.Series, y: pd.Series) -> dict[str, object]:
    """Коефіцієнт Пірсона за повними парами (x, y) та його статус."""
    mask = x.notna() & y.notna()
    xs = x[mask].to_numpy(dtype=float)
    ys = y[mask].to_numpy(dtype=float)
    pairs = int(mask.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.all(xs == xs[0]) or np.all(ys == ys[0]):
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    r = float(stats.pearsonr(xs, ys).statistic)
    if not math.isfinite(r):
        raise AnalysisError("коефіцієнт кореляції не є скінченним")
    return {"pairs": pairs, "r": r, "status": "ok"}


def analyze(raw: pd.DataFrame, threshold: float, variant: int) -> AnalysisResult:
    """Виконати очищення та всі обчислення без запису файлів."""
    clean, rejected, duplicate_count = clean_table(raw)
    if clean.empty:
        raise AnalysisError("після очищення немає придатних рядків")
    quality = quality_metrics(len(raw), len(rejected), duplicate_count, clean)
    by_group = {
        str(group): correlation(part["x"], part["y"])
        for group, part in clean.groupby("group", sort=True)
    }
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary(clean),
        "correlation": {
            "overall": correlation(clean["x"], clean["y"]),
            "by_group": by_group,
        },
    }
    return AnalysisResult(
        clean=clean,
        rejected=rejected,
        group_summary=build_group_summary(clean, threshold),
        summary=summary,
    )

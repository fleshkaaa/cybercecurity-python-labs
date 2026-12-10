"""Запуск лабораторної №5: HTML -> очищення -> зведення -> кореляція."""

import argparse
import json
import sys
from pathlib import Path

from labs.lab05.analysis import AnalysisError, AnalysisResult, analyze
from labs.lab05.parsing import PageStructureError, build_raw_table
from shared.student import VARIANT_NUMBER

PAGE_FILES = ("page_1.html", "page_2.html")
# Варіант 6: «Туристичні пропозиції»; x — кількість ночей, y — вартість, грн.
THRESHOLD = 20000


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Розібрати аргументи командного рядка."""
    parser = argparse.ArgumentParser(description="Аналіз HTML-сторінок варіанта.")
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    return parser.parse_args(argv)


def _read_pages(input_dir: Path) -> list[tuple[str, str]]:
    """Прочитати page_1.html та page_2.html як UTF-8 у визначеному порядку."""
    return [
        (name, (input_dir / name).read_text(encoding="utf-8")) for name in PAGE_FILES
    ]


def _write_results(result: AnalysisResult, output_dir: Path) -> None:
    """Записати чотири вихідні файли (UTF-8, CSV без індексу)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    clean = result.clean.copy()
    clean["observed_at"] = clean["observed_at"].dt.strftime("%Y-%m-%d")
    clean.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
    result.rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
    result.group_summary.to_csv(
        output_dir / "group_summary.csv", index=False, encoding="utf-8"
    )
    text = json.dumps(result.summary, ensure_ascii=False, indent=2, allow_nan=False)
    (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """Виконати програму; повернути 0 за успіху та 1 за помилки."""
    args = _parse_args(argv)
    output_dir: Path = args.output_dir
    if output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir())):
        print(
            f"Каталог результатів не порожній: {output_dir}. Запуск без перезапису.",
            file=sys.stderr,
        )
        return 1
    try:
        pages = _read_pages(args.input_dir)
        raw = build_raw_table(pages)
        result = analyze(raw, THRESHOLD, VARIANT_NUMBER)
    except FileNotFoundError as exc:
        print(f"Не знайдено вхідний файл: {exc.filename}", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print("Вхідний файл не є коректним UTF-8 текстом.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(
            f"Не вдалося прочитати дані: {exc.strerror or 'помилка'}", file=sys.stderr
        )
        return 1
    except PageStructureError as exc:
        print(f"Неправильна структура сторінки: {exc}", file=sys.stderr)
        return 1
    except AnalysisError as exc:
        print(f"Помилка обчислення: {exc}", file=sys.stderr)
        return 1
    try:
        _write_results(result, output_dir)
    except OSError as exc:
        print(
            f"Не вдалося записати результати в {output_dir}: "
            f"{exc.strerror or 'помилка'}. Результат неповний.",
            file=sys.stderr,
        )
        return 1
    counts = result.summary["quality"]
    print(
        f"Готово: {counts['raw_count']} карток, чистих {counts['clean_count']}. "
        f"Результати: {output_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

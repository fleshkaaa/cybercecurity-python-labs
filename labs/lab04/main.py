"""Консольна утиліта: запис про вразливість NVD та правило варіанта."""

import argparse
import json
import re
import sys

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_id(value: str) -> str:
    """Перевірити формат ідентифікатора CVE (повний збіг)."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("очікується формат CVE-YYYY-NNNN")
    return value


def load_response(path: str) -> dict | None:
    """Прочитати UTF-8 JSON-файл; за помилки вивести повідомлення і повернути None."""
    try:
        with open(path, encoding="utf-8") as file:
            payload = json.load(file)
    except OSError as exc:
        print(
            f"Не вдалося прочитати файл: {exc.strerror or 'помилка'}.", file=sys.stderr
        )
        return None
    except json.JSONDecodeError:
        print("Файл не містить коректного JSON.", file=sys.stderr)
        return None
    except ValueError:
        print("Файл не є коректним UTF-8 текстом.", file=sys.stderr)
        return None
    if not isinstance(payload, dict):
        print("Корінь JSON має бути об'єктом.", file=sys.stderr)
        return None
    return payload


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Розібрати аргументи командного рядка."""
    parser = argparse.ArgumentParser(description="Перевірка запису NVD за варіантом.")
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument("--input", help="локальний JSON-файл (без запитів до мережі)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Запустити утиліту та повернути код завершення (0, 1 або 2)."""
    args = _parse_args(argv)
    variant = VARIANT_NUMBER
    if isinstance(variant, bool) or not isinstance(variant, int):
        print("VARIANT_NUMBER має бути цілим числом від 1 до 15.", file=sys.stderr)
        return 2
    if not 1 <= variant <= 15:
        print("VARIANT_NUMBER має бути цілим числом від 1 до 15.", file=sys.stderr)
        return 2

    if args.input is not None:
        payload = load_response(args.input)
        if payload is None:
            return 1
    else:
        try:
            payload = api_client.fetch_response(args.cve)
        except api_client.ApiError as exc:
            print(f"Помилка отримання даних: {exc}", file=sys.stderr)
            return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        print(f"Помилка перевірки даних: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

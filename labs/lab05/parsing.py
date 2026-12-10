"""Розбір HTML-сторінок: картки спостережень -> первинні записи."""

import pandas as pd
from bs4 import BeautifulSoup, Tag

CARD_SELECTOR = "main#measurements article.measurement"
CONTAINER_SELECTOR = "main#measurements"
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """Сторінка не містить очікуваного контейнера або карток."""


def _text(card: Tag, selector: str) -> str:
    """Повернути текст першого елемента за селектором або порожній рядок."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attribute(element: Tag | None, name: str) -> str:
    """Повернути атрибут елемента без пробілів або порожній рядок."""
    if element is None:
        return ""
    value = element.get(name)
    if not isinstance(value, str):
        return ""
    return value.strip()


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Виділити первинні записи з тексту однієї сторінки.

    Функція не читає файли й не аналізує числа: x та y лишаються рядками.
    """
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one(CONTAINER_SELECTOR) is None:
        raise PageStructureError(f"{source_file}: немає контейнера main#measurements")
    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(f"{source_file}: у контейнері немає карток")
    records: list[dict[str, object]] = []
    for index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attribute(card, "data-id"),
                "observed_at": _attribute(card.select_one("time"), "datetime"),
                "group": _text(card, ".group"),
                "x": _text(card, ".x"),
                "y": _text(card, ".y"),
            }
        )
    return records


def build_raw_table(pages: list[tuple[str, str]]) -> pd.DataFrame:
    """Об'єднати записи сторінок (ім'я файла, HTML) в одну первинну таблицю."""
    records: list[dict[str, object]] = []
    for source_file, html in pages:
        records.extend(parse_page(html, source_file))
    return pd.DataFrame(records, columns=RAW_COLUMNS)

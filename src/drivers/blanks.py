"""Privileged Blanks & Export Driver: anti-injection CSV export and escaped printable HTML blanks."""

from __future__ import annotations

import csv
import html
import io
from typing import Any

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV/Excel Formula Injection by prefixing dangerous leading characters with '."""
    text = "" if value is None else str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def export_safe_csv(columns: list[str], rows: list[dict[str, Any]]) -> bytes:
    """Export tabular rows to UTF-8-BOM CSV with every cell protected against Formula Injection."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([sanitize_csv_cell(col) for col in columns])
    for row in rows:
        writer.writerow([sanitize_csv_cell(row.get(col, "")) for col in columns])
    return buf.getvalue().encode("utf-8-sig")


def render_named_html_blanks(
    event_title: str,
    template_title: str,
    records: list[dict[str, Any]],
) -> str:
    """Render strictly HTML-escaped printable named blanks (zero SSTI / XSS risk)."""
    safe_event = html.escape(event_title)
    safe_tpl = html.escape(template_title)
    cards: list[str] = []
    for idx, rec in enumerate(records, start=1):
        fio = html.escape(str(rec.get("full_name", "")))
        grade = html.escape(str(rec.get("grade", "")))
        code = html.escape(str(rec.get("local_id", "")))
        cards.append(
            f'<div class="blank-card">'
            f'<h3>{safe_tpl} #{idx}</h3>'
            f'<p><strong>Мероприятие:</strong> {safe_event}</p>'
            f'<p><strong>ФИО:</strong> {fio}</p>'
            f'<p><strong>Класс:</strong> {grade} · <strong>Код:</strong> <code>{code}</code></p>'
            f'</div>'
        )
    body = "".join(cards)
    return (
        "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
        f"<title>{safe_tpl}</title>"
        "<style>body{font-family:sans-serif;padding:16px}.blank-card{border:1px solid #333;"
        "padding:14px;margin-bottom:14px;page-break-inside:avoid}</style>"
        f"</head><body>{body}</body></html>"
    )

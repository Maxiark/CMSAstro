"""Tabular results importer (CSV/XLSX) with FIO/login matching and safe rejected-rows CSV export."""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SPACE_RE = re.compile(r"\s+")

_FIO_ALIASES = ("full_name", "fio", "фио", "участник", "фамилия имя отчество")
_LOGIN_ALIASES = ("login", "логин", "username", "external_id")
_GRADE_ALIASES = ("grade", "класс")
_REGION_ALIASES = ("region", "регион", "субъект")
_SCORE_ALIASES = ("score", "value", "балл", "баллы", "результат", "итог")


def normalize_fio(raw: str) -> str:
    """Normalize Russian/Latin full name for fuzzy matching (lowercase, single spaces, ё->е)."""
    cleaned = _SPACE_RE.sub(" ", raw.strip()).lower().replace("ё", "е")
    return cleaned


def _sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV/Excel formula injection."""
    text = "" if value is None else str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _pick_col(row: dict[str, str], aliases: tuple[str, ...]) -> str:
    """Find first matching column value case-insensitively."""
    lowered = {k.strip().lower(): v for k, v in row.items() if k}
    for alias in aliases:
        if alias in lowered and str(lowered[alias]).strip():
            return str(lowered[alias]).strip()
    return ""


def parse_tabular_bytes(filename: str, raw: bytes) -> tuple[list[str], list[dict[str, str]]]:
    """Parse uploaded CSV (UTF-8/CP1251, comma/semicolon) or XLSX file into header + row dicts."""
    lower_name = filename.lower()
    if lower_name.endswith(".xlsx"):
        import openpyxl

        wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        ws = wb.active
        if ws is None:
            return [], []
        rows_iter = ws.iter_rows(values_only=True)
        try:
            raw_headers = next(rows_iter)
        except StopIteration:
            return [], []
        headers = [str(h).strip() if h is not None else f"col_{i}" for i, h in enumerate(raw_headers)]
        records: list[dict[str, str]] = []
        for vals in rows_iter:
            if all(v is None or str(v).strip() == "" for v in vals):
                continue
            rec = {
                headers[i]: ("" if i >= len(vals) or vals[i] is None else str(vals[i]).strip())
                for i in range(len(headers))
            }
            records.append(rec)
        return headers, records

    # CSV fallback: try UTF-8-SIG first, then Windows-1251 (common in Russian Excel exports)
    decoded: str
    try:
        decoded = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        decoded = raw.decode("cp1251", errors="replace")

    sample = decoded[:2048]
    delimiter = ";" if sample.count(";") > sample.count(",") else ","
    reader = csv.DictReader(io.StringIO(decoded), delimiter=delimiter)
    headers = [h.strip() for h in (reader.fieldnames or []) if h]
    records = []
    for r in reader:
        cleaned = {k.strip(): (v or "").strip() for k, v in r.items() if k}
        if any(cleaned.values()):
            records.append(cleaned)
    return headers, records


@dataclass
class ImportMatchResult:
    """Structured outcome of matching tabular rows against Core subjects."""

    total_rows: int = 0
    matched: list[dict[str, Any]] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    created_subjects: int = 0


def match_rows_to_subjects(
    rows: list[dict[str, str]],
    candidates: list[dict[str, Any]],
) -> ImportMatchResult:
    """Match tabular rows against candidate subjects by login or normalized FIO (+ grade/region disambiguation)."""
    by_login: dict[str, dict[str, Any]] = {}
    by_fio: dict[str, list[dict[str, Any]]] = {}
    for cand in candidates:
        if cand.get("login"):
            by_login[str(cand["login"]).strip().lower()] = cand
        if cand.get("full_name"):
            key = normalize_fio(str(cand["full_name"]))
            by_fio.setdefault(key, []).append(cand)

    result = ImportMatchResult(total_rows=len(rows))
    for idx, row in enumerate(rows, start=1):
        login_val = _pick_col(row, _LOGIN_ALIASES)
        fio_val = _pick_col(row, _FIO_ALIASES)
        grade_raw = _pick_col(row, _GRADE_ALIASES)
        region_val = _pick_col(row, _REGION_ALIASES)
        score_raw = _pick_col(row, _SCORE_ALIASES)

        if not score_raw:
            result.rejected.append({**row, "error_reason": "Пустое значение результата (колонка score/value/балл)"})
            continue

        parsed_value: Any = score_raw
        try:
            num = float(score_raw.replace(",", "."))
            parsed_value = int(num) if num.is_integer() else round(num, 4)
        except ValueError:
            parsed_value = score_raw

        parsed_grade: int | None = None
        if grade_raw:
            try:
                parsed_grade = int(float(grade_raw.replace(",", ".")))
            except ValueError:
                parsed_grade = None

        matched_cand: dict[str, Any] | None = None
        if login_val and login_val.lower() in by_login:
            matched_cand = by_login[login_val.lower()]
        elif fio_val:
            hits = list(by_fio.get(normalize_fio(fio_val), []))
            if len(hits) > 1 and parsed_grade is not None:
                hits = [h for h in hits if h.get("grade") == parsed_grade]
            if len(hits) > 1 and region_val:
                r_low = region_val.lower()
                hits = [h for h in hits if str(h.get("region") or "").lower() == r_low]
            if len(hits) == 1:
                matched_cand = hits[0]
            elif len(hits) > 1:
                result.rejected.append(
                    {
                        **row,
                        "error_reason": f"Неоднозначное совпадение ФИО ({len(hits)} участника) — уточните класс, регион или логин",
                    }
                )
                continue
        else:
            result.rejected.append({**row, "error_reason": "Не указаны ни ФИО, ни логин участника"})
            continue

        if matched_cand is None:
            result.rejected.append({**row, "error_reason": "Участник не найден в базе контингента"})
            continue

        gid: UUID = matched_cand["gid"]
        result.matched.append(
            {
                "row_num": idx,
                "gid": gid,
                "display_label": matched_cand.get("full_name") or matched_cand.get("login") or "Участник",
                "value": parsed_value,
                "grade": parsed_grade,
                "region": region_val,
            }
        )
    return result


def build_rejected_csv(headers: list[str], rejected_rows: list[dict[str, Any]]) -> bytes:
    """Serialize rejected import rows with error_reason column and anti-formula-injection protection."""
    cols = [h for h in headers if h != "error_reason"] + ["error_reason"]
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow([_sanitize_csv_cell(c) for c in cols])
    for row in rejected_rows:
        writer.writerow([_sanitize_csv_cell(row.get(c, "")) for c in cols])
    return buf.getvalue().encode("utf-8-sig")

"""Narrow CoreStore protocol, PostgreSQL asyncpg adapter, and InMemory store for testing."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from uuid import UUID, uuid4

from src.core.contracts import BlindSubjectRecord, FieldCatalogItem
from src.core.crypto import hash_password, verify_api_key, verify_password
from src.core.manifest_gate import ModulePrincipal


DEFAULT_SITE_SETTINGS: dict[str, Any] = {
    "site_title": "Олимпиадная система",
    "site_subtitle": "Единый портал олимпиадного контингента",
    "support_contact": "",
    "registration_mode": "closed",
    "announcement_banner": "",
    "nav_apps": [],
    "deadlines": [],
    "module_names": {},
    "notifier_settings": {},
    "messenger_bind_tokens": {},
    "site_timezone": "Europe/Moscow",
    "meal_cutoffs": {"breakfast": "09:00", "lunch": "14:00", "dinner": "19:00"},
    "default_camp_form": None,
}


DEFAULT_PAIR_TIMES: list[tuple[str, str]] = [
    ("1 пара", "9:15 - 10:45"),
    ("2 пара", "11:00 - 12:30"),
    ("3 пара", "14:15 - 15:45"),
    ("4 пара", "16:00 - 17:30"),
    ("5 пара", "17:45 - 19:00"),
    ("6 пара", "19:30 - 21:00"),
]


def _build_default_timetable_rows(pairs_count: int = 5, pair_times: list[str] | None = None) -> list[dict[str, Any]]:
    """Build a standard camp daily timetable template with regime rows and customizable pair slots."""
    n = max(1, min(6, int(pairs_count)))
    rows: list[dict[str, Any]] = [
        {"row_id": "r_wakeup", "kind": "common", "label": "", "time": "7:30", "title": "Подъем", "cells": {}},
        {"row_id": "r_breakfast", "kind": "common", "label": "", "time": "8:30 - 9:00", "title": "Завтрак", "cells": {}},
    ]
    for i in range(n):
        lbl, def_t = DEFAULT_PAIR_TIMES[i]
        t_val = (pair_times[i].strip() if pair_times and i < len(pair_times) and pair_times[i].strip() else def_t)
        rows.append({"row_id": f"r_pair_{i+1}", "kind": "pair", "label": lbl, "time": t_val, "title": "", "cells": {}})
        if i == 1:
            rows.append({"row_id": "r_walk", "kind": "common", "label": "", "time": "12:30 - 13:45", "title": "Прогулка / свободное время", "cells": {}})
            rows.append({"row_id": "r_lunch", "kind": "common", "label": "", "time": "13:45 - 14:15", "title": "Обед", "cells": {}})
    rows.extend([
        {"row_id": "r_dinner", "kind": "common", "label": "", "time": "19:00 - 19:30", "title": "Ужин", "cells": {}},
        {"row_id": "r_evening", "kind": "pair", "label": "Мероприятия", "time": "20:00 - 22:00", "title": "", "cells": {}},
        {"row_id": "r_soft_curfew", "kind": "common", "label": "", "time": "22:15", "title": "Мягкий отбой (находимся в своих комнатах, не шумим)", "cells": {}},
        {"row_id": "r_hard_curfew", "kind": "common", "label": "", "time": "22:45", "title": "Жесткий отбой (спим)", "cells": {}},
    ])
    return rows


PLUSNIK_WEIGHTS: dict[str, float] = {"+": 1.0, "+.": 0.8, "±": 0.5, "-.": 0.2, "-": 0.0, "": 0.0}


def _parse_plusnik_mark_value(mark: str, max_pts: float = 1.0) -> tuple[str, float]:
    """Parse a plusnik mark (symbol +, +., ±, -., -, н or numeric score) into (display_str, numeric_value)."""
    raw = str(mark or "").strip()
    if not raw:
        return ("", 0.0)
    low = raw.lower()
    if low in {"н", "n", "н/б", "abs"}:
        return ("н", 0.0)
    if raw in {"+-", "-+"}:
        raw = "±"
    if raw in PLUSNIK_WEIGHTS:
        return (raw, round(PLUSNIK_WEIGHTS[raw] * max(0.0, float(max_pts)), 2))
    try:
        num = float(raw.replace(",", "."))
        if num < 0:
            num = 0.0
        if num > 1000:
            num = 1000.0
        num = round(num, 2)
        disp = str(int(num)) if num == int(num) else f"{num:g}"
        return (disp, num)
    except ValueError:
        return ("", 0.0)


def _sheet_problem_max(sheet: dict[str, Any], prob: str) -> float:
    """Return max points for a problem inside a plusnik sheet."""
    pmax = sheet.get("problem_max") if isinstance(sheet.get("problem_max"), dict) else {}
    if prob in pmax:
        try:
            return max(0.0, float(pmax[prob]))
        except (TypeError, ValueError):
            pass
    try:
        return max(0.0, float(sheet.get("default_max") or 1.0))
    except (TypeError, ValueError):
        return 1.0


def _normalize_plusnik_sheet_groups(plusnik_cfg: Any) -> list[dict[str, Any]]:
    """Return normalized configurable sheet groups (e.g. Seminars, Practicums, Tests) with one default."""
    raw = plusnik_cfg.get("sheet_groups") if isinstance(plusnik_cfg, dict) else None
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    if isinstance(raw, list):
        for g in raw:
            if not isinstance(g, dict):
                continue
            gid = str(g.get("group_id") or "").strip()
            name = str(g.get("name") or "").strip()
            if not gid or not name or gid in seen:
                continue
            seen.add(gid)
            out.append({"group_id": gid, "name": name, "is_default": bool(g.get("is_default", False))})
    if not out:
        out = [{"group_id": "sg_default", "name": "Основная", "is_default": True}]
    if not any(g["is_default"] for g in out):
        out[0]["is_default"] = True
    return out


def _default_plusnik_sheet_group_id(plusnik_cfg: Any) -> str:
    """Return group_id of the default sheet group."""
    groups = _normalize_plusnik_sheet_groups(plusnik_cfg)
    for g in groups:
        if g.get("is_default"):
            return str(g["group_id"])
    return str(groups[0]["group_id"])


def _compute_plusnik_totals_detailed(plusnik_cfg: Any) -> dict[str, Any]:
    """Compute total and per-sheet-group plusnik scores per local_id."""
    if not isinstance(plusnik_cfg, dict):
        return {"totals": {}, "by_group": {}, "sheet_groups": _normalize_plusnik_sheet_groups({})}
    sheet_groups = _normalize_plusnik_sheet_groups(plusnik_cfg)
    def_gid = _default_plusnik_sheet_group_id(plusnik_cfg)
    valid_gids = {g["group_id"] for g in sheet_groups}
    sheets = plusnik_cfg.get("sheets") or []
    marks = plusnik_cfg.get("marks") if isinstance(plusnik_cfg.get("marks"), dict) else {}
    totals: dict[str, float] = {}
    by_group: dict[str, dict[str, float]] = {}
    for sh in sheets:
        sid = str(sh.get("sheet_id") or "")
        sgid = str(sh.get("sheet_group_id") or def_gid)
        if sgid not in valid_gids:
            sgid = def_gid
        smarks = marks.get(sid) if isinstance(marks.get(sid), dict) else {}
        for lid, stu_m in smarks.items():
            if not isinstance(stu_m, dict):
                continue
            s_sum = 0.0
            for prob, cell in stu_m.items():
                m_str = str(cell.get("mark", "")) if isinstance(cell, dict) else str(cell or "")
                _, val = _parse_plusnik_mark_value(m_str, _sheet_problem_max(sh, str(prob)))
                s_sum += val
            lid_s = str(lid)
            totals[lid_s] = round(totals.get(lid_s, 0.0) + s_sum, 2)
            bg = by_group.setdefault(lid_s, {})
            bg[sgid] = round(bg.get(sgid, 0.0) + s_sum, 2)
    return {"totals": totals, "by_group": by_group, "sheet_groups": sheet_groups}


def _compute_plusnik_totals(plusnik_cfg: Any) -> dict[str, float]:
    """Compute total plusnik score per local_id across all sheets."""
    return _compute_plusnik_totals_detailed(plusnik_cfg)["totals"]


DEFAULT_CAMP_PERMISSIONS: dict[str, dict[str, str]] = {
    "plusnik":        {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "view", "TEACHER": "edit", "JURY": "edit"},
    "summary":        {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "view", "TEACHER": "view", "JURY": "view"},
    "schedule":       {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "view", "TEACHER": "view", "JURY": "view"},
    "housing":        {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "edit", "TEACHER": "view", "JURY": "none"},
    "groups":         {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "edit", "TEACHER": "view", "JURY": "view"},
    "headcount":      {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "edit", "TEACHER": "none", "JURY": "none"},
    "docs_scans":     {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "none", "TEACHER": "none", "JURY": "none"},
    "docs_originals": {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "edit", "TEACHER": "none", "JURY": "none"},
    "announcements":  {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "edit", "TEACHER": "view", "JURY": "view"},
    "forms":          {"ADMIN": "edit", "CURATOR": "edit", "COUNSELOR": "edit", "TEACHER": "none", "JURY": "none"},
}


def _normalize_camp_permissions(raw: Any) -> dict[str, dict[str, str]]:
    """Normalize camp section-by-role permissions matrix with defaults."""
    out: dict[str, dict[str, str]] = {}
    raw_d = raw if isinstance(raw, dict) else {}
    for sec, defaults in DEFAULT_CAMP_PERMISSIONS.items():
        sec_in = raw_d.get(sec) if isinstance(raw_d.get(sec), dict) else {}
        sec_out: dict[str, str] = {}
        for role, def_lvl in defaults.items():
            if role == "ADMIN":
                sec_out[role] = "edit"
            else:
                v = str(sec_in.get(role) or def_lvl).strip().lower()
                sec_out[role] = v if v in {"none", "view", "edit"} else def_lvl
        out[sec] = sec_out
    return out


def compute_camp_social_scores(
    entries: list[dict[str, Any]], base_score: int = 100
) -> dict[str, int]:
    """Compute social rating score per local_id starting from base_score (default 100) using active entries."""
    scores: dict[str, int] = {}
    for e in entries:
        if e.get("cancelled_at"):
            continue
        lid = str(e.get("local_id") or "").strip()
        if not lid:
            continue
        try:
            d = int(e.get("delta") or 0)
        except (TypeError, ValueError):
            d = 0
        scores[lid] = scores.get(lid, base_score) + d
    return scores



MEAL_POS_LABELS: dict[str, str] = {
    "before_breakfast": "До завтрака",
    "after_breakfast": "После завтрака",
    "after_lunch": "После обеда",
    "after_dinner": "После ужина",
}


def _meals_from_override(entry: Any) -> tuple[bool, bool, bool, bool, str]:
    """Return (breakfast, lunch, dinner, present_end_of_day, meta_label) from a daily override entry."""
    if isinstance(entry, bool):
        return (entry, entry, entry, entry, "")
    if isinstance(entry, dict):
        ev = str(entry.get("event") or "").strip()
        pos = str(entry.get("meal_pos") or "before_breakfast").strip()
        if ev == "depart":
            if pos == "before_breakfast":
                return (False, False, False, False, "Уехал до завтрака")
            if pos == "after_breakfast":
                return (True, False, False, False, "Уехал после завтрака")
            if pos == "after_lunch":
                return (True, True, False, False, "Уехал после обеда")
            return (True, True, True, False, "Уехал после ужина")
        if ev == "arrive":
            if pos == "before_breakfast":
                return (True, True, True, True, "Заехал до завтрака")
            if pos == "after_breakfast":
                return (False, True, True, True, "Заехал после завтрака")
            if pos == "after_lunch":
                return (False, False, True, True, "Заехал после обеда")
            return (False, False, False, True, "Заехал после ужина")
        pres = bool(entry.get("present", True))
        return (pres, pres, pres, pres, str(entry.get("note") or ""))
    pres = bool(entry)
    return (pres, pres, pres, pres, "")


def _is_present_at_time(
    entry: Any,
    b: bool,
    l: bool,
    dn: bool,
    current_hhmm: str,
    cutoffs: dict[str, str],
) -> bool:
    """Determine whether a person is physically on base right now given meal cutoffs (breakfast/lunch/dinner)."""
    c_b = str(cutoffs.get("breakfast") or "09:00")
    c_l = str(cutoffs.get("lunch") or "14:00")
    c_d = str(cutoffs.get("dinner") or "19:00")
    if current_hhmm < c_b:
        phase = 0  # before breakfast
    elif current_hhmm < c_l:
        phase = 1  # after breakfast, before lunch
    elif current_hhmm < c_d:
        phase = 2  # after lunch, before dinner
    else:
        phase = 3  # after dinner

    if isinstance(entry, dict):
        ev = str(entry.get("event") or "").strip()
        pos = str(entry.get("meal_pos") or "before_breakfast").strip()
        if ev == "depart":
            if pos == "before_breakfast":
                return False
            if pos == "after_breakfast":
                return phase == 0
            if pos == "after_lunch":
                return phase <= 1
            return phase <= 2  # after_dinner
        if ev == "arrive":
            if pos == "before_breakfast":
                return True
            if pos == "after_breakfast":
                return phase >= 1
            if pos == "after_lunch":
                return phase >= 2
            return phase >= 3  # after_dinner
    if phase == 0:
        return bool(b)
    if phase == 1:
        return bool(l)
    return bool(dn)

DEFAULT_CAMP_FORM_CONFIG: dict[str, Any] = {
    "questions": [
        {
            "key": "tshirt_size",
            "label": "Размер футболки",
            "type": "select",
            "options": ["XS", "S", "M", "L", "XL"],
            "required": True,
        },
        {
            "key": "dietary_notes",
            "label": "Особенности питания / аллергии",
            "type": "text",
            "options": [],
            "required": True,
        },
        {
            "key": "emergency_contact",
            "label": "Экстренный контакт родителя (имя и телефон)",
            "type": "text",
            "options": [],
            "required": True,
        },
    ],
    "documents": [
        {"key": "passport_scan", "label": "Скан паспорта / свидетельства о рождении", "required": True, "storage_class": "pii_vault", "ttl_days": 0, "reusable_key": "passport"},
        {"key": "school_cert", "label": "Справка из школы", "required": True, "storage_class": "event_ttl", "ttl_days": 90, "reusable_key": ""},
        {"key": "medical_cert", "label": "Медицинская справка (079/у)", "required": True, "storage_class": "pii_vault", "ttl_days": 0, "reusable_key": ""},
        {"key": "parent_consent", "label": "Согласие родителя на участие", "required": True, "storage_class": "pii_vault", "ttl_days": 0, "reusable_key": ""},
    ],
}


REUSABLE_DOC_KEYS: list[dict[str, str]] = [
    {"key": "passport", "label": "Паспорт / свидетельство о рождении"},
    {"key": "snils", "label": "СНИЛС"},
    {"key": "oms", "label": "Полис ОМС"},
    {"key": "birth_cert", "label": "Свидетельство о рождении"},
    {"key": "parent_passport", "label": "Паспорт родителя"},
    {"key": "consent_pd", "label": "Согласие на обработку ПДн"},
]


PROFILE_LINKED_FIELDS: list[dict[str, str]] = [
    {"profile_key": "phone", "label": "Телефон участника"},
    {"profile_key": "parent_name", "label": "ФИО родителя / законного представителя"},
    {"profile_key": "parent_phone", "label": "Телефон родителя"},
    {"profile_key": "school", "label": "Школа"},
    {"profile_key": "birth_date", "label": "Дата рождения"},
    {"profile_key": "email", "label": "Email участника"},
    {"profile_key": "telegram", "label": "Telegram участника"},
]


def _rating_output_key(event_id: UUID, existing_key: str = "") -> str:
    clean = str(existing_key or "").strip()
    if clean.startswith("mod.rating.") and len(clean) > len("mod.rating."):
        return clean
    return f"mod.rating.r_{str(event_id).replace('-', '')[:8]}"


def _parse_event_scoped_metric(metric_key: str) -> tuple[UUID | None, str]:
    """Parse optional 'ev:<uuid>:<field_key>' into (event_id, field_key)."""
    mk = str(metric_key or "").strip()
    if mk.startswith("ev:"):
        parts = mk.split(":", 2)
        if len(parts) == 3 and parts[2]:
            try:
                return UUID(parts[1]), parts[2]
            except ValueError:
                pass
    return None, mk


def _parse_grade_filter(raw: str) -> set[int]:
    """Parse grade filter like '9, 10' or '9-11' into a set of integer grades."""
    out: set[int] = set()
    for part in str(raw or "").replace(";", ",").split(","):
        p = part.strip()
        if not p:
            continue
        if "-" in p:
            bounds = p.split("-", 1)
            if bounds[0].strip().isdigit() and bounds[1].strip().isdigit():
                lo, hi = int(bounds[0].strip()), int(bounds[1].strip())
                if lo <= hi:
                    for g in range(max(1, lo), min(12, hi) + 1):
                        out.add(g)
        elif p.isdigit():
            g = int(p)
            if 1 <= g <= 12:
                out.add(g)
    return out


def _norm_ru_py(val: str) -> str:
    return str(val or "").strip().lower().replace("ё", "е")


def _compute_plusnik_scores_from_cfg(
    pl: dict[str, Any],
    lid_to_gid: dict[str, UUID],
    group_id: str | None = None,
) -> dict[UUID, float]:
    """Compute live per-student plusnik totals directly from camp config_json['plusnik'] (all sheets or one sheet_group)."""
    sheets = pl.get("sheets") or []
    marks_by_sheet = pl.get("marks") if isinstance(pl.get("marks"), dict) else {}
    sg_list = _normalize_plusnik_sheet_groups(pl)
    def_sg_id = next((str(g["group_id"]) for g in sg_list if g.get("is_default")), str(sg_list[0]["group_id"]))
    totals: dict[UUID, float] = {}
    touched: set[UUID] = set()
    for sh in sheets:
        sid = str(sh.get("sheet_id") or "")
        if not sid:
            continue
        sh_sg = str(sh.get("sheet_group_id") or def_sg_id)
        if group_id is not None and sh_sg != group_id:
            continue
        sh_marks = marks_by_sheet.get(sid)
        if not isinstance(sh_marks, dict):
            continue
        for lid, stu_marks in sh_marks.items():
            gid = lid_to_gid.get(str(lid))
            if gid is None or not isinstance(stu_marks, dict):
                continue
            sh_sum = 0.0
            has_any = False
            for pk, v in stu_marks.items():
                if isinstance(v, dict):
                    raw_m = str(v.get("mark") or "").strip()
                else:
                    raw_m = str(v or "").strip()
                if not raw_m:
                    continue
                has_any = True
                _, val = _parse_plusnik_mark_value(raw_m, _sheet_problem_max(sh, str(pk)))
                sh_sum += val
            if has_any:
                touched.add(gid)
                totals[gid] = round(totals.get(gid, 0.0) + sh_sum, 2)
    return {g: totals[g] for g in touched}


def _normalize_rating_config(event_id: UUID, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raw = {}
    comps_out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for c in raw.get("components") or []:
        if not isinstance(c, dict):
            continue
        fk = str(c.get("field_key", "") or "").strip()
        if not fk or fk in seen:
            continue
        try:
            w = float(c.get("weight", 0.0))
        except (TypeError, ValueError):
            w = 0.0
        seen.add(fk)
        comps_out.append({"field_key": fk, "weight": w, "label": str(c.get("label") or fk).strip()})
    raw_flt = raw.get("filters") if isinstance(raw.get("filters"), dict) else {}
    filters = {
        "grades": str(raw_flt.get("grades") or "").strip(),
        "region": str(raw_flt.get("region") or "").strip(),
        "school": str(raw_flt.get("school") or "").strip(),
    }
    return {
        "output_field_key": _rating_output_key(event_id, str(raw.get("output_field_key", ""))),
        "components": comps_out,
        "filters": filters,
    }


def _normalize_reusable_doc_key(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if not s:
        return ""
    return re.sub(r"[^a-z0-9_-]+", "_", s).strip("_")[:40]


def _normalize_camp_doc_spec(d: dict[str, Any]) -> dict[str, Any]:
    sc = str(d.get("storage_class", "pii_vault") or "pii_vault").strip()
    if sc not in {"pii_vault", "event_ttl"}:
        sc = "pii_vault"
    try:
        ttl = int(d.get("ttl_days") or 90)
    except (TypeError, ValueError):
        ttl = 90
    ttl = max(1, min(3650, ttl)) if sc == "event_ttl" else 0
    return {
        "key": str(d.get("key", "")).strip(),
        "label": str(d.get("label", "")).strip(),
        "required": bool(d.get("required", True)),
        "require_original": bool(d.get("require_original", False)),
        "storage_class": sc,
        "ttl_days": ttl,
        "reusable_key": _normalize_reusable_doc_key(d.get("reusable_key")),
    }


def _normalize_camp_form_config(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {
            "questions": [dict(q) for q in DEFAULT_CAMP_FORM_CONFIG["questions"]],
            "documents": [_normalize_camp_doc_spec(d) for d in DEFAULT_CAMP_FORM_CONFIG["documents"]],
        }
    qs = raw.get("questions")
    ds = raw.get("documents")
    norm_ds = (
        [_normalize_camp_doc_spec(d) for d in ds if isinstance(d, dict) and str(d.get("key", "")).strip()]
        if isinstance(ds, list)
        else [_normalize_camp_doc_spec(d) for d in DEFAULT_CAMP_FORM_CONFIG["documents"]]
    )
    return {
        "questions": [dict(q) for q in qs if isinstance(q, dict) and str(q.get("key", "")).strip()] if isinstance(qs, list) else [dict(q) for q in DEFAULT_CAMP_FORM_CONFIG["questions"]],
        "documents": norm_ds,
    }





ARRIVAL_MEAL_IDX: dict[str, int] = {"morning": 0, "day": 1, "evening": 2}
DEPARTURE_MEAL_IDX: dict[str, int] = {"morning": 0, "day": 1, "evening": 2}
_NO_DIET_VALUES = {"", "-", "—", "нет", "нету", "no", "none", "н/д"}


def _parse_iso_date(val: Any):
    s = str(val or "").strip()
    if not s:
        return None
    try:
        return datetime.strptime(s[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def _meals_on_date(d, arr_d, arr_slot: str, dep_d, dep_slot: str) -> tuple[bool, bool, bool]:
    """Return (breakfast, lunch, dinner) booleans for date d given arrival/departure dates & slots."""
    if arr_d is None or dep_d is None or d < arr_d or d > dep_d:
        return (False, False, False)
    min_m = ARRIVAL_MEAL_IDX.get(arr_slot, 0) if d == arr_d else 0
    max_m = DEPARTURE_MEAL_IDX.get(dep_slot, 2) if d == dep_d else 2
    if min_m > max_m:
        return (False, False, False)
    return (min_m <= 0 <= max_m, min_m <= 1 <= max_m, min_m <= 2 <= max_m)


def _build_headcount_report(
    cfg: dict[str, Any],
    apps: list[dict[str, Any]],
    staff_rows: list[dict[str, Any]],
    *,
    now_local: datetime | None = None,
    meal_cutoffs: dict[str, str] | None = None,
) -> dict[str, Any]:
    hc = cfg.get("headcount") if isinstance(cfg.get("headcount"), dict) else {}
    info_cfg = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
    now_dt = now_local or datetime.now(timezone.utc)
    today = now_dt.date()
    today_iso = today.isoformat()
    current_hhmm = now_dt.strftime("%H:%M")
    cutoffs = meal_cutoffs or {"breakfast": "09:00", "lunch": "14:00", "dinner": "19:00"}

    start_d = _parse_iso_date(hc.get("start_date")) or _parse_iso_date(info_cfg.get("start_date")) or today
    end_d = _parse_iso_date(hc.get("end_date")) or _parse_iso_date(info_cfg.get("end_date")) or (start_d + timedelta(days=6))
    if end_d < start_d:
        end_d = start_d
    if (end_d - start_d).days > 60:
        end_d = start_d + timedelta(days=60)

    stu_sched = hc.get("students") if isinstance(hc.get("students"), dict) else {}
    stf_sched = hc.get("staff") if isinstance(hc.get("staff"), dict) else {}

    students_out: list[dict[str, Any]] = []
    dietary_alerts: list[dict[str, str]] = []

    for a in apps:
        lid = str(a["local_id"])
        st = str(a.get("status") or "")
        sc = stu_sched.get(lid) if isinstance(stu_sched.get(lid), dict) else {}
        default_arr = start_d.isoformat() if st in {"CONFIRMED", "CHECKED_IN"} else ""
        default_dep = end_d.isoformat() if st in {"CONFIRMED", "CHECKED_IN"} else ""
        arr_s = str(sc.get("arrival_date") if "arrival_date" in sc else default_arr or "").strip()
        dep_s = str(sc.get("departure_date") if "departure_date" in sc else default_dep or "").strip()
        arr_slot = str(sc.get("arrival_slot") or "morning")
        dep_slot = str(sc.get("departure_slot") or "evening")
        q = a.get("questionnaire") if isinstance(a.get("questionnaire"), dict) else {}
        q_diet = str(q.get("dietary_notes") or "").strip()
        diet = str(sc.get("dietary_override") if "dietary_override" in sc else q_diet).strip()
        name = str(a.get("full_name") or a.get("display_label") or a.get("login") or lid)
        students_out.append(
            {
                "local_id": lid,
                "full_name": name,
                "grade": a.get("grade"),
                "status": st,
                "arrival_date": arr_s,
                "arrival_slot": arr_slot if arr_slot in ARRIVAL_MEAL_IDX else "morning",
                "departure_date": dep_s,
                "departure_slot": dep_slot if dep_slot in DEPARTURE_MEAL_IDX else "evening",
                "dietary": diet,
            }
        )
        if st in {"CONFIRMED", "CHECKED_IN"} and diet.lower() not in _NO_DIET_VALUES:
            dietary_alerts.append({"name": name, "role": "Участник", "dietary": diet})

    staff_out: list[dict[str, Any]] = []
    for s in staff_rows:
        uid = str(s["user_id"])
        sc = stf_sched.get(uid) if isinstance(stf_sched.get(uid), dict) else {}
        on_site = bool(sc.get("on_site", False))
        arr_s = str(sc.get("arrival_date") if "arrival_date" in sc else start_d.isoformat()).strip()
        dep_s = str(sc.get("departure_date") if "departure_date" in sc else end_d.isoformat()).strip()
        arr_slot = str(sc.get("arrival_slot") or "morning")
        dep_slot = str(sc.get("departure_slot") or "evening")
        diet = str(sc.get("dietary") or "").strip()
        login = str(s.get("login") or uid[:8])
        staff_out.append(
            {
                "user_id": uid,
                "login": login,
                "role_code": str(s.get("role_code") or ""),
                "on_site": on_site,
                "arrival_date": arr_s,
                "arrival_slot": arr_slot if arr_slot in ARRIVAL_MEAL_IDX else "morning",
                "departure_date": dep_s,
                "departure_slot": dep_slot if dep_slot in DEPARTURE_MEAL_IDX else "evening",
                "dietary": diet,
            }
        )
        if diet.lower() not in _NO_DIET_VALUES:
            dietary_alerts.append({"name": login, "role": "Штаб", "dietary": diet})

    daily_ov = hc.get("daily_overrides") if isinstance(hc.get("daily_overrides"), dict) else {}
    stu_ov = daily_ov.get("student") if isinstance(daily_ov.get("student"), dict) else {}
    stf_ov = daily_ov.get("staff") if isinstance(daily_ov.get("staff"), dict) else {}
    presence_log = list(hc.get("presence_log") or [])
    for st_item in students_out:
        st_item["day_presence"] = {}
        st_item["day_meta"] = {}
        st_item["day_event"] = {}
    for sf_item in staff_out:
        sf_item["day_presence"] = {}
        sf_item["day_meta"] = {}
        sf_item["day_event"] = {}

    students_on_site = 0
    staff_on_site = 0
    forecast: list[dict[str, Any]] = []
    days_list: list[str] = []
    cur = start_d
    while cur <= end_d:
        day_iso = cur.isoformat()
        days_list.append(day_iso)
        is_today = (day_iso == today_iso)
        sb = sl = sd = 0
        tb = tl = td = 0
        for st_item in students_out:
            lid = st_item["local_id"]
            ov_map = stu_ov.get(lid) if isinstance(stu_ov.get(lid), dict) else {}
            if st_item["status"] in {"DECLINED"} and day_iso not in ov_map:
                st_item["day_presence"][day_iso] = False
                st_item["day_meta"][day_iso] = ""
                st_item["day_event"][day_iso] = ""
                continue
            ov_entry = ov_map.get(day_iso) if day_iso in ov_map else None
            ev_kind = ""
            if day_iso in ov_map:
                b, l, dn, pres, meta_lbl = _meals_from_override(ov_entry)
                if isinstance(ov_entry, dict) and str(ov_entry.get("event") or "") in {"arrive", "depart"}:
                    ev_kind = str(ov_entry.get("event"))
            else:
                b, l, dn = _meals_on_date(
                    cur,
                    _parse_iso_date(st_item["arrival_date"]),
                    st_item["arrival_slot"],
                    _parse_iso_date(st_item["departure_date"]),
                    st_item["departure_slot"],
                )
                pres = bool(b or l or dn)
                meta_lbl = ""
            st_item["day_presence"][day_iso] = pres
            st_item["day_meta"][day_iso] = meta_lbl
            st_item["day_event"][day_iso] = ev_kind
            sb += int(b)
            sl += int(l)
            sd += int(dn)
            if is_today and _is_present_at_time(ov_entry, b, l, dn, current_hhmm, cutoffs):
                students_on_site += 1
        for sf_item in staff_out:
            uid = sf_item["user_id"]
            ov_map = stf_ov.get(uid) if isinstance(stf_ov.get(uid), dict) else {}
            ov_entry = ov_map.get(day_iso) if day_iso in ov_map else None
            ev_kind = ""
            if day_iso in ov_map:
                b, l, dn, pres, meta_lbl = _meals_from_override(ov_entry)
                if isinstance(ov_entry, dict) and str(ov_entry.get("event") or "") in {"arrive", "depart"}:
                    ev_kind = str(ov_entry.get("event"))
            else:
                b, l, dn = _meals_on_date(
                    cur,
                    _parse_iso_date(sf_item["arrival_date"]),
                    sf_item["arrival_slot"],
                    _parse_iso_date(sf_item["departure_date"]),
                    sf_item["departure_slot"],
                )
                pres = bool(b or l or dn)
                meta_lbl = ""
            sf_item["day_presence"][day_iso] = pres
            sf_item["day_meta"][day_iso] = meta_lbl
            sf_item["day_event"][day_iso] = ev_kind
            tb += int(b)
            tl += int(l)
            td += int(dn)
            if is_today and _is_present_at_time(ov_entry, b, l, dn, current_hhmm, cutoffs):
                staff_on_site += 1
        forecast.append(
            {
                "date": day_iso,
                "students_breakfast": sb,
                "staff_breakfast": tb,
                "total_breakfast": sb + tb,
                "students_lunch": sl,
                "staff_lunch": tl,
                "total_lunch": sl + tl,
                "students_dinner": sd,
                "staff_dinner": td,
                "total_dinner": sd + td,
            }
        )
        cur += timedelta(days=1)

    return {
        "dates": {"start_date": start_d.isoformat(), "end_date": end_d.isoformat()},
        "days": days_list,
        "today_iso": today_iso,
        "is_day1": (today == start_d),
        "now": {
            "students": students_on_site,
            "staff": staff_on_site,
            "total": students_on_site + staff_on_site,
        },
        "students": students_out,
        "staff": staff_out,
        "forecast": forecast,
        "dietary_alerts": dietary_alerts,
        "presence_log": list(reversed(presence_log[-80:])),
    }


DEFAULT_CAMP_SHEET_COLUMNS: list[dict[str, Any]] = [
    {"key": "study_group", "label": "Учебная группа", "type": "text", "visible_to_student": True},
    {"key": "room", "label": "Комната", "type": "text", "visible_to_student": True},
    {"key": "social_rating", "label": "Соцрейтинг", "type": "number", "visible_to_student": False},
    {"key": "notes", "label": "Замечания", "type": "text", "visible_to_student": False},
]


def _normalize_sheet_columns(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return [dict(c) for c in DEFAULT_CAMP_SHEET_COLUMNS]
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for c in raw:
        if not isinstance(c, dict):
            continue
        k = str(c.get("key", "") or "").strip()
        if not k or k in seen:
            continue
        seen.add(k)
        ctype = str(c.get("type", "text") or "text").strip()
        if ctype not in {"text", "number"}:
            ctype = "text"
        out.append(
            {
                "key": k,
                "label": str(c.get("label") or k).strip(),
                "type": ctype,
                "visible_to_student": bool(c.get("visible_to_student", False)),
                "source_metric_key": str(c.get("source_metric_key") or "").strip(),
            }
        )
    return out


def _sheet_fact_key(event_id: UUID, col_key: str) -> str:
    short = str(event_id).replace("-", "")[:8]
    safe = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in col_key.lower()).strip("_") or "col"
    return f"mod.camp_sheet.c_{short}_{safe}"


def _parse_optional_number(val: str) -> float | None:
    s = str(val or "").strip().replace(",", ".")
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


CAMP_ANNOUNCEMENT_AUDIENCE_STATUSES: dict[str, set[str]] = {
    "confirmed_and_checked_in": {"CONFIRMED", "CHECKED_IN"},
    "checked_in_only": {"CHECKED_IN"},
    "all_invited": {"INVITED", "REMINDED", "DOCS_UPLOADED", "DOCS_REJECTED", "CONFIRMED", "CHECKED_IN"},
}


def _sort_announcements(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        [dict(a) for a in items if isinstance(a, dict) and a.get("id")],
        key=lambda x: (bool(x.get("pinned")), str(x.get("created_at") or "")),
        reverse=True,
    )


def _norm_search(value: str) -> str:
    return " ".join(value.strip().lower().replace("ё", "е").split())


def _mask_full_name(name: str) -> str:
    parts = [p for p in name.strip().split() if p]
    if not parts:
        return ""
    first = parts[0]
    masked_first = (first[:2] + "***") if len(first) > 2 else (first[:1] + "***")
    if len(parts) > 1:
        return f"{masked_first} {parts[1][:1]}."
    return masked_first


@dataclass(frozen=True)
class HumanPrincipal:
    """Authenticated human user identity resolved from session or credentials."""

    user_id: UUID
    role: str
    subject_gid: UUID | None
    global_roles: frozenset[str] = frozenset()
    session_id: UUID | None = None
    login: str = ""




def _map_legacy_role(preset_role: str) -> str:
    """Map global role_code to a valid core.users.role CHECK value."""
    if preset_role == "SYSTEM_ADMIN":
        return "ADMIN"
    if preset_role == "VENUE_ADMIN":
        return "VENUE_ADMIN"
    if preset_role == "TEAM_LEADER":
        return "TRAINER"
    if preset_role in ("JURY", "JURY_CHAIR"):
        return "REVIEWER"
    return "APPLICANT"




def _replace_module_refs_in_obj(obj: Any, old_module_id: str, new_module_id: str) -> Any:
    """Recursively replace mod.<old_module_id>. prefixes in JSON-like config structures."""
    old_prefix = f"mod.{old_module_id}."
    new_prefix = f"mod.{new_module_id}."
    if isinstance(obj, str):
        if old_prefix in obj:
            return obj.replace(old_prefix, new_prefix)
        if obj == old_module_id:
            return new_module_id
        return obj
    if isinstance(obj, list):
        return [_replace_module_refs_in_obj(x, old_module_id, new_module_id) for x in obj]
    if isinstance(obj, dict):
        return {
            (k.replace(old_prefix, new_prefix) if isinstance(k, str) and old_prefix in k else k): _replace_module_refs_in_obj(
                v, old_module_id, new_module_id
            )
            for k, v in obj.items()
        }
    return obj


class CoreStore(Protocol):
    """Minimal data-access interface separating Core HTTP routes from storage details."""

    async def authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None:
        """Verify credentials and create a new session."""

    async def resolve_session(self, session_id: UUID) -> HumanPrincipal | None:
        """Look up an active, non-expired human session."""

    async def revoke_session(self, session_id: UUID) -> None:
        """Revoke an active human session on logout."""

    async def change_own_password(
        self,
        user_id: UUID,
        current_password: str,
        new_password: str,
        *,
        keep_session_id: UUID | None = None,
    ) -> tuple[bool, int]:
        """Verify current password, update hash, and revoke other active sessions. Returns (ok, revoked_count)."""

    async def admin_reset_user_password(self, user_id: UUID, new_password: str) -> tuple[str | None, int]:
        """Replace password hash for user_id and revoke all active sessions. Returns (login, revoked_count)."""

    async def authenticate_module(self, module_id: str, api_key: str) -> ModulePrincipal | None:
        """Verify module API key and return its registered manifest."""

    async def list_field_catalog(self) -> list[FieldCatalogItem]:
        """Return all registered fields from core.field_registry."""

    async def event_belongs_to_module(self, event_id: UUID, module_id: str) -> bool:
        """Confirm that event_id is owned by module_id."""

    async def is_event_frozen(self, event_id: UUID) -> bool:
        """Return True if event_id has frozen_at set."""

    async def get_event_audit_level(self, event_id: UUID) -> str:
        """Return 'STANDARD' or 'PROTOCOL' audit level for event_id."""

    async def freeze_event(self, event_id: UUID) -> dict[str, Any] | None:
        """Set frozen_at = NOW() and status = 'FROZEN' on event_id."""

    async def set_event_audit_level(self, event_id: UUID, level: str) -> dict[str, Any] | None:
        """Update audit_level ('STANDARD' or 'PROTOCOL') on event_id."""

    async def get_my_profile(self, gid: UUID) -> dict[str, Any]:
        """Return own grade/region and only visible_to_subject=True facts (never gid)."""

    async def get_event_allowed_roles(self, event_id: UUID) -> list[str]:
        """Return role_code list declared in the event module's manifest.yaml."""

    async def assign_event_role(
        self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID
    ) -> dict[str, Any]:
        """Grant a local role on event_id to user_id."""

    async def search_subjects_pick(
        self, session_id: UUID, query: str, masked: bool, limit: int = 15, pii_cipher: Any = None
    ) -> list[dict[str, Any]]:
        """Search subjects by decrypted full_name/login/region/grade returning stable session-bound pick_uid."""

    async def resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None:
        """Translate a session-scoped pick_uid back to internal gid inside Core."""

    async def manual_add_subject(self, event_id: UUID, gid: UUID) -> str:
        """Bind gid to event_id in core.id_map and return its local_id."""

    async def merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int:
        """Non-destructively merge loser_gid into winner_gid and return moved fact count."""

    async def list_events(self) -> list[dict[str, Any]]:
        """List all events ordered by creation time descending."""

    async def create_event(
        self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]
    ) -> dict[str, Any]:
        """Create a new event instance under a registered module."""

    async def toggle_event_archived(self, event_id: UUID, archived: bool) -> dict[str, Any] | None:
        """Set or clear the archived flag on an event in config_json."""

    async def search_users_admin(
        self,
        query: str = "",
        status_filter: str = "",
        limit: int = 40,
        pii_cipher: Any | None = None,
        role_filter: str = "",
        school_filter: str = "",
        grade_filter: str = "",
        region_filter: str = "",
    ) -> list[dict[str, Any]]:
        """Search user accounts by FIO, login, status, role, school, grade, or region."""

    async def get_subject_profile_fields(self, gid: UUID, pii_cipher: Any = None) -> dict[str, str]:
        """Return decrypted standard profile card fields for pre-filling camp questionnaire forms."""

    async def register_module(self, manifest: dict[str, Any], api_key_hash: str) -> None:
        """Register or update a module manifest and its declared writes in module_registry."""

    async def list_modules(self) -> list[dict[str, Any]]:
        """List active registered modules with their display_name and manifest."""

    async def list_my_events(self, gid: UUID) -> list[dict[str, Any]]:
        """List events where gid is registered in core.id_map."""

    async def query_cohort_blind(
        self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int
    ) -> list[BlindSubjectRecord]:
        """Filter subjects, allocate pairwise local_id per event, and return non-PII fields."""

    async def resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None:
        """Translate event-scoped local_id back to internal gid (stays inside Core)."""

    async def write_fact(
        self,
        gid: UUID,
        event_id: UUID,
        field_key: str,
        value: Any,
        idempotency_key: str,
        created_by: str,
    ) -> bool:
        """Append a fact row idempotently with grade_at_event snapshot."""

    async def query_facts(
        self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str
    ) -> dict[str, dict[str, Any]]:
        """Return visible facts keyed by local_id for requester_module."""

    async def enqueue_delivery_ticket(
        self,
        gid: UUID,
        event_id: UUID,
        template_id: str,
        flat_vars: dict[str, Any],
        idempotency_key: str,
    ) -> UUID:
        """Insert a one-time delivery ticket for Notifier Driver."""

    async def register_file_slot(
        self,
        file_class: str,
        owner_gid: UUID,
        event_id: UUID,
        mime_type: str,
        size_bytes: int,
        ttl_days: int | None,
    ) -> UUID:
        """Register a pending file slot in core.file_registry and return opaque file_id."""



    async def get_site_settings(self) -> dict[str, Any]:
        """Return portal UI settings merged with safe defaults."""

    async def update_site_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Persist one or more portal UI settings keys."""

    async def create_invite(
        self,
        label: str,
        preset_global_role: str,
        preset_event_id: UUID | None,
        preset_event_role: str | None,
        max_uses: int | None,
        requires_approval: bool,
        expires_hours: int | None,
        created_by: UUID | None,
        link_to_subject_gid: UUID | None = None,
        link_relation_type: str | None = None,
    ) -> dict[str, Any]:
        """Create a single-use or multi-use invite link with optional TTL and approval flag."""

    async def list_invites(self) -> list[dict[str, Any]]:
        """List all invites ordered newest first."""

    async def revoke_invite(self, code: str) -> bool:
        """Immediately revoke an invite code so no further registrations can use it."""

    async def register_user(
        self,
        login: str,
        password: str,
        grade: int | None = None,
        region: str | None = None,
        invite_code: str | None = None,
    ) -> dict[str, Any]:
        """Register a new user respecting registration_mode and invite constraints."""

    async def list_users_admin(self) -> list[dict[str, Any]]:
        """List user accounts for admin lifecycle management (never exposes gid or PII)."""

    async def set_user_status(self, user_id: UUID, status_val: str) -> bool:
        """Change account status (ACTIVE, PENDING, BLOCKED) and revoke sessions on block."""

    async def set_user_global_role(self, user_id: UUID, role_code: str, action: str) -> list[str]:
        """Add or remove a global role for user_id and return updated sorted roles."""

    async def delete_user_if_clean(self, user_id: UUID) -> tuple[bool, str]:
        """Delete user only if they have zero facts/files; otherwise advise BLOCKED."""

    async def introspect_session_for_module(
        self, session_id: UUID, module_id: str, event_id: UUID | None = None
    ) -> dict[str, Any]:
        """Verify browser session for an external Layer-3 service returning only blind roles/local_id."""

    async def issue_sso_ticket(self, user_id: UUID, module_id: str, ttl_seconds: int = 30) -> str:
        """Mint a short-lived single-use SSO ticket for cross-domain external service login."""

    async def exchange_sso_ticket(
        self, ticket: str, module_id: str, event_id: UUID | None = None
    ) -> dict[str, Any]:
        """Consume a single-use SSO ticket and return blind roles/local_id for module_id."""



    async def list_subjects_for_import(self) -> list[dict[str, Any]]:
        """Return in-memory candidate list (gid, login, full_name, grade, region) for tabular matching."""

    async def record_import_batch(
        self,
        event_id: UUID | None,
        field_key: str,
        filename: str,
        total_rows: int,
        matched_rows: int,
        rejected_rows: int,
        created_by: UUID | None,
    ) -> UUID:
        """Record an audited import batch summary."""

    async def list_import_batches(self) -> list[dict[str, Any]]:
        """List recent tabular import batches newest first."""

    async def select_camp_by_rating(
        self, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None = None
    ) -> int:
        """Select subjects with latest metric_key >= min_score into camp_applications (SELECTED)."""

    async def add_camp_application(self, event_id: UUID, gid: UUID, source: str = "manual") -> dict[str, Any]:
        """Bind gid to camp event and ensure a camp_applications row exists."""

    async def list_camp_applications(self, event_id: UUID, pii_cipher: Any = None) -> list[dict[str, Any]]:
        """List camp applications keyed by local_id (never exposes raw gid to UI)."""

    async def get_my_camp_application(self, event_id: UUID, gid: UUID) -> dict[str, Any] | None:
        """Return student's own camp application status, questionnaire, and docs."""

    async def send_camp_invitations(self, event_id: UUID, portal_url: str, deadline_text: str) -> int:
        """Transition SELECTED -> INVITED and enqueue camp_invite delivery tickets."""

    async def send_camp_reminders(self, event_id: UUID, stale_hours: int, portal_url: str) -> int:
        """Transition stale INVITED (> stale_hours) -> REMINDED and enqueue camp_reminder tickets."""

    async def submit_camp_student_data(
        self,
        event_id: UUID,
        gid: UUID,
        action: str,
        questionnaire: dict[str, Any],
        docs: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Save student's camp questionnaire/docs (DOCS_UPLOADED) or decline (DECLINED)."""

    async def moderate_camp_application(
        self, event_id: UUID, local_id: str, decision: str, comment: str, portal_url: str
    ) -> dict[str, Any] | None:
        """Approve (CONFIRMED) or reject (DOCS_REJECTED) student's camp docs and enqueue notification."""

    async def request_camp_status_change(
        self, event_id: UUID, gid: UUID, requested_action: str, reason: str
    ) -> dict[str, Any] | None:
        """Record an explicit student request to change participation status (decline after confirm or restore after decline)."""

    async def resolve_camp_status_change(
        self, event_id: UUID, local_id: str, decision: str, comment: str = ""
    ) -> dict[str, Any] | None:
        """Approve or reject a pending student participation status change request."""


    async def promote_academic_year(self) -> dict[str, int]:
        """Increment grade (+1) for active students (<11) and mark 11th graders as GRADUATED."""

    async def bulk_import_students(
        self, records: list[dict[str, Any]], default_role: str = "STUDENT", pii_cipher: Any = None
    ) -> list[dict[str, Any]]:
        """Create or update a batch of student subjects + user accounts + optional encrypted PII."""

    async def set_camp_operational_status(
        self, event_id: UUID, local_id: str, status_val: str, comment: str = ""
    ) -> dict[str, Any] | None:
        """Update operational status on camp (CHECKED_IN, DEPARTED, CONFIRMED, DECLINED)."""

    async def record_camp_score(
        self,
        event_id: UUID,
        local_id: str,
        tour_key: str,
        score: float,
        actor_user_id: UUID | None = None,
    ) -> dict[str, Any] | None:
        """Record an internal camp test score into core.facts under mod.camp_training.<tour_key>."""

    async def list_camp_scores(self, event_id: UUID) -> dict[str, dict[str, Any]]:
        """Return recorded internal camp scores and totals keyed by local_id."""

    async def list_event_staff(self, event_id: UUID) -> list[dict[str, Any]]:
        """List staff/teachers/jury assigned to a specific event."""

    async def remove_event_role(self, event_id: UUID, user_id: UUID, role_code: str) -> bool:
        """Remove a staff event role assignment."""

    async def has_event_role(
        self, user_id: UUID, event_id: UUID, allowed_roles: set[str] | None = None
    ) -> bool:
        """Return True if user_id holds an event role (optionally within allowed_roles) on event_id."""

    async def list_staff_events(self, user_id: UUID) -> list[dict[str, Any]]:
        """List events where user_id is assigned a staff/curator/coach/jury role."""

    async def get_event_info(self, event_id: UUID) -> dict[str, str]:
        """Return participant memo fields (dates, location, packing_list, contacts, notes) from event config_json."""

    async def update_event_info(self, event_id: UUID, info: dict[str, str]) -> dict[str, str] | None:
        """Persist participant memo fields inside core.events.config_json['info']."""

    async def register_file_record(
        self,
        file_id: UUID,
        file_class: str,
        owner_gid: UUID,
        event_id: UUID,
        storage_key: str,
        mime_type: str,
        size_bytes: int,
        is_encrypted: bool,
        key_version: int | None,
        ttl_days: int | None = None,
    ) -> UUID:
        """Persist an already-stored FileVaultDriver object record in core.file_registry."""

    async def get_file_record(self, file_id: UUID) -> dict[str, Any] | None:
        """Fetch metadata for an uploaded file from core.file_registry by file_id."""

    async def find_reusable_student_docs(
        self, gid: UUID, reusable_keys: list[str], exclude_event_id: UUID | None = None
    ) -> dict[str, dict[str, Any]]:
        """Find most recent valid previously uploaded files for this student matching reusable_keys."""

    async def is_file_linked_to_camp(self, event_id: UUID, file_id: UUID, owner_gid: UUID | None = None) -> bool:
        """Return True if file_id is linked in a camp application's docs_json for event_id."""

    async def get_field_descriptions(self) -> dict[str, str]:
        """Return mapping of field_key -> human-readable Russian description from core.field_registry."""

    async def list_available_rating_metrics(self) -> list[dict[str, Any]]:
        """List conducted numeric rating/score metrics ordered by recency with human-readable labels."""

    async def preview_camp_by_rating(
        self,
        session_id: UUID,
        event_id: UUID,
        metric_key: str,
        min_score: float,
        grade_filter: int | None = None,
        pii_cipher: Any = None,
    ) -> list[dict[str, Any]]:
        """Preview candidates meeting metric_key >= min_score (excluding already added) with stable pick_uid."""

    async def get_camp_headcount(self, event_id: UUID, pii_cipher: Any = None, *, now_local: datetime | None = None, meal_cutoffs: dict[str, str] | None = None) -> dict[str, Any]:
        """Compute current on-site headcount (students + staff) and day-by-day meal forecast."""

    async def update_camp_headcount_dates(self, event_id: UUID, start_date: str, end_date: str) -> bool:
        """Set forecast date window for camp headcount/meals."""

    async def update_camp_headcount_person(
        self, event_id: UUID, kind: str, person_key: str, payload: dict[str, Any]
    ) -> bool:
        """Update arrival/departure schedule, on-site status, and dietary note for a student or staff member."""

    async def get_camp_schedule(self, event_id: UUID) -> list[dict[str, Any]]:
        """Return day-by-day camp lesson schedule slots from event config_json."""

    async def upsert_camp_schedule_slot(
        self,
        event_id: UUID,
        day: str,
        time_range: str,
        group_name: str,
        subject: str,
        teacher: str = "",
        room: str = "",
        note: str = "",
        slot_id: str = "",
    ) -> dict[str, Any]:
        """Create or update a camp schedule slot in event config_json."""

    async def delete_camp_schedule_slot(self, event_id: UUID, slot_id: str) -> bool:
        """Delete a camp schedule slot by slot_id."""

    async def list_camp_groups(self, event_id: UUID) -> list[dict[str, Any]]:
        """List defined study groups for a camp event."""

    async def save_camp_group(
        self,
        event_id: UUID,
        name: str,
        curator: str = "",
        room: str = "",
        note: str = "",
        group_id: str = "",
    ) -> dict[str, Any]:
        """Create or update a study group definition in camp config_json."""

    async def delete_camp_group(self, event_id: UUID, group_id: str) -> bool:
        """Delete a study group definition by group_id."""

    async def resolve_local_id_to_gid(self, event_id: UUID, local_id: str) -> UUID | None:
        """Resolve an event-scoped local_id back to its global subject gid."""

    async def user_has_event_access_to_subject(self, user_id: UUID, gid: UUID) -> bool:
        """Return True if user_id is assigned as staff on any event where gid participates."""

    async def get_student_dossier(
        self, gid: UUID, pii_cipher: Any = None, include_full: bool = False
    ) -> dict[str, Any] | None:
        """Build a brief or full student dossier including events, scores, parents, and (when full) roommate history."""

    async def update_student_pii_card(
        self,
        gid: UUID,
        updates: dict[str, Any],
        grade: int | None = None,
        region: str | None = None,
        pii_cipher: Any = None,
    ) -> bool:
        """Merge updated PII fields into pii_vault and optionally update subject grade and region."""

    async def update_event_settings(
        self,
        event_id: UUID,
        start_date: str = "",
        end_date: str = "",
        dates_label: str = "",
        metric_key: str = "",
        title: str = "",
    ) -> bool:
        """Update event title, dates, and optional default metric key."""

    async def get_work_tasks_and_scores(self, event_id: UUID) -> dict[str, Any]:
        """Return configured tasks (with max scores), per-participant task scores, and default metric key for a work event."""

    async def save_work_tasks(self, event_id: UUID, tasks: list[dict[str, Any]], metric_key: str = "") -> None:
        """Save task definitions (label, max_score) and optional metric_key into work event config_json."""

    async def add_work_task(self, event_id: UUID, label: str = "", max_score: float = 10.0) -> dict[str, Any]:
        """Append a single task column to a work event."""

    async def set_work_task_score(
        self,
        event_id: UUID,
        local_id: str,
        task_id: str,
        score: float | None,
        actor: str,
    ) -> dict[str, Any]:
        """Set a participant's score on a specific task, recompute total, and sync total to core.facts."""

    async def get_event_config(self, event_id: UUID) -> dict[str, Any]:
        """Return raw JSON config dict for an event (core primitive for decoupled modules)."""

    async def save_event_config(self, event_id: UUID, cfg: dict[str, Any]) -> None:
        """Persist raw JSON config dict for an event (core primitive for decoupled modules)."""

    async def migrate_module_id(self, old_module_id: str, new_module_id: str) -> dict[str, int]:
        """Idempotently migrate events, field_registry, facts, configs, and settings from old_module_id to new_module_id."""

    async def get_camp_timetable(self, event_id: UUID) -> dict[str, Any]:
        """Return template-driven matrix timetable (days -> rows -> group cells) for a camp."""

    async def init_camp_timetable_day(
        self,
        event_id: UUID,
        day_key: str,
        day_label: str = "",
        pairs_count: int = 5,
        pair_times: list[str] | None = None,
    ) -> dict[str, Any]:
        """Initialize or reset a camp timetable day from the customizable pair & regime template."""

    async def update_camp_timetable_cell(
        self,
        event_id: UUID,
        day_key: str,
        row_id: str,
        group_name: str,
        subject: str,
        teacher: str = "",
        room: str = "",
        span: int = 1,
    ) -> dict[str, Any]:
        """Update one (row, group) cell with optional colspan in the camp timetable matrix."""

    async def update_camp_timetable_row(
        self,
        event_id: UUID,
        day_key: str,
        row_id: str = "",
        kind: str = "pair",
        label: str = "",
        time_str: str = "",
        title: str = "",
        delete: bool = False,
        action: str = "",
        insert_at: int | None = None,
    ) -> bool:
        """Add, reorder, update, or delete a row in a camp timetable day."""

    async def get_camp_plusnik(self, event_id: UUID) -> dict[str, Any]:
        """Return olympiad plusnik sheets and marks for a camp event."""

    async def create_camp_plusnik_sheet(
        self,
        event_id: UUID,
        title: str,
        problems_count: int = 6,
        group_name: str = "",
        problem_labels: list[str] | None = None,
        date_str: str = "",
        default_max: float = 1.0,
        sheet_group_id: str = "",
    ) -> dict[str, Any]:
        """Create a new problem sheet inside the camp plusnik."""

    async def add_camp_plusnik_problem(
        self,
        event_id: UUID,
        sheet_id: str,
        label: str = "",
        max_score: float = 1.0,
    ) -> dict[str, Any] | None:
        """Append a new problem column to an existing plusnik sheet."""

    async def set_camp_plusnik_mark(
        self,
        event_id: UUID,
        sheet_id: str,
        local_id: str,
        problem: str,
        mark: str,
        graded_by: str,
    ) -> dict[str, Any]:
        """Record a plusnik mark (+, +., ±, -., -, н, or numeric score) and sync sheet total to core.facts."""

    async def toggle_camp_presence_day(
        self,
        event_id: UUID,
        kind: str,
        person_key: str,
        day_iso: str,
        present: bool | None = None,
        event_type: str = "",
        meal_pos: str = "",
    ) -> dict[str, Any]:
        """Wave 16 store method."""

    async def record_camp_presence_event(
        self,
        event_id: UUID,
        kind: str,
        person_key: str,
        event_type: str,
        day_iso: str,
        meal_pos: str = "before_breakfast",
        reason: str = "",
        return_date: str = "",
        return_meal_pos: str = "before_breakfast",
        actor: str = "",
    ) -> dict[str, Any]:
        """Wave 16 store method."""

    async def save_camp_plusnik_sheet_group(
        self,
        event_id: UUID,
        name: str = "",
        group_id: str = "",
        is_default: bool = False,
        delete: bool = False,
    ) -> list[dict[str, Any]]:
        """Wave 16 store method."""

    async def update_camp_plusnik_sheet(
        self,
        event_id: UUID,
        sheet_id: str,
        title: str | None = None,
        sheet_group_id: str | None = None,
        study_group: str | None = None,
        date_str: str | None = None,
        default_max: float | None = None,
    ) -> dict[str, Any] | None:
        """Wave 16 store method."""

    async def update_camp_plusnik_problem(
        self,
        event_id: UUID,
        sheet_id: str,
        problem_id: str,
        new_label: str = "",
        max_score: float | None = None,
    ) -> dict[str, Any] | None:
        """Wave 16 store method."""

    async def bulk_assign_camp_group(
        self,
        event_id: UUID,
        local_ids: list[str],
        group_name: str,
    ) -> int:
        """Wave 16 store method."""

    async def get_camp_group_history(self, event_id: UUID) -> dict[str, list[str]]:
        """Wave 16 store method."""

    async def get_metric_scores_by_gid(self, field_key: str) -> dict[UUID, float]:
        """Wave 16 store method."""

    async def toggle_camp_doc_original(
        self, event_id: UUID, local_id: str, doc_key: str, received: bool
    ) -> dict[str, Any]:
        """Wave 16 store method."""

    async def get_camp_doc_originals(self, event_id: UUID) -> dict[str, dict[str, Any]]:
        """Wave 16 store method."""

    async def list_camp_surveys(self, event_id: UUID) -> list[dict[str, Any]]:
        """Wave 16 store method."""

    async def create_camp_survey(
        self, event_id: UUID, title: str, audience: str = "all"
    ) -> dict[str, Any]:
        """Wave 16 store method."""

    async def update_camp_survey_questions(
        self, event_id: UUID, survey_id: str, questions: list[dict[str, Any]]
    ) -> dict[str, Any] | None:
        """Wave 16 store method."""

    async def send_camp_survey(self, event_id: UUID, survey_id: str) -> int:
        """Wave 16 store method."""

    async def submit_camp_survey_response(
        self, event_id: UUID, survey_id: str, local_id: str, answers: dict[str, Any]
    ) -> bool:
        """Wave 16 store method."""

    async def list_camp_social_entries(
        self, event_id: UUID, local_id: str | None = None
    ) -> list[dict[str, Any]]:
        """List camp social rating and remarks entries."""

    async def add_camp_social_entry(
        self,
        event_id: UUID,
        local_id: str,
        kind: str,
        delta: int,
        reason: str,
        author_id: str,
        author_login: str,
    ) -> dict[str, Any]:
        """Append a new social rating or remark entry for a camp participant."""

    async def cancel_camp_social_entry(
        self, event_id: UUID, entry_id: str, actor_login: str, restore: bool = False
    ) -> bool:
        """Soft-cancel or restore a social rating entry."""

    async def update_camp_social_delta(
        self, event_id: UUID, entry_id: str, delta: int
    ) -> bool:
        """Update numeric delta on an existing social rating or remark entry."""

    async def list_delivery_tickets(self, limit: int = 30) -> list[dict[str, Any]]:
        """List recent notification delivery tickets for admin monitoring."""

    async def get_delivery_ticket_stats(self) -> dict[str, int]:
        """Return counts of delivery tickets grouped by status."""

    async def list_event_delivery_tickets(
        self, event_id: UUID, pii_cipher: Any = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        """List delivery tickets (mailings log) for a specific event with recipient labels."""

    async def cancel_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool:
        """Cancel a pending/retry delivery ticket so it will not be sent."""

    async def retry_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool:
        """Reset a delivery ticket to PENDING for selective re-delivery."""

    async def enqueue_camp_custom_mailing(
        self, event_id: UUID, title: str, body: str, audience: str, portal_url: str
    ) -> int:
        """Enqueue custom announcement delivery tickets for matching camp participants."""

    async def fetch_due_delivery_tickets(self, limit: int = 20) -> list[dict[str, Any]]:
        """Fetch PENDING or RETRY delivery tickets whose next_retry_at <= NOW()."""

    async def update_delivery_ticket_status(
        self,
        ticket_id: UUID,
        status: str,
        channel_used: str | None = None,
        error: str | None = None,
        backoff_sec: int = 0,
    ) -> None:
        """Update delivery ticket status, attempts, next_retry_at, and diagnostic metadata."""

    async def get_subject_contacts(self, gid: UUID, pii_cipher: Any) -> dict[str, str]:
        """Decrypt subject PII card and return channel contact map (EMAIL, TG, VK, MAX)."""

    async def find_subject_by_messenger_id(
        self, channel: str, external_chat_id: str, pii_cipher: Any
    ) -> dict[str, Any] | None:
        """Find subject record matching a bound Telegram chat_id or VK user_id."""

    async def get_camp_permissions(self, event_id: UUID) -> dict[str, dict[str, str]]:
        """Wave 16 store method."""

    async def update_camp_permissions(
        self, event_id: UUID, perms: dict[str, dict[str, str]]
    ) -> dict[str, dict[str, str]]:
        """Wave 16 store method."""

    async def get_camp_base_token(self, event_id: UUID) -> str:
        """Wave 16 store method."""

    async def rotate_camp_base_token(self, event_id: UUID, disable: bool = False) -> str:
        """Wave 16 store method."""

    async def resolve_camp_by_base_token(self, token: str) -> dict[str, Any] | None:
        """Wave 16 store method."""

    async def search_staff_candidates(self, query: str = "") -> list[dict[str, Any]]:
        """Wave 16 store method."""

    async def get_camp_sheet(self, event_id: UUID, pii_cipher: Any = None) -> dict[str, Any]:
        """Return camp spreadsheet columns and participant rows with cells."""

    async def add_camp_sheet_column(
        self,
        event_id: UUID,
        col_key: str,
        label: str,
        col_type: str,
        visible_to_student: bool,
        source_metric_key: str = "",
    ) -> dict[str, Any] | None:
        """Add a custom column to the camp sheet."""

    async def remove_camp_sheet_column(self, event_id: UUID, col_key: str) -> bool:
        """Remove a custom column from the camp sheet."""

    async def set_camp_sheet_cell(
        self, event_id: UUID, local_id: str, col_key: str, raw_value: str
    ) -> dict[str, Any] | None:
        """Update a single cell in the camp sheet (and sync numeric cells to core.facts)."""

    async def bulk_import_camp_sheet(
        self, event_id: UUID, rows: list[dict[str, str]], pii_cipher: Any = None
    ) -> dict[str, Any]:
        """Import pasted TSV/CSV or uploaded table rows into the camp sheet by FIO, login, or local_id."""

    async def get_my_camp_sheet_visible(self, event_id: UUID, gid: UUID) -> list[dict[str, Any]]:
        """Return student-visible camp sheet column/value pairs for a participant."""

    async def list_camp_announcements(self, event_id: UUID) -> list[dict[str, Any]]:
        """List announcements for a camp event (pinned first, newest first)."""

    async def publish_camp_announcement(
        self,
        event_id: UUID,
        title: str,
        body: str,
        pinned: bool,
        audience: str,
        author_login: str,
        notify: bool,
        portal_url: str,
    ) -> dict[str, Any] | None:
        """Publish an announcement in camp config_json and optionally enqueue delivery_tickets."""

    async def toggle_pin_camp_announcement(self, event_id: UUID, ann_id: str) -> bool:
        """Toggle pinned flag on a camp announcement."""

    async def delete_camp_announcement(self, event_id: UUID, ann_id: str) -> bool:
        """Delete a camp announcement by ID."""

    async def list_my_camp_announcements(self, gid: UUID, event_id: UUID | None = None) -> list[dict[str, Any]]:
        """List camp announcements visible to a specific student based on their camp application status."""

    async def get_camp_form_config(self, event_id: UUID) -> dict[str, Any]:
        """Return customizable questionnaire fields & required documents for a camp event."""

    async def update_camp_form_config(self, event_id: UUID, form_config: dict[str, Any]) -> dict[str, Any] | None:
        """Persist customized questionnaire fields & document slots in core.events.config_json['form_schema']."""

    async def list_event_participants(self, event_id: UUID, pii_cipher: Any = None) -> list[dict[str, Any]]:
        """List all participants enrolled in any event with their recorded facts/scores."""

    async def record_event_score(
        self,
        event_id: UUID,
        local_id: str,
        field_key: str,
        score: float,
        actor_user_id: UUID | None = None,
        description: str = "",
    ) -> dict[str, Any] | None:
        """Record a numeric score fact for an event participant by local_id."""

    async def get_rating_config(self, event_id: UUID) -> dict[str, Any]:
        """Return weighted rating configuration (components & output_field_key) stored in event config_json."""

    async def update_rating_config(self, event_id: UUID, rating_cfg: dict[str, Any]) -> dict[str, Any] | None:
        """Persist weighted rating configuration in core.events.config_json['weights']."""

    async def compute_weighted_rating(
        self,
        event_id: UUID,
        actor_user_id: UUID | None = None,
        pii_cipher: Any = None,
        persist: bool = True,
    ) -> dict[str, Any] | None:
        """Compute weighted rating leaderboard and optionally persist totals into core.facts & field_registry."""


class PostgresCoreStore:
    """PostgreSQL 16 implementation using pure parameterized asyncpg SQL (no ORM)."""

    def __init__(self, database_url: str, session_ttl_hours: int = 24) -> None:
        """Configure connection DSN without opening sockets until connect() is called."""
        self._dsn = database_url
        self._session_ttl_hours = session_ttl_hours
        self._pool: Any = None
        self._pick_cache: dict[tuple[UUID, str], UUID] = {}
        self._rev_pick_cache: dict[tuple[UUID, UUID], str] = {}

    async def connect(self) -> None:
        """Open the asyncpg connection pool."""
        import asyncpg  # Lazy import so unit tests run without asyncpg binary

        self._pool = await asyncpg.create_pool(dsn=self._dsn, min_size=1, max_size=10)
        try:
            async with self._pool.acquire() as conn:
                await conn.execute(
                    """
                    DO $$
                    DECLARE cname TEXT;
                    BEGIN
                        SELECT conname INTO cname FROM pg_constraint
                        WHERE conrelid = 'core.user_global_roles'::regclass AND contype = 'c';
                        IF cname IS NOT NULL THEN
                            EXECUTE format('ALTER TABLE core.user_global_roles DROP CONSTRAINT %I', cname);
                        END IF;
                        ALTER TABLE core.user_global_roles
                            ADD CONSTRAINT chk_user_global_roles_code CHECK (
                                role_code IN (
                                    'SYSTEM_ADMIN', 'SITE_ADMIN', 'SUPPORT', 'STAFF_MODERATOR',
                                    'USER', 'STUDENT', 'PARENT', 'TEAM_LEADER', 'CAMP_CURATOR',
                                    'TEACHER', 'JURY', 'JURY_CHAIR', 'EVENT_ORGANIZER',
                                    'LEADER_MODERATOR', 'VENUE_ADMIN',
                                    'DOSSIER_VIEWER', 'FULL_DOSSIER_ACCESS'
                                )
                            );
                        SELECT conname INTO cname FROM pg_constraint
                        WHERE conrelid = 'core.delivery_tickets'::regclass AND contype = 'c';
                        IF cname IS NOT NULL THEN
                            EXECUTE format('ALTER TABLE core.delivery_tickets DROP CONSTRAINT %I', cname);
                        END IF;
                        ALTER TABLE core.delivery_tickets
                            ADD CONSTRAINT chk_delivery_tickets_status CHECK (
                                status IN ('PENDING', 'SENT', 'RETRY', 'DEAD_LETTER', 'CANCELLED')
                            );
                    END $$;
                    CREATE OR REPLACE FUNCTION core.norm_ru(val TEXT) RETURNS TEXT
                    LANGUAGE SQL IMMUTABLE AS $fn$
                        SELECT replace(lower(COALESCE(val, '')), 'ё', 'е');
                    $fn$;
                    """
                )
        except Exception:
            pass

    async def close(self) -> None:
        """Close the asyncpg connection pool."""
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    async def authenticate_human(
        self, login: str, password: str
    ) -> tuple[HumanPrincipal, UUID, datetime] | None:
        """Check scrypt password hash and insert a session row."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT user_id, password_hash, role, subject_gid FROM core.users "
                "WHERE login = $1 AND is_active = TRUE",
                login,
            )
            if not row or not verify_password(password, row["password_hash"]):
                return None
            expires_at = datetime.now(timezone.utc) + timedelta(hours=self._session_ttl_hours)
            session_id = await conn.fetchval(
                "INSERT INTO core.sessions (user_id, expires_at) VALUES ($1, $2) RETURNING session_id",
                row["user_id"],
                expires_at,
            )
            principal = HumanPrincipal(
                user_id=row["user_id"], role=row["role"], subject_gid=row["subject_gid"], login=login
            )
            return principal, session_id, expires_at

    async def resolve_session(self, session_id: UUID) -> HumanPrincipal | None:
        """Fetch active human principal for an HttpOnly session cookie."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT u.user_id, u.login, u.role, u.subject_gid FROM core.sessions s "
                "JOIN core.users u ON u.user_id = s.user_id "
                "WHERE s.session_id = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW() AND u.is_active = TRUE",
                session_id,
            )
            if not row:
                return None
            g_rows = await conn.fetch(
                "SELECT role_code FROM core.user_global_roles WHERE user_id = $1",
                row["user_id"],
            )
            g_roles = frozenset(r["role_code"] for r in g_rows) or (
                frozenset({"SYSTEM_ADMIN"}) if row["role"] == "ADMIN" else frozenset({"USER"})
            )
            return HumanPrincipal(
                user_id=row["user_id"],
                role=row["role"],
                subject_gid=row["subject_gid"],
                global_roles=g_roles,
                session_id=session_id,
                login=row["login"],
            )

    async def revoke_session(self, session_id: UUID) -> None:
        """Mark a session as revoked in PostgreSQL core.sessions."""
        async with self._pool.acquire() as conn:
            await conn.execute(
                "UPDATE core.sessions SET revoked_at = NOW() WHERE session_id = $1 AND revoked_at IS NULL",
                session_id,
            )

    async def change_own_password(
        self,
        user_id: UUID,
        current_password: str,
        new_password: str,
        *,
        keep_session_id: UUID | None = None,
    ) -> tuple[bool, int]:
        """Verify current scrypt hash, update password, and revoke other active sessions in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT password_hash FROM core.users WHERE user_id = $1 FOR UPDATE",
                    user_id,
                )
                if not row or not verify_password(current_password, row["password_hash"]):
                    return False, 0
                pw_hash = hash_password(new_password)
                await conn.execute(
                    "UPDATE core.users SET password_hash = $2 WHERE user_id = $1",
                    user_id,
                    pw_hash,
                )
                if keep_session_id is not None:
                    res = await conn.execute(
                        "UPDATE core.sessions SET revoked_at = NOW() "
                        "WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL",
                        user_id,
                        keep_session_id,
                    )
                else:
                    res = await conn.execute(
                        "UPDATE core.sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
                        user_id,
                    )
                revoked = int(str(res).split()[-1]) if str(res).split() and str(res).split()[-1].isdigit() else 0
                return True, revoked

    async def admin_reset_user_password(self, user_id: UUID, new_password: str) -> tuple[str | None, int]:
        """Overwrite user password hash and revoke all active sessions in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT login FROM core.users WHERE user_id = $1 FOR UPDATE",
                    user_id,
                )
                if not row:
                    return None, 0
                pw_hash = hash_password(new_password)
                await conn.execute(
                    "UPDATE core.users SET password_hash = $2 WHERE user_id = $1",
                    user_id,
                    pw_hash,
                )
                res = await conn.execute(
                    "UPDATE core.sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
                    user_id,
                )
                revoked = int(str(res).split()[-1]) if str(res).split() and str(res).split()[-1].isdigit() else 0
                return str(row["login"]), revoked

    async def authenticate_module(self, module_id: str, api_key: str) -> ModulePrincipal | None:
        """Verify module API key against active core.module_registry entry."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT module_id, version, manifest_json, api_key_hash FROM core.module_registry "
                "WHERE module_id = $1 AND is_active = TRUE ORDER BY registered_at DESC LIMIT 1",
                module_id,
            )
            if not row or not verify_api_key(api_key, row["api_key_hash"]):
                return None
            manifest = (
                json.loads(row["manifest_json"])
                if isinstance(row["manifest_json"], str)
                else dict(row["manifest_json"])
            )
            return ModulePrincipal(module_id=row["module_id"], version=row["version"], manifest=manifest)

    async def list_field_catalog(self) -> list[FieldCatalogItem]:
        """List all registered fields ordered by field_key."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT field_key, namespace, owner_module, data_type, visibility::text, description "
                "FROM core.field_registry ORDER BY field_key"
            )
            return [FieldCatalogItem(**dict(r)) for r in rows]

    async def event_belongs_to_module(self, event_id: UUID, module_id: str) -> bool:
        """Check event ownership in core.events."""
        async with self._pool.acquire() as conn:
            val = await conn.fetchval(
                "SELECT 1 FROM core.events WHERE event_id = $1 AND module_id = $2",
                event_id,
                module_id,
            )
            return val is not None

    async def is_event_frozen(self, event_id: UUID) -> bool:
        """Check frozen_at timestamp on core.events."""
        async with self._pool.acquire() as conn:
            val = await conn.fetchval(
                "SELECT frozen_at IS NOT NULL FROM core.events WHERE event_id = $1",
                event_id,
            )
            return bool(val)

    async def get_event_audit_level(self, event_id: UUID) -> str:
        """Fetch audit_level column from core.events (defaults to STANDARD)."""
        async with self._pool.acquire() as conn:
            val = await conn.fetchval(
                "SELECT audit_level FROM core.events WHERE event_id = $1",
                event_id,
            )
            return str(val or "STANDARD")

    async def freeze_event(self, event_id: UUID) -> dict[str, Any] | None:
        """Atomically mark event as FROZEN and stamp frozen_at."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE core.events SET status = 'FROZEN', frozen_at = COALESCE(frozen_at, NOW()) "
                "WHERE event_id = $1 RETURNING event_id, status, audit_level, (frozen_at IS NOT NULL) AS frozen",
                event_id,
            )
            return dict(row) if row else None

    async def set_event_audit_level(self, event_id: UUID, level: str) -> dict[str, Any] | None:
        """Update audit_level on core.events."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE core.events SET audit_level = $2 WHERE event_id = $1 "
                "RETURNING event_id, status, audit_level, (frozen_at IS NOT NULL) AS frozen",
                event_id,
                level,
            )
            return dict(row) if row else None

    async def get_my_profile(self, gid: UUID) -> dict[str, Any]:
        """Load own subject metadata and strictly visible_to_subject=TRUE facts."""
        async with self._pool.acquire() as conn:
            subj = await conn.fetchrow("SELECT grade, region FROM core.subjects WHERE gid = $1", gid)
            rows = await conn.fetch(
                "SELECT f.field_key, f.value_json FROM core.facts f "
                "JOIN core.field_registry r ON r.field_key = f.field_key "
                "WHERE f.gid = $1 AND r.visible_to_subject = TRUE ORDER BY f.created_at ASC",
                gid,
            )
            facts = {
                r["field_key"]: (json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"])
                for r in rows
            }
            return {
                "grade": subj["grade"] if subj else None,
                "region": subj["region"] if subj else None,
                "visible_facts": facts,
            }

    async def get_event_allowed_roles(self, event_id: UUID) -> list[str]:
        """Read declared event_roles from the module manifest owning event_id."""
        async with self._pool.acquire() as conn:
            m_json = await conn.fetchval(
                "SELECT m.manifest_json FROM core.events e "
                "JOIN core.module_registry m ON m.module_id = e.module_id AND m.version = e.module_version "
                "WHERE e.event_id = $1",
                event_id,
            )
            if not m_json:
                return []
            manifest = json.loads(m_json) if isinstance(m_json, str) else dict(m_json)
            return [r["role_code"] for r in manifest.get("event_roles", [])]

    async def assign_event_role(
        self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID
    ) -> dict[str, Any]:
        """Upsert local role assignment in core.event_roles."""
        async with self._pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO core.event_roles (event_id, user_id, role_code, scope_json, granted_by) "
                "VALUES ($1, $2, $3, $4::jsonb, $5) "
                "ON CONFLICT (event_id, user_id, role_code) DO UPDATE SET scope_json = EXCLUDED.scope_json",
                event_id,
                user_id,
                role_code,
                json.dumps(scope, ensure_ascii=False),
                granted_by,
            )
            return {"event_id": event_id, "user_id": user_id, "role_code": role_code, "scope": scope}

    def _mint_pick_uid(self, session_id: UUID, gid: UUID) -> str:
        existing = self._rev_pick_cache.get((session_id, gid))
        if existing:
            return existing
        pick_uid = "pick_" + secrets.token_hex(6)
        self._rev_pick_cache[(session_id, gid)] = pick_uid
        self._pick_cache[(session_id, pick_uid)] = gid
        return pick_uid

    async def search_subjects_pick(
        self, session_id: UUID, query: str, masked: bool, limit: int = 15, pii_cipher: Any = None
    ) -> list[dict[str, Any]]:
        """Filter active subjects by decrypted full_name, login, region, or grade with stable pick_uid."""
        q = _norm_search(query)
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT s.gid, s.grade, s.region, u.login, p.ciphertext, p.nonce "
                "FROM core.subjects s "
                "LEFT JOIN core.users u ON u.subject_gid = s.gid "
                "LEFT JOIN pii_vault.subject_pii p ON p.gid = s.gid "
                "WHERE s.merged_into_gid IS NULL "
                "ORDER BY s.created_at DESC LIMIT 500"
            )
            items: list[dict[str, Any]] = []
            for r in rows:
                gid = r["gid"]
                full_name = ""
                if pii_cipher is not None and r["ciphertext"] is not None and r["nonce"] is not None:
                    try:
                        pii_data = pii_cipher.decrypt_pii(bytes(r["ciphertext"]), bytes(r["nonce"]), str(gid))
                        full_name = str(pii_data.get("full_name", "") or "").strip()
                    except Exception:
                        full_name = ""
                login = str(r["login"] or "").strip()
                region = str(r["region"] or "").strip()
                grade_str = str(r["grade"] or "")
                haystack = _norm_search(f"{full_name} {login} {region} {grade_str}")
                if q and q not in haystack:
                    continue
                pick_uid = self._mint_pick_uid(session_id, gid)
                if masked:
                    label = _mask_full_name(full_name) or login or f"Участник ({region or '—'}, {grade_str or '—'} кл.)"
                else:
                    if full_name and login:
                        label = f"{full_name} ({login})"
                    elif full_name:
                        label = full_name
                    elif login:
                        label = login
                    else:
                        label = f"Участник ({region or '—'}, {grade_str or '—'} кл.)"
                items.append(
                    {
                        "pick_uid": pick_uid,
                        "display_label": label,
                        "login": login,
                        "grade": r["grade"],
                        "region": r["region"],
                    }
                )
                if len(items) >= limit:
                    break
            return items

    async def resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None:
        """Resolve session-bound pick_uid back to internal gid."""
        return self._pick_cache.get((session_id, pick_uid))

    async def manual_add_subject(self, event_id: UUID, gid: UUID) -> str:
        """Allocate or reuse local_id in core.id_map for manual cohort addition."""
        async with self._pool.acquire() as conn:
            existing = await conn.fetchval(
                "SELECT local_id FROM core.id_map WHERE event_id = $1 AND gid = $2",
                event_id,
                gid,
            )
            if existing:
                return str(existing)
            lid = "loc_" + secrets.token_hex(6)
            await conn.execute(
                "INSERT INTO core.id_map (event_id, local_id, gid) VALUES ($1, $2, $3)",
                event_id,
                lid,
                gid,
            )
            return lid

    async def merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int:
        """Re-link facts, files, and relations from loser_gid to winner_gid in one ACID transaction."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                res = await conn.execute(
                    "UPDATE core.facts SET gid = $2 WHERE gid = $1", loser_gid, winner_gid
                )
                await conn.execute(
                    "UPDATE core.file_registry SET owner_gid = $2 WHERE owner_gid = $1", loser_gid, winner_gid
                )
                await conn.execute(
                    "UPDATE core.subjects SET status = 'MERGED', merged_into_gid = $2 WHERE gid = $1",
                    loser_gid,
                    winner_gid,
                )
                return int(res.split()[-1])

    async def list_events(self) -> list[dict[str, Any]]:
        """Fetch all events for the Admin console including dates and archive flag."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT event_id, module_id, module_version, title, status, audit_level, "
                "(frozen_at IS NOT NULL) AS frozen, config_json FROM core.events ORDER BY created_at DESC"
            )
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                raw_cfg = d.pop("config_json", None)
                cfg = json.loads(raw_cfg) if isinstance(raw_cfg, str) else (raw_cfg or {})
                info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
                d["archived"] = bool(cfg.get("archived", False))
                d["event_dates"] = str(info.get("dates") or cfg.get("dates") or "").strip()
                d["start_date"] = str(info.get("start_date") or cfg.get("start_date") or "").strip()
                d["end_date"] = str(info.get("end_date") or cfg.get("end_date") or d["start_date"]).strip()
                out.append(d)
            return out

    async def toggle_event_archived(self, event_id: UUID, archived: bool) -> dict[str, Any] | None:
        """Set or clear the archived flag in event config_json and return the updated event."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE core.events "
                "SET config_json = jsonb_set(COALESCE(config_json, '{}'::jsonb), '{archived}', to_jsonb($2::boolean), true) "
                "WHERE event_id = $1 "
                "RETURNING event_id, module_id, module_version, title, status, audit_level, "
                "(frozen_at IS NOT NULL) AS frozen, config_json",
                event_id,
                bool(archived),
            )
            if row is None:
                return None
            d = dict(row)
            raw_cfg = d.pop("config_json", None)
            cfg = json.loads(raw_cfg) if isinstance(raw_cfg, str) else (raw_cfg or {})
            info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
            d["archived"] = bool(cfg.get("archived", False))
            d["event_dates"] = str(info.get("dates") or cfg.get("dates") or "").strip()
            d["start_date"] = str(info.get("start_date") or cfg.get("start_date") or "").strip()
            d["end_date"] = str(info.get("end_date") or cfg.get("end_date") or d["start_date"]).strip()
            return d

    async def create_event(
        self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]
    ) -> dict[str, Any]:
        """Insert a new event instance in core.events."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "INSERT INTO core.events (module_id, module_version, title, config_json) "
                "VALUES ($1, $2, $3, $4::jsonb) "
                "RETURNING event_id, module_id, module_version, title, status, audit_level, (frozen_at IS NOT NULL) AS frozen",
                module_id,
                module_version,
                title,
                json.dumps(config_json, ensure_ascii=False),
            )
            return dict(row)

    async def register_module(self, manifest: dict[str, Any], api_key_hash: str) -> None:
        """Register a module manifest in Postgres module_registry and register its field writes."""
        mod_id = str(manifest["module_id"])
        version = str(manifest.get("version", "1.0.0"))
        display_name = str(manifest.get("display_name") or mod_id)
        manifest_json_str = json.dumps(manifest, ensure_ascii=False)
        manifest_sha = hashlib.sha256(
            json.dumps(manifest, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    "INSERT INTO core.module_registry "
                    "(module_id, version, display_name, manifest_json, manifest_sha256, api_key_hash, is_active) "
                    "VALUES ($1, $2, $3, $4::jsonb, $5, $6, TRUE) "
                    "ON CONFLICT (module_id, version) DO UPDATE SET "
                    "display_name = EXCLUDED.display_name, manifest_json = EXCLUDED.manifest_json, "
                    "manifest_sha256 = EXCLUDED.manifest_sha256, is_active = TRUE",
                    mod_id,
                    version,
                    display_name,
                    manifest_json_str,
                    manifest_sha,
                    api_key_hash,
                )
                metrics = (manifest.get("facts_write") or {}).get("metrics") or []
                for m in metrics:
                    if isinstance(m, dict) and m.get("key"):
                        await conn.execute(
                            "INSERT INTO core.field_registry "
                            "(field_key, namespace, owner_module, data_type, visibility, description) "
                            "VALUES ($1, $2, $3, $4, $5::core.field_visibility, $6) "
                            "ON CONFLICT (field_key) DO NOTHING",
                            str(m["key"]),
                            f"mod.{mod_id}",
                            mod_id,
                            str(m.get("data_type", "string")),
                            str(m.get("visibility", "public_to_modules")),
                            str(m.get("description", m["key"])),
                        )

    async def list_modules(self) -> list[dict[str, Any]]:
        """Fetch active registered modules."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT module_id, version, display_name, manifest_json FROM core.module_registry "
                "WHERE is_active = TRUE ORDER BY module_id"
            )
            out: list[dict[str, Any]] = []
            for r in rows:
                m = json.loads(r["manifest_json"]) if isinstance(r["manifest_json"], str) else dict(r["manifest_json"])
                out.append({"module_id": r["module_id"], "version": r["version"], "display_name": r["display_name"], "manifest": m})
            return out

    async def list_my_events(self, gid: UUID) -> list[dict[str, Any]]:
        """Fetch events linked to gid via core.id_map, enriched with camp application_status."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT e.event_id, e.module_id, e.title, e.status, a.status AS application_status "
                "FROM core.id_map m "
                "JOIN core.events e ON e.event_id = m.event_id "
                "LEFT JOIN core.camp_applications a ON a.event_id = e.event_id AND a.gid = m.gid "
                "WHERE m.gid = $1 ORDER BY e.created_at DESC",
                gid,
            )
            return [dict(r) for r in rows]

    async def query_cohort_blind(
        self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int
    ) -> list[BlindSubjectRecord]:
        """Select matching core.subjects, mint/reuse pairwise local_id, and return allowed fields."""
        where_clauses = ["status = 'ACTIVE'"]
        params: list[Any] = []
        if "core.grade" in filters:
            params.append(int(filters["core.grade"]))
            where_clauses.append(f"grade = ${len(params)}")
        if "core.region" in filters:
            params.append(str(filters["core.region"]))
            where_clauses.append(f"region = ${len(params)}")

        params.append(limit)
        sql = (
            f"SELECT gid, grade, region, status FROM core.subjects "
            f"WHERE {' AND '.join(where_clauses)} ORDER BY created_at LIMIT ${len(params)}"
        )
        results: list[BlindSubjectRecord] = []
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                rows = await conn.fetch(sql, *params)
                for row in rows:
                    local_id = await conn.fetchval(
                        "SELECT local_id FROM core.id_map WHERE event_id = $1 AND gid = $2",
                        event_id,
                        row["gid"],
                    )
                    if not local_id:
                        local_id = "loc_" + secrets.token_hex(6)
                        await conn.execute(
                            "INSERT INTO core.id_map (event_id, local_id, gid) VALUES ($1, $2, $3)",
                            event_id,
                            local_id,
                            row["gid"],
                        )
                    out_fields: dict[str, Any] = {}
                    for f in fields:
                        if f == "core.grade":
                            out_fields[f] = row["grade"]
                        elif f == "core.region":
                            out_fields[f] = row["region"]
                        elif f == "core.status":
                            out_fields[f] = row["status"]
                    results.append(BlindSubjectRecord(local_id=local_id, fields=out_fields))
        return results

    async def resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None:
        """Resolve local_id to internal gid within event_id."""
        async with self._pool.acquire() as conn:
            return await conn.fetchval(
                "SELECT gid FROM core.id_map WHERE event_id = $1 AND local_id = $2",
                event_id,
                local_id,
            )

    async def write_fact(
        self,
        gid: UUID,
        event_id: UUID,
        field_key: str,
        value: Any,
        idempotency_key: str,
        created_by: str,
    ) -> bool:
        """Append fact row with grade_at_event snapshot; ignore duplicate idempotency_key."""
        async with self._pool.acquire() as conn:
            grade = await conn.fetchval("SELECT grade FROM core.subjects WHERE gid = $1", gid)
            res = await conn.execute(
                "INSERT INTO core.facts (gid, event_id, field_key, value_json, grade_at_event, idempotency_key, created_by) "
                "VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7) ON CONFLICT (idempotency_key) DO NOTHING",
                gid,
                event_id,
                field_key,
                json.dumps(value, ensure_ascii=False),
                grade,
                idempotency_key,
                created_by,
            )
            return res.endswith("1")

    async def query_facts(
        self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str
    ) -> dict[str, dict[str, Any]]:
        """Read latest non-superseded facts permitted for requester_module."""
        out: dict[str, dict[str, Any]] = {lid: {} for lid in local_ids}
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT m.local_id, f.field_key, f.value_json "
                "FROM core.id_map m "
                "JOIN core.facts f ON f.gid = m.gid "
                "JOIN core.field_registry r ON r.field_key = f.field_key "
                "WHERE m.event_id = $1 AND m.local_id = ANY($2::text[]) "
                "AND f.field_key = ANY($3::text[]) "
                "AND (r.visibility = 'public_to_modules' OR r.owner_module = $4) "
                "ORDER BY f.created_at ASC",
                event_id,
                local_ids,
                field_keys,
                requester_module,
            )
            for row in rows:
                val = json.loads(row["value_json"]) if isinstance(row["value_json"], str) else row["value_json"]
                out.setdefault(row["local_id"], {})[row["field_key"]] = val
        return out

    async def enqueue_delivery_ticket(
        self,
        gid: UUID,
        event_id: UUID,
        template_id: str,
        flat_vars: dict[str, Any],
        idempotency_key: str,
    ) -> UUID:
        """Create a one-time delivery ticket idempotently."""
        async with self._pool.acquire() as conn:
            tid = await conn.fetchval(
                "INSERT INTO core.delivery_tickets (gid, event_id, template_id, flat_vars, idempotency_key) "
                "VALUES ($1, $2, $3, $4::jsonb, $5) "
                "ON CONFLICT (idempotency_key) DO UPDATE SET template_id = EXCLUDED.template_id "
                "RETURNING ticket_id",
                gid,
                event_id,
                template_id,
                json.dumps(flat_vars, ensure_ascii=False),
                idempotency_key,
            )
            return tid

    async def register_file_slot(
        self,
        file_class: str,
        owner_gid: UUID,
        event_id: UUID,
        mime_type: str,
        size_bytes: int,
        ttl_days: int | None,
    ) -> UUID:
        """Register file metadata in core.file_registry and return opaque file_id."""
        storage_key = str(uuid4())
        expires_at = (
            datetime.now(timezone.utc) + timedelta(days=ttl_days or 30)
            if file_class == "event_ttl"
            else None
        )
        key_ver = 1 if file_class == "pii_vault" else None
        async with self._pool.acquire() as conn:
            return await conn.fetchval(
                "INSERT INTO core.file_registry "
                "(file_class, owner_gid, event_id, storage_key, mime_type, size_bytes, is_encrypted, key_version, expires_at) "
                "VALUES ($1::core.file_class, $2, $3, $4, $5, $6, TRUE, $7, $8) RETURNING file_id",
                file_class,
                owner_gid,
                event_id,
                storage_key,
                mime_type,
                size_bytes,
                key_ver,
                expires_at,
            )



    async def get_site_settings(self) -> dict[str, Any]:
        """Load site settings from core.site_settings merged with defaults."""
        merged = dict(DEFAULT_SITE_SETTINGS)
        async with self._pool.acquire() as conn:
            rows = await conn.fetch("SELECT key, value_json FROM core.site_settings")
        for r in rows:
            val = r["value_json"]
            merged[r["key"]] = json.loads(val) if isinstance(val, str) else val
        return merged

    async def update_site_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Upsert allowed site settings keys into core.site_settings."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                for key, val in updates.items():
                    if key not in DEFAULT_SITE_SETTINGS:
                        continue
                    await conn.execute(
                        "INSERT INTO core.site_settings (key, value_json, updated_at) "
                        "VALUES ($1, $2::jsonb, NOW()) "
                        "ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = NOW()",
                        key,
                        json.dumps(val, ensure_ascii=False),
                    )
        return await self.get_site_settings()

    async def create_invite(
        self,
        label: str,
        preset_global_role: str,
        preset_event_id: UUID | None,
        preset_event_role: str | None,
        max_uses: int | None,
        requires_approval: bool,
        expires_hours: int | None,
        created_by: UUID | None,
        link_to_subject_gid: UUID | None = None,
        link_relation_type: str | None = None,
    ) -> dict[str, Any]:
        """Insert a new invite row into core.invites."""
        code = "inv_" + secrets.token_urlsafe(9)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(hours=expires_hours)
            if expires_hours is not None and expires_hours > 0
            else None
        )
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "INSERT INTO core.invites "
                "(code, label, preset_global_role, preset_event_id, preset_event_role, "
                " max_uses, requires_approval, link_to_subject_gid, link_relation_type, expires_at, created_by) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) "
                "RETURNING code, label, preset_global_role, preset_event_id, preset_event_role, "
                "max_uses, used_count, requires_approval, expires_at, revoked_at, created_at",
                code,
                label.strip(),
                preset_global_role,
                preset_event_id,
                preset_event_role,
                max_uses,
                requires_approval,
                link_to_subject_gid,
                link_relation_type,
                expires_at,
                created_by,
            )
            return dict(row)

    async def list_invites(self) -> list[dict[str, Any]]:
        """List invites ordered newest first."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT code, label, preset_global_role, preset_event_id, preset_event_role, "
                "max_uses, used_count, requires_approval, expires_at, revoked_at, created_at "
                "FROM core.invites ORDER BY created_at DESC LIMIT 100"
            )
            return [dict(r) for r in rows]

    async def revoke_invite(self, code: str) -> bool:
        """Mark invite as revoked."""
        async with self._pool.acquire() as conn:
            res = await conn.execute(
                "UPDATE core.invites SET revoked_at = NOW() WHERE code = $1 AND revoked_at IS NULL",
                code,
            )
            return str(res).endswith("1")

    async def register_user(
        self,
        login: str,
        password: str,
        grade: int | None = None,
        region: str | None = None,
        invite_code: str | None = None,
    ) -> dict[str, Any]:
        """Register a new user obeying site registration_mode and invite rules."""
        settings = await self.get_site_settings()
        mode = str(settings.get("registration_mode", "closed"))
        clean_code = (invite_code or "").strip() or None
        if mode == "closed":
            return {"ok": False, "error": "Самостоятельная регистрация сейчас закрыта."}
        if mode == "invite_only" and not clean_code:
            return {"ok": False, "error": "Для регистрации требуется действительный инвайт-код."}

        clean_login = login.strip()
        if len(clean_login) < 3 or len(password) < 6:
            return {"ok": False, "error": "Логин должен быть от 3 символов, пароль — от 6 символов."}

        pw_hash = hash_password(password)
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                exists = await conn.fetchval("SELECT 1 FROM core.users WHERE login = $1", clean_login)
                if exists:
                    return {"ok": False, "error": "Пользователь с таким логином уже существует."}

                inv: Any = None
                if clean_code:
                    inv = await conn.fetchrow(
                        "SELECT * FROM core.invites WHERE code = $1 FOR UPDATE", clean_code
                    )
                    if not inv:
                        return {"ok": False, "error": "Инвайт-код не найден."}
                    if inv["revoked_at"] is not None:
                        return {"ok": False, "error": "Инвайт-код был отозван."}
                    if inv["expires_at"] is not None and inv["expires_at"] <= datetime.now(timezone.utc):
                        return {"ok": False, "error": "Срок действия инвайт-кода истёк."}
                    if inv["max_uses"] is not None and inv["used_count"] >= inv["max_uses"]:
                        return {"ok": False, "error": "Лимит регистраций по этой ссылке исчерпан."}

                preset_role = inv["preset_global_role"] if inv else "STUDENT"
                requires_approval = bool(inv["requires_approval"]) if inv else False
                user_status = "PENDING" if requires_approval else "ACTIVE"
                is_active = not requires_approval
                legacy_role = _map_legacy_role(preset_role)

                gid = await conn.fetchval(
                    "INSERT INTO core.subjects (grade, region) VALUES ($1, $2) RETURNING gid",
                    grade,
                    region.strip() if region else None,
                )
                uid = await conn.fetchval(
                    "INSERT INTO core.users (login, password_hash, role, subject_gid, is_active, status, invited_by_code) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING user_id",
                    clean_login,
                    pw_hash,
                    legacy_role,
                    gid,
                    is_active,
                    user_status,
                    clean_code,
                )
                await conn.execute(
                    "INSERT INTO core.user_global_roles (user_id, role_code) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    uid,
                    preset_role,
                )
                if inv:
                    await conn.execute(
                        "UPDATE core.invites SET used_count = used_count + 1 WHERE code = $1",
                        clean_code,
                    )
                    if inv["preset_event_id"]:
                        lid = "loc_" + secrets.token_hex(6)
                        await conn.execute(
                            "INSERT INTO core.id_map (event_id, gid, local_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                            inv["preset_event_id"],
                            gid,
                            lid,
                        )
                        if inv["preset_event_role"]:
                            await conn.execute(
                                "INSERT INTO core.event_roles (event_id, user_id, role_code, scope_json) "
                                "VALUES ($1, $2, $3, '{}'::jsonb) ON CONFLICT DO NOTHING",
                                inv["preset_event_id"],
                                uid,
                                inv["preset_event_role"],
                            )
                    if inv["link_to_subject_gid"] and inv["link_relation_type"]:
                        await conn.execute(
                            "INSERT INTO core.subject_relations (user_id, child_gid, relation_type) "
                            "VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                            uid,
                            inv["link_to_subject_gid"],
                            inv["link_relation_type"],
                        )
                return {"ok": True, "user_id": uid, "status": user_status, "role": preset_role}

    async def list_users_admin(self) -> list[dict[str, Any]]:
        """List human accounts with roles and status (no gid, no PII)."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT u.user_id, u.login, u.role, u.status, u.is_active, u.invited_by_code, u.created_at, "
                "COALESCE(array_agg(r.role_code) FILTER (WHERE r.role_code IS NOT NULL), ARRAY[]::text[]) AS global_roles "
                "FROM core.users u LEFT JOIN core.user_global_roles r ON r.user_id = u.user_id "
                "GROUP BY u.user_id ORDER BY u.created_at DESC LIMIT 200"
            )
            return [
                {
                    "user_id": r["user_id"],
                    "login": r["login"],
                    "role": r["role"],
                    "status": r["status"],
                    "global_roles": sorted(r["global_roles"]),
                    "invited_by_code": r["invited_by_code"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    async def search_users_admin(
        self,
        query: str = "",
        status_filter: str = "",
        limit: int = 40,
        pii_cipher: Any | None = None,
        role_filter: str = "",
        school_filter: str = "",
        grade_filter: str = "",
        region_filter: str = "",
    ) -> list[dict[str, Any]]:
        """Search human accounts by login, FIO, status, role, school, grade, or region."""
        needle = _norm_search(query or "")
        st_f = (status_filter or "").strip().upper()
        role_f = (role_filter or "").strip().upper()
        sch_f = _norm_search(school_filter or "")
        grd_f = (grade_filter or "").strip()
        reg_f = _norm_search(region_filter or "")
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT u.user_id, u.login, u.role, u.status, u.is_active, u.invited_by_code, "
                "u.created_at, u.subject_gid, s.grade, s.region, "
                "p.ciphertext, p.nonce, "
                "COALESCE(array_agg(r.role_code) FILTER (WHERE r.role_code IS NOT NULL), ARRAY[]::text[]) AS global_roles "
                "FROM core.users u "
                "LEFT JOIN core.user_global_roles r ON r.user_id = u.user_id "
                "LEFT JOIN core.subjects s ON s.gid = u.subject_gid "
                "LEFT JOIN pii_vault.subject_pii p ON p.gid = u.subject_gid "
                "GROUP BY u.user_id, s.grade, s.region, p.ciphertext, p.nonce "
                "ORDER BY u.created_at DESC LIMIT 1000"
            )
        out: list[dict[str, Any]] = []
        for r in rows:
            if st_f and str(r["status"]).upper() != st_f:
                continue
            roles_list = sorted(r["global_roles"]) if r["global_roles"] else [r["role"]]
            roles_upper = {str(x).upper() for x in roles_list}
            if role_f == "STAFF":
                if roles_upper == {"STUDENT"}:
                    continue
            elif role_f and role_f not in roles_upper:
                continue
            if grd_f and str(r["grade"] or "") != grd_f:
                continue
            if reg_f and reg_f not in _norm_search(str(r["region"] or "")):
                continue
            display_name = ""
            school = ""
            if pii_cipher is not None and r["subject_gid"] is not None and r["ciphertext"] is not None and r["nonce"] is not None:
                try:
                    pii = pii_cipher.decrypt_pii(
                        bytes(r["ciphertext"]), bytes(r["nonce"]), str(r["subject_gid"])
                    )
                    display_name = str(pii.get("full_name") or "").strip()
                    school = str(pii.get("school") or "").strip()
                except Exception:
                    display_name = ""
                    school = ""
            if sch_f and sch_f not in _norm_search(school):
                continue
            login = str(r["login"] or "")
            if needle:
                hay = _norm_search(f"{login} {display_name} {r['region'] or ''} {school}")
                if needle not in hay:
                    continue
            out.append(
                {
                    "user_id": r["user_id"],
                    "login": login,
                    "display_name": display_name,
                    "subject_gid": r["subject_gid"],
                    "grade": r["grade"],
                    "region": r["region"],
                    "school": school,
                    "role": r["role"],
                    "status": r["status"],
                    "global_roles": roles_list,
                    "invited_by_code": r["invited_by_code"],
                    "created_at": r["created_at"],
                }
            )
            if len(out) >= limit:
                break
        return out

    async def get_subject_profile_fields(self, gid: UUID, pii_cipher: Any = None) -> dict[str, str]:
        """Return decrypted standard profile card fields for a subject in Postgres."""
        out: dict[str, str] = {}
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT s.grade, s.region, p.ciphertext, p.nonce "
                "FROM core.subjects s LEFT JOIN pii_vault.subject_pii p ON p.gid = s.gid "
                "WHERE s.gid = $1",
                gid,
            )
        if not row:
            return out
        if row["grade"] is not None:
            out["grade"] = str(row["grade"])
        if row["region"]:
            out["region"] = str(row["region"])
        if pii_cipher is not None and row["ciphertext"] is not None and row["nonce"] is not None:
            try:
                pii = pii_cipher.decrypt_pii(bytes(row["ciphertext"]), bytes(row["nonce"]), str(gid))
                for k, v in (pii or {}).items():
                    if v is not None and str(v).strip():
                        out[str(k)] = str(v).strip()
            except Exception:
                pass
        return out

    async def set_user_status(self, user_id: UUID, status_val: str) -> bool:
        """Update user status and revoke active sessions if BLOCKED or PENDING."""
        is_active = status_val == "ACTIVE"
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                res = await conn.execute(
                    "UPDATE core.users SET status = $2, is_active = $3 WHERE user_id = $1",
                    user_id,
                    status_val,
                    is_active,
                )
                if not is_active:
                    await conn.execute(
                        "UPDATE core.sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
                        user_id,
                    )
                return str(res).endswith("1")

    async def set_user_global_role(self, user_id: UUID, role_code: str, action: str) -> list[str]:
        """Add or remove a global role for user_id."""
        async with self._pool.acquire() as conn:
            if action == "remove":
                await conn.execute(
                    "DELETE FROM core.user_global_roles WHERE user_id = $1 AND role_code = $2",
                    user_id,
                    role_code,
                )
            else:
                await conn.execute(
                    "INSERT INTO core.user_global_roles (user_id, role_code) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    user_id,
                    role_code,
                )
            rows = await conn.fetch(
                "SELECT role_code FROM core.user_global_roles WHERE user_id = $1 ORDER BY role_code",
                user_id,
            )
            role_list = [r["role_code"] for r in rows]
            if "SYSTEM_ADMIN" not in role_list:
                await conn.execute(
                    "UPDATE core.users SET role = 'USER' WHERE user_id = $1 AND role = 'ADMIN'",
                    user_id,
                )
            if "SUPPORT" not in role_list:
                await conn.execute(
                    "UPDATE core.users SET role = 'USER' WHERE user_id = $1 AND role = 'SUPPORT'",
                    user_id,
                )
            if action == "remove":
                await conn.execute(
                    "UPDATE core.users SET role = 'USER' WHERE user_id = $1 AND role = $2",
                    user_id,
                    role_code,
                )
            return role_list

    async def delete_user_if_clean(self, user_id: UUID) -> tuple[bool, str]:
        """Delete user only if they have zero facts and zero files."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow("SELECT subject_gid FROM core.users WHERE user_id = $1", user_id)
                if not row:
                    return False, "Пользователь не найден."
                gid = row["subject_gid"]
                if gid:
                    fact_cnt = await conn.fetchval("SELECT COUNT(*) FROM core.facts WHERE gid = $1", gid)
                    file_cnt = await conn.fetchval("SELECT COUNT(*) FROM core.file_registry WHERE owner_gid = $1", gid)
                    if fact_cnt > 0 or file_cnt > 0:
                        return False, "У пользователя уже есть факты или файлы — вместо удаления используйте блокировку (BLOCKED)."
                await conn.execute("DELETE FROM core.users WHERE user_id = $1", user_id)
                if gid:
                    await conn.execute("DELETE FROM core.subjects WHERE gid = $1", gid)
                return True, "Учётная запись удалена."

    async def _build_blind_introspect(
        self, conn: Any, user_id: UUID, subject_gid: UUID | None, legacy_role: str, event_id: UUID | None
    ) -> dict[str, Any]:
        g_rows = await conn.fetch(
            "SELECT role_code FROM core.user_global_roles WHERE user_id = $1 ORDER BY role_code", user_id
        )
        global_roles = [r["role_code"] for r in g_rows] or (
            ["SYSTEM_ADMIN"] if legacy_role == "ADMIN" else ["STUDENT"]
        )
        local_id: str | None = None
        event_roles: list[str] = []
        if event_id is not None:
            if subject_gid is not None:
                local_id = await conn.fetchval(
                    "SELECT local_id FROM core.id_map WHERE event_id = $1 AND gid = $2",
                    event_id,
                    subject_gid,
                )
            er_rows = await conn.fetch(
                "SELECT role_code FROM core.event_roles WHERE event_id = $1 AND user_id = $2 ORDER BY role_code",
                event_id,
                user_id,
            )
            event_roles = [r["role_code"] for r in er_rows]
        return {
            "active": True,
            "local_id": local_id,
            "global_roles": global_roles,
            "event_roles": event_roles,
        }

    async def introspect_session_for_module(
        self, session_id: UUID, module_id: str, event_id: UUID | None = None
    ) -> dict[str, Any]:
        """Verify session cookie for an external Layer-3 service (zero gid/PII)."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT u.user_id, u.role, u.subject_gid FROM core.sessions s "
                "JOIN core.users u ON u.user_id = s.user_id "
                "WHERE s.session_id = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW() AND u.is_active = TRUE",
                session_id,
            )
            if not row:
                return {"active": False, "local_id": None, "global_roles": [], "event_roles": []}
            return await self._build_blind_introspect(
                conn, row["user_id"], row["subject_gid"], row["role"], event_id
            )

    async def issue_sso_ticket(self, user_id: UUID, module_id: str, ttl_seconds: int = 30) -> str:
        """Create a 30-second single-use SSO ticket for module_id."""
        ticket = "sso_" + secrets.token_urlsafe(24)
        exp = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        async with self._pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO core.sso_tickets (ticket, user_id, module_id, expires_at) VALUES ($1, $2, $3, $4)",
                ticket,
                user_id,
                module_id,
                exp,
            )
        return ticket

    async def exchange_sso_ticket(
        self, ticket: str, module_id: str, event_id: UUID | None = None
    ) -> dict[str, Any]:
        """Atomically consume a single-use SSO ticket and return blind user identity."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "UPDATE core.sso_tickets SET used_at = NOW() "
                    "WHERE ticket = $1 AND module_id = $2 AND used_at IS NULL AND expires_at > NOW() "
                    "RETURNING user_id",
                    ticket,
                    module_id,
                )
                if not row:
                    return {"active": False, "local_id": None, "global_roles": [], "event_roles": []}
                u = await conn.fetchrow(
                    "SELECT user_id, role, subject_gid FROM core.users WHERE user_id = $1 AND is_active = TRUE",
                    row["user_id"],
                )
                if not u:
                    return {"active": False, "local_id": None, "global_roles": [], "event_roles": []}
                return await self._build_blind_introspect(
                    conn, u["user_id"], u["subject_gid"], u["role"], event_id
                )



    async def list_subjects_for_import(self) -> list[dict[str, Any]]:
        """Load subjects joined with users for tabular matching in memory."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT s.gid, s.grade, s.region, u.login "
                "FROM core.subjects s LEFT JOIN core.users u ON u.subject_gid = s.gid "
                "WHERE s.merged_into_gid IS NULL"
            )
            return [
                {
                    "gid": r["gid"],
                    "login": r["login"] or "",
                    "full_name": r["login"] or "",
                    "grade": r["grade"],
                    "region": r["region"],
                }
                for r in rows
            ]

    async def record_import_batch(
        self,
        event_id: UUID | None,
        field_key: str,
        filename: str,
        total_rows: int,
        matched_rows: int,
        rejected_rows: int,
        created_by: UUID | None,
    ) -> UUID:
        """Insert tabular import audit batch into core.import_batches."""
        async with self._pool.acquire() as conn:
            return await conn.fetchval(
                "INSERT INTO core.import_batches "
                "(event_id, field_key, filename, total_rows, matched_rows, rejected_rows, created_by) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING batch_id",
                event_id,
                field_key,
                filename,
                total_rows,
                matched_rows,
                rejected_rows,
                created_by,
            )

    async def list_import_batches(self) -> list[dict[str, Any]]:
        """Return recent import batches ordered newest first."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT batch_id, event_id, field_key, filename, total_rows, matched_rows, rejected_rows, created_at "
                "FROM core.import_batches ORDER BY created_at DESC LIMIT 30"
            )
            return [dict(r) for r in rows]

    async def select_camp_by_rating(
        self, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None = None
    ) -> int:
        """Select subjects whose latest fact on metric_key >= min_score into SELECTED."""
        added = 0
        async with self._pool.acquire() as conn:
            src_eid, raw_fk = _parse_event_scoped_metric(metric_key)
            if src_eid is not None:
                rows = await conn.fetch(
                    "SELECT DISTINCT ON (f.gid) f.gid, f.value_json, s.grade "
                    "FROM core.facts f JOIN core.subjects s ON s.gid = f.gid "
                    "WHERE f.event_id = $1 AND f.field_key = $2 AND s.merged_into_gid IS NULL "
                    "ORDER BY f.gid, f.created_at DESC",
                    src_eid,
                    raw_fk,
                )
            else:
                rows = await conn.fetch(
                    "SELECT DISTINCT ON (f.gid) f.gid, f.value_json, s.grade "
                    "FROM core.facts f JOIN core.subjects s ON s.gid = f.gid "
                    "WHERE f.field_key = $1 AND s.merged_into_gid IS NULL "
                    "ORDER BY f.gid, f.created_at DESC",
                    raw_fk,
                )
            async with conn.transaction():
                for r in rows:
                    if grade_filter is not None and r["grade"] != grade_filter:
                        continue
                    raw_val = json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"]
                    try:
                        score = float(raw_val)
                    except (TypeError, ValueError):
                        continue
                    if score < min_score:
                        continue
                    lid = "loc_" + secrets.token_hex(6)
                    await conn.execute(
                        "INSERT INTO core.id_map (event_id, gid, local_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                        event_id,
                        r["gid"],
                        lid,
                    )
                    res = await conn.execute(
                        "INSERT INTO core.camp_applications (event_id, gid, status, selection_source) "
                        "VALUES ($1, $2, 'SELECTED', 'rating') ON CONFLICT DO NOTHING",
                        event_id,
                        r["gid"],
                    )
                    if str(res).endswith("1"):
                        added += 1
        return added

    async def add_camp_application(self, event_id: UUID, gid: UUID, source: str = "manual") -> dict[str, Any]:
        """Bind gid to camp event and ensure a camp_applications row exists."""
        lid = await self.manual_add_subject(event_id, gid)
        async with self._pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO core.camp_applications (event_id, gid, status, selection_source) "
                "VALUES ($1, $2, 'SELECTED', $3) ON CONFLICT DO NOTHING",
                event_id,
                gid,
                source,
            )
        return {"event_id": event_id, "local_id": lid, "status": "SELECTED"}

    async def list_camp_applications(self, event_id: UUID, pii_cipher: Any = None) -> list[dict[str, Any]]:
        """List camp applications keyed by local_id without exposing raw gid (decrypts full_name when pii_cipher given)."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT a.gid, m.local_id, s.grade, s.region, u.login, "
                "p.ciphertext, p.nonce, "
                "a.status, a.selection_source, a.questionnaire_json, a.docs_json, a.moderator_comment, "
                "a.invited_at, a.reminded_at, a.updated_at "
                "FROM core.camp_applications a "
                "JOIN core.id_map m ON m.event_id = a.event_id AND m.gid = a.gid "
                "JOIN core.subjects s ON s.gid = a.gid "
                "LEFT JOIN core.users u ON u.subject_gid = a.gid "
                "LEFT JOIN pii_vault.subject_pii p ON p.gid = a.gid "
                "WHERE a.event_id = $1 ORDER BY a.updated_at DESC",
                event_id,
            )
            out: list[dict[str, Any]] = []
            for r in rows:
                full_name = ""
                if pii_cipher is not None and r["ciphertext"] is not None and r["nonce"] is not None:
                    try:
                        pii = pii_cipher.decrypt_pii(bytes(r["ciphertext"]), bytes(r["nonce"]), str(r["gid"]))
                        full_name = str(pii.get("full_name", "") or "").strip()
                    except Exception:
                        full_name = ""
                login = str(r["login"] or "").strip()
                if full_name and login:
                    label = f"{full_name} ({login})"
                else:
                    label = full_name or login or str(r["local_id"])
                q_json = json.loads(r["questionnaire_json"]) if isinstance(r["questionnaire_json"], str) else dict(r["questionnaire_json"] or {})
                d_json = json.loads(r["docs_json"]) if isinstance(r["docs_json"], str) else dict(r["docs_json"] or {})
                out.append(
                    {
                        "local_id": r["local_id"],
                        "display_label": label,
                        "grade": r["grade"],
                        "region": r["region"],
                        "status": r["status"],
                        "selection_source": r["selection_source"],
                        "questionnaire": q_json,
                        "docs": d_json,
                        "moderator_comment": r["moderator_comment"] or "",
                        "invited_at": r["invited_at"],
                        "reminded_at": r["reminded_at"],
                    }
                )
            return out

    async def get_my_camp_application(self, event_id: UUID, gid: UUID) -> dict[str, Any] | None:
        """Fetch student's own camp application including participant memo from event config_json."""
        async with self._pool.acquire() as conn:
            r = await conn.fetchrow(
                "SELECT a.status, a.questionnaire_json, a.docs_json, a.moderator_comment, e.title, e.config_json "
                "FROM core.camp_applications a JOIN core.events e ON e.event_id = a.event_id "
                "WHERE a.event_id = $1 AND a.gid = $2",
                event_id,
                gid,
            )
            if not r:
                return None
            cfg = json.loads(r["config_json"]) if isinstance(r["config_json"], str) else dict(r["config_json"] or {})
            raw_info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
            event_info = {
                k: str(raw_info.get(k, "") or "")
                for k in ("dates", "location", "packing_list", "contacts", "notes")
            }
            return {
                "event_id": event_id,
                "title": r["title"],
                "status": r["status"],
                "questionnaire": json.loads(r["questionnaire_json"]) if isinstance(r["questionnaire_json"], str) else dict(r["questionnaire_json"] or {}),
                "docs": json.loads(r["docs_json"]) if isinstance(r["docs_json"], str) else dict(r["docs_json"] or {}),
                "moderator_comment": r["moderator_comment"] or "",
                "event_info": event_info,
                "form_config": _normalize_camp_form_config(cfg.get("form_schema")),
            }

    async def send_camp_invitations(self, event_id: UUID, portal_url: str, deadline_text: str) -> int:
        """Transition SELECTED -> INVITED and enqueue camp_invite tickets."""
        async with self._pool.acquire() as conn:
            ev_title = await conn.fetchval("SELECT title FROM core.events WHERE event_id = $1", event_id) or "Сборы"
            rows = await conn.fetch(
                "SELECT gid FROM core.camp_applications WHERE event_id = $1 AND status = 'SELECTED'",
                event_id,
            )
            sent = 0
            async with conn.transaction():
                for r in rows:
                    await conn.execute(
                        "UPDATE core.camp_applications SET status = 'INVITED', invited_at = NOW(), updated_at = NOW() "
                        "WHERE event_id = $1 AND gid = $2",
                        event_id,
                        r["gid"],
                    )
                    await conn.execute(
                        "INSERT INTO core.delivery_tickets (gid, event_id, template_id, flat_vars, idempotency_key) "
                        "VALUES ($1, $2, 'camp_invite', $3::jsonb, $4) ON CONFLICT (idempotency_key) DO NOTHING",
                        r["gid"],
                        event_id,
                        json.dumps({"event_title": ev_title, "portal_url": portal_url, "deadline_text": deadline_text}, ensure_ascii=False),
                        f"camp-invite-{event_id}-{r['gid']}",
                    )
                    sent += 1
            return sent

    async def send_camp_reminders(self, event_id: UUID, stale_hours: int, portal_url: str) -> int:
        """Transition stale INVITED (> stale_hours) -> REMINDED and enqueue camp_reminder tickets."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max(0, stale_hours))
        async with self._pool.acquire() as conn:
            ev_title = await conn.fetchval("SELECT title FROM core.events WHERE event_id = $1", event_id) or "Сборы"
            rows = await conn.fetch(
                "SELECT gid FROM core.camp_applications "
                "WHERE event_id = $1 AND status = 'INVITED' AND (invited_at IS NULL OR invited_at <= $2)",
                event_id,
                cutoff,
            )
            sent = 0
            async with conn.transaction():
                for r in rows:
                    await conn.execute(
                        "UPDATE core.camp_applications SET status = 'REMINDED', reminded_at = NOW(), updated_at = NOW() "
                        "WHERE event_id = $1 AND gid = $2",
                        event_id,
                        r["gid"],
                    )
                    await conn.execute(
                        "INSERT INTO core.delivery_tickets (gid, event_id, template_id, flat_vars, idempotency_key) "
                        "VALUES ($1, $2, 'camp_reminder', $3::jsonb, $4) ON CONFLICT (idempotency_key) DO NOTHING",
                        r["gid"],
                        event_id,
                        json.dumps({"event_title": ev_title, "portal_url": portal_url, "hours_left": f"{stale_hours} ч."}, ensure_ascii=False),
                        f"camp-remind-{event_id}-{r['gid']}-{datetime.now(timezone.utc).strftime('%Y%m%d%H')}",
                    )
                    sent += 1
            return sent

    async def submit_camp_student_data(
        self,
        event_id: UUID,
        gid: UUID,
        action: str,
        questionnaire: dict[str, Any],
        docs: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Update student's camp questionnaire/docs (DOCS_UPLOADED) or decline (DECLINED)."""
        new_status = "DECLINED" if action == "decline" else "DOCS_UPLOADED"
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE core.camp_applications "
                "SET status = $3, questionnaire_json = $4::jsonb, docs_json = $5::jsonb, updated_at = NOW() "
                "WHERE event_id = $1 AND gid = $2 RETURNING status",
                event_id,
                gid,
                new_status,
                json.dumps(questionnaire, ensure_ascii=False),
                json.dumps(docs, ensure_ascii=False),
            )
            if not row:
                return None
        return await self.get_my_camp_application(event_id, gid)

    async def moderate_camp_application(
        self, event_id: UUID, local_id: str, decision: str, comment: str, portal_url: str
    ) -> dict[str, Any] | None:
        """Approve (CONFIRMED) or reject (DOCS_REJECTED) a camp application by local_id."""
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None:
            return None
        new_status = "CONFIRMED" if decision == "approve" else "DOCS_REJECTED"
        tpl = "camp_confirmed" if decision == "approve" else "camp_docs_rejected"
        async with self._pool.acquire() as conn:
            ev_title = await conn.fetchval("SELECT title FROM core.events WHERE event_id = $1", event_id) or "Сборы"
            await conn.execute(
                "UPDATE core.camp_applications SET status = $3, moderator_comment = $4, updated_at = NOW() "
                "WHERE event_id = $1 AND gid = $2",
                event_id,
                gid,
                new_status,
                comment.strip(),
            )
            vars_map = {"event_title": ev_title, "portal_url": portal_url}
            if decision != "approve":
                vars_map["comment"] = comment.strip() or "Проверьте читаемость и полноту документов."
            await conn.execute(
                "INSERT INTO core.delivery_tickets (gid, event_id, template_id, flat_vars, idempotency_key) "
                "VALUES ($1, $2, $3, $4::jsonb, $5) ON CONFLICT (idempotency_key) DO NOTHING",
                gid,
                event_id,
                tpl,
                json.dumps(vars_map, ensure_ascii=False),
                f"camp-mod-{event_id}-{gid}-{new_status}-{secrets.token_hex(4)}",
            )
        return {"local_id": local_id, "status": new_status}

    async def request_camp_status_change(
        self, event_id: UUID, gid: UUID, requested_action: str, reason: str
    ) -> dict[str, Any] | None:
        """Store an explicit participation status-change request inside questionnaire_json without mutating frozen status."""
        act = "restore" if requested_action == "restore" else "decline"
        clean_reason = (reason or "").strip()
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT status, questionnaire_json FROM core.camp_applications "
                    "WHERE event_id = $1 AND gid = $2 FOR UPDATE",
                    event_id,
                    gid,
                )
                if not row:
                    return None
                q = json.loads(row["questionnaire_json"]) if isinstance(row["questionnaire_json"], str) else dict(row["questionnaire_json"] or {})
                q["_status_change_request"] = {
                    "requested_action": act,
                    "reason": clean_reason,
                    "from_status": row["status"],
                    "requested_at": datetime.now(timezone.utc).isoformat(),
                }
                await conn.execute(
                    "UPDATE core.camp_applications SET questionnaire_json = $3::jsonb, updated_at = NOW() "
                    "WHERE event_id = $1 AND gid = $2",
                    event_id,
                    gid,
                    json.dumps(q, ensure_ascii=False),
                )
        return await self.get_my_camp_application(event_id, gid)

    async def resolve_camp_status_change(
        self, event_id: UUID, local_id: str, decision: str, comment: str = ""
    ) -> dict[str, Any] | None:
        """Approve or reject a student's pending status change request and clear the request marker."""
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None:
            return None
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT status, questionnaire_json, moderator_comment FROM core.camp_applications "
                    "WHERE event_id = $1 AND gid = $2 FOR UPDATE",
                    event_id,
                    gid,
                )
                if not row:
                    return None
                q = json.loads(row["questionnaire_json"]) if isinstance(row["questionnaire_json"], str) else dict(row["questionnaire_json"] or {})
                req = q.pop("_status_change_request", None)
                cur_status = row["status"]
                new_status = cur_status
                if decision == "approve" and isinstance(req, dict):
                    if req.get("requested_action") == "decline":
                        new_status = "DECLINED"
                    elif req.get("requested_action") == "restore":
                        new_status = "INVITED"
                mod_comment = comment.strip() if comment.strip() else (row["moderator_comment"] or "")
                await conn.execute(
                    "UPDATE core.camp_applications SET status = $3, questionnaire_json = $4::jsonb, moderator_comment = $5, updated_at = NOW() "
                    "WHERE event_id = $1 AND gid = $2",
                    event_id,
                    gid,
                    new_status,
                    json.dumps(q, ensure_ascii=False),
                    mod_comment,
                )
        return {"local_id": local_id, "status": new_status, "decision": decision}

    async def promote_academic_year(self) -> dict[str, int]:
        """Advance grades by +1 and graduate 11th graders while preserving historical grade_at_event."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                grad_res = await conn.execute(
                    "UPDATE core.subjects SET status = 'GRADUATED' "
                    "WHERE merged_into_gid IS NULL AND status = 'ACTIVE' AND grade >= 11"
                )
                prom_res = await conn.execute(
                    "UPDATE core.subjects SET grade = grade + 1 "
                    "WHERE merged_into_gid IS NULL AND status = 'ACTIVE' AND grade IS NOT NULL AND grade < 11"
                )
        graduated = int(str(grad_res).split()[-1]) if str(grad_res).split()[-1].isdigit() else 0
        promoted = int(str(prom_res).split()[-1]) if str(prom_res).split()[-1].isdigit() else 0
        return {"promoted": promoted, "graduated": graduated}

    async def bulk_import_students(
        self, records: list[dict[str, Any]], default_role: str = "STUDENT", pii_cipher: Any = None
    ) -> list[dict[str, Any]]:
        """Create or update a batch of student subjects + optional encrypted PII + accounts in Postgres."""
        results: list[dict[str, Any]] = []
        legacy_role = _map_legacy_role(default_role)
        async with self._pool.acquire() as conn:
            for rec in records:
                full_name = str(rec["full_name"]).strip()
                base_login = str(rec["login"]).strip().lower()
                grade = rec.get("grade")
                region = rec.get("region")
                pii_payload: dict[str, Any] = {"full_name": full_name}
                for opt_k in ("school", "email", "telegram"):
                    if rec.get(opt_k):
                        pii_payload[opt_k] = str(rec[opt_k]).strip()

                async with conn.transaction():
                    existing = await conn.fetchrow(
                        "SELECT u.user_id, u.login, u.subject_gid FROM core.users u WHERE LOWER(u.login) = $1",
                        base_login,
                    )
                    if existing and existing["subject_gid"]:
                        gid = existing["subject_gid"]
                        await conn.execute(
                            "UPDATE core.subjects SET grade = COALESCE($2, grade), region = COALESCE($3, region), updated_at = NOW() WHERE gid = $1",
                            gid,
                            grade,
                            region,
                        )
                        if pii_cipher is not None:
                            ct, nonce = pii_cipher.encrypt_pii(pii_payload, aad_gid=str(gid))
                            id_hash = pii_cipher.identity_hash(f"{full_name.lower()}|{grade or ''}|{existing['login']}")
                            await conn.execute(
                                "INSERT INTO pii_vault.subject_pii (gid, ciphertext, nonce, key_version, identity_hash) "
                                "VALUES ($1, $2, $3, $4, $5) "
                                "ON CONFLICT (gid) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, nonce = EXCLUDED.nonce, updated_at = NOW()",
                                gid,
                                ct,
                                nonce,
                                getattr(pii_cipher, "key_version", 1),
                                id_hash,
                            )
                        results.append(
                            {
                                "full_name": full_name,
                                "grade": grade,
                                "region": region or "",
                                "login": existing["login"],
                                "password": "(уже существует)",
                                "status": "UPDATED",
                            }
                        )
                        continue

                    login = base_login
                    suffix = 2
                    while await conn.fetchval("SELECT 1 FROM core.users WHERE LOWER(login) = $1", login):
                        login = f"{base_login}_{suffix}"
                        suffix += 1

                    raw_pw = str(rec.get("password") or "").strip() or secrets.token_urlsafe(8)
                    pw_hash = hash_password(raw_pw)
                    gid = await conn.fetchval(
                        "INSERT INTO core.subjects (grade, region) VALUES ($1, $2) RETURNING gid",
                        grade,
                        region,
                    )
                    if pii_cipher is not None:
                        ct, nonce = pii_cipher.encrypt_pii(pii_payload, aad_gid=str(gid))
                        id_hash = pii_cipher.identity_hash(f"{full_name.lower()}|{grade or ''}|{login}")
                        await conn.execute(
                            "INSERT INTO pii_vault.subject_pii (gid, ciphertext, nonce, key_version, identity_hash) "
                            "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (identity_hash) DO NOTHING",
                            gid,
                            ct,
                            nonce,
                            getattr(pii_cipher, "key_version", 1),
                            id_hash,
                        )
                    uid = await conn.fetchval(
                        "INSERT INTO core.users (login, password_hash, role, subject_gid, is_active, status) "
                        "VALUES ($1, $2, $3, $4, TRUE, 'ACTIVE') RETURNING user_id",
                        login,
                        pw_hash,
                        legacy_role,
                        gid,
                    )
                    await conn.execute(
                        "INSERT INTO core.user_global_roles (user_id, role_code) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                        uid,
                        default_role,
                    )
                    results.append(
                        {
                            "full_name": full_name,
                            "grade": grade,
                            "region": region or "",
                            "login": login,
                            "password": raw_pw,
                            "status": "CREATED",
                        }
                    )
        return results

    async def set_camp_operational_status(
        self, event_id: UUID, local_id: str, status_val: str, comment: str = ""
    ) -> dict[str, Any] | None:
        """Update operational status on camp (CHECKED_IN, DEPARTED, CONFIRMED, DECLINED)."""
        if status_val not in {"CONFIRMED", "CHECKED_IN", "DEPARTED", "DECLINED"}:
            return None
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None:
            return None
        async with self._pool.acquire() as conn:
            res = await conn.execute(
                "UPDATE core.camp_applications SET status = $3, "
                "moderator_comment = CASE WHEN $4 <> '' THEN $4 ELSE moderator_comment END, updated_at = NOW() "
                "WHERE event_id = $1 AND gid = $2",
                event_id,
                gid,
                status_val,
                comment.strip(),
            )
            if not str(res).endswith("1"):
                return None
        return {"local_id": local_id, "status": status_val}

    async def record_camp_score(
        self,
        event_id: UUID,
        local_id: str,
        tour_key: str,
        score: float,
        actor_user_id: UUID | None = None,
    ) -> dict[str, Any] | None:
        """Record an internal camp test score in core.facts under mod.camp_training.<tour_key>."""
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None:
            return None
        clean_tour = "".join(ch for ch in tour_key.strip().lower() if ch.isalnum() or ch == "_") or "tour_1"
        field_key = f"mod.camp_training.{clean_tour}"
        async with self._pool.acquire() as conn:
            ev_frozen = await conn.fetchval("SELECT frozen_at IS NOT NULL FROM core.events WHERE event_id = $1", event_id)
            if ev_frozen:
                return None
            grade = await conn.fetchval("SELECT grade FROM core.subjects WHERE gid = $1", gid)
            await conn.execute(
                "INSERT INTO core.field_registry (field_key, namespace, owner_module, data_type, visibility, description) "
                "VALUES ($1, 'mod.camp_training', 'camp', 'decimal', 'public_to_modules'::core.field_visibility, $2) "
                "ON CONFLICT (field_key) DO NOTHING",
                field_key,
                f"Балл за внутренний тур сборов ({clean_tour})",
            )
            created_by = f"user:{actor_user_id}" if actor_user_id else "user:admin"
            idem_key = f"camp-score-{event_id}-{gid}-{clean_tour}-{secrets.token_hex(6)}"
            await conn.execute(
                "INSERT INTO core.facts (gid, event_id, field_key, value_json, grade_at_event, idempotency_key, created_by) "
                "VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7) ON CONFLICT (idempotency_key) DO NOTHING",
                gid,
                event_id,
                field_key,
                json.dumps(score),
                grade,
                idem_key,
                created_by,
            )
        return {"local_id": local_id, "field_key": field_key, "score": score}

    async def list_camp_scores(self, event_id: UUID) -> dict[str, dict[str, Any]]:
        """Return recorded internal camp scores and totals keyed by local_id."""
        out: dict[str, dict[str, Any]] = {}
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT DISTINCT ON (m.local_id, f.field_key) m.local_id, f.field_key, f.value_json "
                "FROM core.facts f "
                "JOIN core.id_map m ON m.event_id = f.event_id AND m.gid = f.gid "
                "WHERE f.event_id = $1 AND f.field_key LIKE 'mod.camp_training.%' "
                "ORDER BY m.local_id, f.field_key, f.created_at DESC",
                event_id,
            )
            for r in rows:
                lid = str(r["local_id"])
                tour = str(r["field_key"]).removeprefix("mod.camp_training.")
                val = json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"]
                entry = out.setdefault(lid, {"tours": {}, "total": 0.0})
                entry["tours"][tour] = val
                if isinstance(val, (int, float)):
                    entry["total"] = round(entry["total"] + float(val), 2)
        return out

    async def list_event_staff(self, event_id: UUID) -> list[dict[str, Any]]:
        """List staff/teachers/jury assigned to an event in Postgres."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT er.user_id, u.login, er.role_code "
                "FROM core.event_roles er JOIN core.users u ON u.user_id = er.user_id "
                "WHERE er.event_id = $1 ORDER BY er.role_code, u.login",
                event_id,
            )
            return [{"user_id": r["user_id"], "login": r["login"], "role_code": r["role_code"]} for r in rows]

    async def remove_event_role(self, event_id: UUID, user_id: UUID, role_code: str) -> bool:
        """Remove a staff event role assignment in Postgres."""
        async with self._pool.acquire() as conn:
            res = await conn.execute(
                "DELETE FROM core.event_roles WHERE event_id = $1 AND user_id = $2 AND role_code = $3",
                event_id,
                user_id,
                role_code,
            )
            return str(res).endswith("1")

    async def has_event_role(
        self, user_id: UUID, event_id: UUID, allowed_roles: set[str] | None = None
    ) -> bool:
        """Check if user_id holds a staff role on event_id in Postgres."""
        async with self._pool.acquire() as conn:
            if allowed_roles:
                val = await conn.fetchval(
                    "SELECT 1 FROM core.event_roles WHERE user_id = $1 AND event_id = $2 AND role_code = ANY($3::text[]) LIMIT 1",
                    user_id,
                    event_id,
                    list(allowed_roles),
                )
            else:
                val = await conn.fetchval(
                    "SELECT 1 FROM core.event_roles WHERE user_id = $1 AND event_id = $2 LIMIT 1",
                    user_id,
                    event_id,
                )
            return val is not None

    async def list_staff_events(self, user_id: UUID) -> list[dict[str, Any]]:
        """List events where user_id is assigned in core.event_roles."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT e.event_id, e.module_id, e.title, e.status, (e.frozen_at IS NOT NULL) AS frozen, "
                "array_agg(er.role_code ORDER BY er.role_code) AS role_codes "
                "FROM core.event_roles er JOIN core.events e ON e.event_id = er.event_id "
                "WHERE er.user_id = $1 "
                "GROUP BY e.event_id, e.module_id, e.title, e.status, e.frozen_at, e.created_at "
                "ORDER BY e.created_at DESC",
                user_id,
            )
            return [
                {
                    "event_id": r["event_id"],
                    "module_id": r["module_id"],
                    "title": r["title"],
                    "status": r["status"],
                    "frozen": bool(r["frozen"]),
                    "role_codes": list(r["role_codes"] or []),
                }
                for r in rows
            ]

    async def get_event_info(self, event_id: UUID) -> dict[str, str]:
        """Read participant memo from core.events.config_json['info']."""
        async with self._pool.acquire() as conn:
            raw_cfg = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
            cfg = json.loads(raw_cfg) if isinstance(raw_cfg, str) else dict(raw_cfg or {})
            info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
            return {
                k: str(info.get(k, "") or "")
                for k in ("dates", "location", "packing_list", "contacts", "notes")
            }

    async def update_event_info(self, event_id: UUID, info: dict[str, str]) -> dict[str, str] | None:
        """Update participant memo inside core.events.config_json['info']."""
        clean = {
            k: str(info.get(k, "") or "").strip()
            for k in ("dates", "location", "packing_list", "contacts", "notes")
        }
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE core.events "
                "SET config_json = jsonb_set(COALESCE(config_json, '{}'::jsonb), '{info}', $2::jsonb, true) "
                "WHERE event_id = $1 RETURNING event_id",
                event_id,
                json.dumps(clean, ensure_ascii=False),
            )
            if not row:
                return None
            return clean

    async def register_file_record(
        self,
        file_id: UUID,
        file_class: str,
        owner_gid: UUID,
        event_id: UUID,
        storage_key: str,
        mime_type: str,
        size_bytes: int,
        is_encrypted: bool,
        key_version: int | None,
        ttl_days: int | None = None,
    ) -> UUID:
        """Persist a FileVaultDriver object record in core.file_registry."""
        expires_at = (
            datetime.now(timezone.utc) + timedelta(days=ttl_days or 30)
            if file_class == "event_ttl"
            else None
        )
        async with self._pool.acquire() as conn:
            return await conn.fetchval(
                "INSERT INTO core.file_registry "
                "(file_id, file_class, owner_gid, event_id, storage_key, mime_type, size_bytes, is_encrypted, key_version, expires_at) "
                "VALUES ($1, $2::core.file_class, $3, $4, $5, $6, $7, $8, $9, $10) "
                "ON CONFLICT (file_id) DO UPDATE SET storage_key = EXCLUDED.storage_key "
                "RETURNING file_id",
                file_id,
                file_class,
                owner_gid,
                event_id,
                storage_key,
                mime_type,
                size_bytes,
                is_encrypted,
                key_version,
                expires_at,
            )

    async def get_file_record(self, file_id: UUID) -> dict[str, Any] | None:
        """Fetch a file record from core.file_registry by file_id."""
        async with self._pool.acquire() as conn:
            r = await conn.fetchrow(
                "SELECT file_id, file_class::text AS file_class, owner_gid, event_id, storage_key, "
                "mime_type, size_bytes, is_encrypted, key_version, expires_at "
                "FROM core.file_registry WHERE file_id = $1",
                file_id,
            )
            return dict(r) if r else None

    async def find_reusable_student_docs(
        self, gid: UUID, reusable_keys: list[str], exclude_event_id: UUID | None = None
    ) -> dict[str, dict[str, Any]]:
        """Find most recent valid previously uploaded files for this student matching reusable_keys."""
        wanted = {_normalize_reusable_doc_key(k) for k in reusable_keys if _normalize_reusable_doc_key(k)}
        if not wanted:
            return {}
        now = datetime.now(timezone.utc)
        found: dict[str, dict[str, Any]] = {}
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT a.event_id, a.docs_json, a.updated_at, e.title, e.config_json "
                "FROM core.camp_applications a JOIN core.events e ON e.event_id = a.event_id "
                "WHERE a.gid = $1 ORDER BY a.updated_at DESC",
                gid,
            )
            for r in rows:
                if exclude_event_id is not None and r["event_id"] == exclude_event_id:
                    continue
                docs = json.loads(r["docs_json"]) if isinstance(r["docs_json"], str) else dict(r["docs_json"] or {})
                if not docs:
                    continue
                cfg = json.loads(r["config_json"]) if isinstance(r["config_json"], str) else dict(r["config_json"] or {})
                fcfg = _normalize_camp_form_config(cfg.get("form_schema"))
                slot_to_rk = {d["key"]: d.get("reusable_key", "") for d in fcfg.get("documents", [])}
                for slot_key, dval in docs.items():
                    if not isinstance(dval, dict) or not dval.get("file_id"):
                        continue
                    rk = _normalize_reusable_doc_key(dval.get("reusable_key") or slot_to_rk.get(slot_key, ""))
                    if not rk and slot_key == "passport_scan":
                        rk = "passport"
                    if not rk or rk not in wanted or rk in found:
                        continue
                    try:
                        fid = UUID(str(dval["file_id"]))
                    except ValueError:
                        continue
                    frec = await conn.fetchrow(
                        "SELECT file_id, owner_gid, mime_type, size_bytes, expires_at "
                        "FROM core.file_registry WHERE file_id = $1 AND owner_gid = $2",
                        fid,
                        gid,
                    )
                    if not frec:
                        continue
                    exp = frec["expires_at"]
                    if exp is not None and exp <= now:
                        continue
                    found[rk] = {
                        "file_id": str(fid),
                        "filename": str(dval.get("filename") or f"{rk}.pdf"),
                        "mime": str(frec["mime_type"] or dval.get("mime") or "application/octet-stream"),
                        "size_bytes": int(frec["size_bytes"] or dval.get("size_bytes") or 0),
                        "source_event_title": str(r["title"] or "Предыдущие сборы"),
                        "updated_at": r["updated_at"].strftime("%d.%m.%Y") if r["updated_at"] else "",
                    }
                    if len(found) == len(wanted):
                        return found
        return found

    async def is_file_linked_to_camp(self, event_id: UUID, file_id: UUID, owner_gid: UUID | None = None) -> bool:
        """Return True if file_id is referenced in any camp_applications.docs_json for event_id."""
        fid_s = str(file_id)
        async with self._pool.acquire() as conn:
            if owner_gid is not None:
                rows = await conn.fetch(
                    "SELECT docs_json FROM core.camp_applications WHERE event_id = $1 AND gid = $2",
                    event_id,
                    owner_gid,
                )
            else:
                rows = await conn.fetch(
                    "SELECT docs_json FROM core.camp_applications WHERE event_id = $1",
                    event_id,
                )
            for r in rows:
                docs = json.loads(r["docs_json"]) if isinstance(r["docs_json"], str) else dict(r["docs_json"] or {})
                for dval in docs.values():
                    if isinstance(dval, dict) and str(dval.get("file_id") or "") == fid_s:
                        return True
        return False

    async def get_field_descriptions(self) -> dict[str, str]:
        """Return field_key -> description map from core.field_registry."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch("SELECT field_key, description FROM core.field_registry")
            return {str(r["field_key"]): str(r["description"]) for r in rows}

    async def list_available_rating_metrics(self) -> list[dict[str, Any]]:
        """List all selectable score columns: per-event works/probniks, camp plusniks (live counts), ratings, and standalone numeric facts."""
        async with self._pool.acquire() as conn:
            out: list[dict[str, Any]] = []
            seen_fk: set[str] = set()

            ev_rows = await conn.fetch(
                "SELECT f.event_id, e.module_id, e.title AS event_title, e.config_json, "
                "f.field_key, COALESCE(fr.description, f.field_key) AS description, "
                "COUNT(DISTINCT f.gid) AS cnt, MAX(f.created_at) AS latest_at "
                "FROM core.facts f "
                "JOIN core.events e ON e.event_id = f.event_id "
                "LEFT JOIN core.field_registry fr ON fr.field_key = f.field_key "
                "WHERE jsonb_typeof(f.value_json) = 'number' "
                "GROUP BY f.event_id, e.module_id, e.title, e.config_json, f.field_key, fr.description "
                "ORDER BY MAX(f.created_at) DESC"
            )
            for r in ev_rows:
                e_cfg = json.loads(r["config_json"]) if isinstance(r["config_json"], str) else dict(r["config_json"] or {})
                if e_cfg.get("archived"):
                    continue
                mid = str(r["module_id"] or "")
                fk = str(r["field_key"])
                if mid == "camp" and fk.startswith("mod.camp_plusnik."):
                    continue
                ev_title = str(r["event_title"] or "").strip()
                desc = str(r["description"] or fk).strip()
                dt_str = r["latest_at"].strftime("%d.%m.%Y") if r["latest_at"] else ""
                cnt = int(r["cnt"])
                if mid == "rating":
                    comp_key = fk
                    cat = "rating"
                    lbl = f"{ev_title} ({cnt} чел.{', ' + dt_str if dt_str else ''})"
                else:
                    comp_key = f"ev:{r['event_id']}:{fk}"
                    cat = "works" if mid in {"works", "probnik"} else "other"
                    base_label = f"{ev_title} — {desc}" if (ev_title and ev_title.lower() not in desc.lower()) else (ev_title or desc)
                    lbl = f"{base_label} ({cnt} чел.{', ' + dt_str if dt_str else ''})"
                if comp_key not in seen_fk:
                    out.append({
                        "field_key": comp_key,
                        "label": lbl,
                        "count": cnt,
                        "participants_count": cnt,
                        "category": cat,
                        "latest_at": dt_str,
                    })
                    seen_fk.add(comp_key)

            camp_rows = await conn.fetch(
                "SELECT event_id, title, config_json FROM core.events WHERE module_id = 'camp' ORDER BY created_at DESC"
            )
            for cr in camp_rows:
                c_cfg = json.loads(cr["config_json"]) if isinstance(cr["config_json"], str) else dict(cr["config_json"] or {})
                if c_cfg.get("archived"):
                    continue
                pl = c_cfg.get("plusnik") if isinstance(c_cfg.get("plusnik"), dict) else {}
                if not (pl.get("sheets") or []):
                    continue
                id_rows = await conn.fetch("SELECT local_id, gid FROM core.id_map WHERE event_id = $1", cr["event_id"])
                lid_to_gid = {str(ir["local_id"]): ir["gid"] for ir in id_rows}
                ev_hex = str(cr["event_id"]).replace("-", "")[:12]
                c_title = str(cr["title"] or "Сборы")
                all_scores = _compute_plusnik_scores_from_cfg(pl, lid_to_gid, None)
                all_fk = f"mod.camp_plusnik.{ev_hex}.all"
                if all_fk not in seen_fk:
                    out.append({
                        "field_key": all_fk,
                        "label": f"{c_title} — Плюсник (все листики) ({len(all_scores)} чел.)",
                        "count": len(all_scores),
                        "participants_count": len(all_scores),
                        "category": "camp",
                        "latest_at": "",
                    })
                    seen_fk.add(all_fk)
                for sg in _normalize_plusnik_sheet_groups(pl):
                    sg_scores = _compute_plusnik_scores_from_cfg(pl, lid_to_gid, str(sg["group_id"]))
                    sg_fk = f"mod.camp_plusnik.{ev_hex}.grp.{sg['group_id']}"
                    if sg_fk not in seen_fk:
                        out.append({
                            "field_key": sg_fk,
                            "label": f"{c_title} — Плюсник: {sg['name']} ({len(sg_scores)} чел.)",
                            "count": len(sg_scores),
                            "participants_count": len(sg_scores),
                            "category": "camp",
                            "latest_at": "",
                        })
                        seen_fk.add(sg_fk)

            raw_rows = await conn.fetch(
                "SELECT f.field_key, COALESCE(fr.description, f.field_key) AS description, "
                "COUNT(DISTINCT f.gid) AS cnt, MAX(f.created_at) AS latest_at "
                "FROM core.facts f "
                "LEFT JOIN core.field_registry fr ON fr.field_key = f.field_key "
                "WHERE f.event_id IS NULL AND jsonb_typeof(f.value_json) = 'number' "
                "GROUP BY f.field_key, fr.description "
                "ORDER BY MAX(f.created_at) DESC"
            )
            for r in raw_rows:
                fk = str(r["field_key"])
                if fk in seen_fk:
                    continue
                cnt = int(r["cnt"])
                dt_str = r["latest_at"].strftime("%d.%m.%Y") if r["latest_at"] else ""
                out.append({
                    "field_key": fk,
                    "label": f"{str(r['description'] or fk)} ({cnt} чел.)",
                    "count": cnt,
                    "participants_count": cnt,
                    "category": "other",
                    "latest_at": dt_str,
                })
                seen_fk.add(fk)
            return out


    async def preview_camp_by_rating(
        self,
        session_id: UUID,
        event_id: UUID,
        metric_key: str,
        min_score: float,
        grade_filter: int | None = None,
        pii_cipher: Any = None,
    ) -> list[dict[str, Any]]:
        """Preview candidates meeting metric_key >= min_score (excluding existing camp members)."""
        async with self._pool.acquire() as conn:
            src_eid, raw_fk = _parse_event_scoped_metric(metric_key)
            if src_eid is not None:
                rows = await conn.fetch(
                    "SELECT DISTINCT ON (f.gid) f.gid, f.value_json, s.grade, s.region, u.login, p.ciphertext, p.nonce, ca.status AS camp_status "
                    "FROM core.facts f "
                    "JOIN core.subjects s ON s.gid = f.gid "
                    "LEFT JOIN core.users u ON u.subject_gid = s.gid "
                    "LEFT JOIN pii_vault.subject_pii p ON p.gid = s.gid "
                    "LEFT JOIN core.camp_applications ca ON ca.event_id = $3 AND ca.gid = f.gid "
                    "WHERE f.event_id = $1 AND f.field_key = $2 AND s.merged_into_gid IS NULL "
                    "ORDER BY f.gid, f.created_at DESC",
                    src_eid,
                    raw_fk,
                    event_id,
                )
            else:
                rows = await conn.fetch(
                    "SELECT DISTINCT ON (f.gid) f.gid, f.value_json, s.grade, s.region, u.login, p.ciphertext, p.nonce, ca.status AS camp_status "
                    "FROM core.facts f "
                    "JOIN core.subjects s ON s.gid = f.gid "
                    "LEFT JOIN core.users u ON u.subject_gid = s.gid "
                    "LEFT JOIN pii_vault.subject_pii p ON p.gid = s.gid "
                    "LEFT JOIN core.camp_applications ca ON ca.event_id = $2 AND ca.gid = f.gid "
                    "WHERE f.field_key = $1 AND s.merged_into_gid IS NULL "
                    "ORDER BY f.gid, f.created_at DESC",
                    raw_fk,
                    event_id,
                )
            candidates: list[dict[str, Any]] = []
            for r in rows:
                if grade_filter is not None and r["grade"] != grade_filter:
                    continue
                raw_val = json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"]
                try:
                    score = float(raw_val)
                except (TypeError, ValueError):
                    continue
                if score < min_score:
                    continue
                gid = r["gid"]
                full_name = ""
                if pii_cipher is not None and r["ciphertext"] is not None and r["nonce"] is not None:
                    try:
                        pii_data = pii_cipher.decrypt_pii(bytes(r["ciphertext"]), bytes(r["nonce"]), str(gid))
                        full_name = str(pii_data.get("full_name", "") or "").strip()
                    except Exception:
                        full_name = ""
                login = str(r["login"] or "").strip()
                label = f"{full_name} ({login})" if (full_name and login) else (full_name or login or "Участник")
                candidates.append(
                    {
                        "pick_uid": self._mint_pick_uid(session_id, gid),
                        "display_label": label,
                        "grade": r["grade"],
                        "region": r["region"],
                        "score": score,
                        "already_in_camp": bool(r["camp_status"]),
                        "camp_status": str(r["camp_status"] or ""),
                    }
                )
            candidates.sort(key=lambda x: (-x["score"], x["display_label"]))
            return candidates

    async def get_camp_headcount(self, event_id: UUID, pii_cipher: Any = None, *, now_local: datetime | None = None, meal_cutoffs: dict[str, str] | None = None) -> dict[str, Any]:
        """Compute on-site headcount (students + staff) and day-by-day meal forecast."""
        apps = await self.list_camp_applications(event_id, pii_cipher=pii_cipher)
        staff_rows = await self.list_event_staff(event_id)
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
        cfg = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
        return _build_headcount_report(cfg, apps, staff_rows, now_local=now_local, meal_cutoffs=meal_cutoffs)

    async def update_camp_headcount_dates(self, event_id: UUID, start_date: str, end_date: str) -> bool:
        """Update forecast start/end dates for camp headcount and meals."""
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
            if raw is None:
                return False
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            hc = dict(cfg.get("headcount") or {})
            hc["start_date"] = start_date.strip()[:10]
            hc["end_date"] = end_date.strip()[:10]
            cfg["headcount"] = hc
            await conn.execute(
                "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                json.dumps(cfg, ensure_ascii=False),
                event_id,
            )
        return True

    async def update_camp_headcount_person(
        self, event_id: UUID, kind: str, person_key: str, payload: dict[str, Any]
    ) -> bool:
        """Update arrival/departure schedule, on-site flag, and dietary note for a person."""
        if kind == "student" and payload.get("status") in {"CONFIRMED", "CHECKED_IN", "DEPARTED", "DECLINED"}:
            await self.set_camp_operational_status(event_id, person_key, str(payload["status"]), "")
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
            if raw is None:
                return False
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            hc = dict(cfg.get("headcount") or {})
            bucket_name = "students" if kind == "student" else "staff"
            bucket = dict(hc.get(bucket_name) or {})
            entry = dict(bucket.get(person_key) or {})
            for k in ("arrival_date", "arrival_slot", "departure_date", "departure_slot"):
                if k in payload:
                    entry[k] = str(payload[k] or "").strip()
            if kind == "student" and "dietary" in payload:
                entry["dietary_override"] = str(payload["dietary"] or "").strip()
            if kind == "staff":
                if "on_site" in payload:
                    entry["on_site"] = bool(payload["on_site"])
                if "dietary" in payload:
                    entry["dietary"] = str(payload["dietary"] or "").strip()
            bucket[person_key] = entry
            hc[bucket_name] = bucket
            cfg["headcount"] = hc
            await conn.execute(
                "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                json.dumps(cfg, ensure_ascii=False),
                event_id,
            )
        return True

    async def _get_event_cfg_pg(self, conn: Any, event_id: UUID, *, for_update: bool = False) -> dict[str, Any]:
        """Read and decode config_json for an event inside an active Postgres connection (with optional row lock)."""
        sql = "SELECT config_json FROM core.events WHERE event_id = $1" + (" FOR UPDATE" if for_update else "")
        raw = await conn.fetchval(sql, event_id)
        if isinstance(raw, str):
            return json.loads(raw)
        return dict(raw or {})

    async def _save_event_cfg_pg(self, conn: Any, event_id: UUID, cfg: dict[str, Any]) -> None:
        """Persist config_json back to core.events inside an active Postgres connection."""
        await conn.execute(
            "UPDATE core.events SET config_json = $2::jsonb WHERE event_id = $1",
            event_id,
            json.dumps(cfg, ensure_ascii=False),
        )

    async def get_event_config(self, event_id: UUID) -> dict[str, Any]:
        """Return raw JSON config dict for an event from Postgres core.events."""
        async with self._pool.acquire() as conn:
            return await self._get_event_cfg_pg(conn, event_id)

    async def save_event_config(self, event_id: UUID, cfg: dict[str, Any]) -> None:
        """Persist raw JSON config dict for an event in Postgres core.events."""
        async with self._pool.acquire() as conn:
            await self._save_event_cfg_pg(conn, event_id, cfg)

    async def migrate_module_id(self, old_module_id: str, new_module_id: str) -> dict[str, int]:
        """Idempotently migrate events, field_registry, facts, configs, and settings from old_module_id to new_module_id."""
        stats = {"events": 0, "fields": 0, "facts": 0, "configs": 0, "modules_removed": 0}
        if not old_module_id or not new_module_id or old_module_id == new_module_id:
            return stats
        old_prefix = f"mod.{old_module_id}."
        new_prefix = f"mod.{new_module_id}."
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                old_mods = await conn.fetch(
                    "SELECT module_id, version, manifest_json, api_key_hash FROM core.module_registry WHERE module_id = $1",
                    old_module_id,
                )
                for row in old_mods:
                    exists_new = await conn.fetchval(
                        "SELECT 1 FROM core.module_registry WHERE module_id = $1 AND version = $2",
                        new_module_id,
                        row["version"],
                    )
                    if not exists_new:
                        m_obj = row["manifest_json"]
                        if isinstance(m_obj, str):
                            m_obj = json.loads(m_obj)
                        if isinstance(m_obj, dict):
                            m_obj = _replace_module_refs_in_obj(m_obj, old_module_id, new_module_id)
                            m_obj["module_id"] = new_module_id
                        await conn.execute(
                            """
                            INSERT INTO core.module_registry (module_id, version, manifest_json, api_key_hash)
                            VALUES ($1, $2, $3::jsonb, $4)
                            ON CONFLICT (module_id, version) DO NOTHING
                            """,
                            new_module_id,
                            row["version"],
                            json.dumps(m_obj, ensure_ascii=False),
                            row["api_key_hash"],
                        )

                ev_rows = await conn.fetch(
                    "UPDATE core.events SET module_id = $2 WHERE module_id = $1 RETURNING event_id",
                    old_module_id,
                    new_module_id,
                )
                stats["events"] = len(ev_rows)

                field_rows = await conn.fetch(
                    """
                    SELECT field_key, namespace, owner_module, data_type, visibility, description
                    FROM core.field_registry
                    WHERE owner_module = $1 OR field_key LIKE $2
                    """,
                    old_module_id,
                    old_prefix + "%",
                )
                for fr in field_rows:
                    old_key = str(fr["field_key"])
                    new_key = (
                        new_prefix + old_key[len(old_prefix):]
                        if old_key.startswith(old_prefix)
                        else old_key
                    )
                    await conn.execute(
                        """
                        INSERT INTO core.field_registry
                            (field_key, namespace, owner_module, data_type, visibility, description)
                        VALUES ($1, $2, $3, $4, $5, $6)
                        ON CONFLICT (field_key) DO UPDATE SET owner_module = EXCLUDED.owner_module
                        """,
                        new_key,
                        fr["namespace"],
                        new_module_id,
                        fr["data_type"],
                        fr["visibility"],
                        fr["description"],
                    )
                    stats["fields"] += 1
                    if new_key != old_key:
                        f_res = await conn.fetch(
                            "UPDATE core.facts SET field_key = $2 WHERE field_key = $1 RETURNING fact_id",
                            old_key,
                            new_key,
                        )
                        stats["facts"] += len(f_res)
                        await conn.execute(
                            "UPDATE core.import_batches SET field_key = $2 WHERE field_key = $1",
                            old_key,
                            new_key,
                        )
                        await conn.execute(
                            "DELETE FROM core.field_registry WHERE field_key = $1",
                            old_key,
                        )

                cfg_rows = await conn.fetch(
                    """
                    SELECT event_id, config_json
                    FROM core.events
                    WHERE config_json::text LIKE $1 OR config_json::text LIKE $2
                    """,
                    "%" + old_prefix + "%",
                    "%" + old_module_id + "%",
                )
                for cr in cfg_rows:
                    raw_cfg = cr["config_json"]
                    cfg_obj = json.loads(raw_cfg) if isinstance(raw_cfg, str) else dict(raw_cfg or {})
                    updated_cfg = _replace_module_refs_in_obj(cfg_obj, old_module_id, new_module_id)
                    if updated_cfg != cfg_obj:
                        await conn.execute(
                            "UPDATE core.events SET config_json = $2::jsonb WHERE event_id = $1",
                            cr["event_id"],
                            json.dumps(updated_cfg, ensure_ascii=False),
                        )
                        stats["configs"] += 1

                await conn.execute(
                    "UPDATE core.sso_tickets SET module_id = $2 WHERE module_id = $1",
                    old_module_id,
                    new_module_id,
                )

                s_row = await conn.fetchrow(
                    "SELECT value_json FROM core.site_settings WHERE key = 'module_names'"
                )
                if s_row and s_row["value_json"]:
                    names_obj = (
                        json.loads(s_row["value_json"])
                        if isinstance(s_row["value_json"], str)
                        else dict(s_row["value_json"])
                    )
                    if isinstance(names_obj, dict) and old_module_id in names_obj:
                        old_val = names_obj.pop(old_module_id)
                        if new_module_id not in names_obj and old_val:
                            names_obj[new_module_id] = old_val
                        await conn.execute(
                            """
                            UPDATE core.site_settings
                            SET value_json = $1::jsonb, updated_at = NOW()
                            WHERE key = 'module_names'
                            """,
                            json.dumps(names_obj, ensure_ascii=False),
                        )

                del_rows = await conn.fetch(
                    "DELETE FROM core.module_registry WHERE module_id = $1 RETURNING module_id",
                    old_module_id,
                )
                stats["modules_removed"] = len(del_rows)
        return stats

    async def get_camp_schedule(self, event_id: UUID) -> list[dict[str, Any]]:
        """Return day-by-day camp lesson schedule slots sorted by day, time, and group."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        slots = list(cfg.get("schedule") or [])
        slots.sort(key=lambda s: (str(s.get("day", "")), str(s.get("time_range", "")), str(s.get("group_name", ""))))
        return slots

    async def upsert_camp_schedule_slot(
        self,
        event_id: UUID,
        day: str,
        time_range: str,
        group_name: str,
        subject: str,
        teacher: str = "",
        room: str = "",
        note: str = "",
        slot_id: str = "",
    ) -> dict[str, Any]:
        """Create or update a camp schedule slot in Postgres config_json."""
        sid = slot_id.strip() or f"slot_{uuid4().hex[:8]}"
        item = {
            "slot_id": sid,
            "day": day.strip(),
            "time_range": time_range.strip(),
            "group_name": group_name.strip(),
            "subject": subject.strip(),
            "teacher": teacher.strip(),
            "room": room.strip(),
            "note": note.strip(),
        }
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                slots = [s for s in (cfg.get("schedule") or []) if s.get("slot_id") != sid]
                slots.append(item)
                cfg["schedule"] = slots
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return item

    async def delete_camp_schedule_slot(self, event_id: UUID, slot_id: str) -> bool:
        """Delete a camp schedule slot from Postgres config_json."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                before = list(cfg.get("schedule") or [])
                after = [s for s in before if s.get("slot_id") != slot_id]
                cfg["schedule"] = after
                await self._save_event_cfg_pg(conn, event_id, cfg)
                return len(after) < len(before)

    async def list_camp_groups(self, event_id: UUID) -> list[dict[str, Any]]:
        """Return study group definitions for a camp event from Postgres config_json."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        return list(cfg.get("study_groups") or [])

    async def save_camp_group(
        self,
        event_id: UUID,
        name: str,
        curator: str = "",
        room: str = "",
        note: str = "",
        group_id: str = "",
    ) -> dict[str, Any]:
        """Create or update a study group definition in Postgres config_json."""
        gid_key = group_id.strip() or f"grp_{uuid4().hex[:8]}"
        item = {
            "group_id": gid_key,
            "name": name.strip(),
            "curator": curator.strip(),
            "room": room.strip(),
            "note": note.strip(),
        }
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                groups = [g for g in (cfg.get("study_groups") or []) if g.get("group_id") != gid_key]
                groups.append(item)
                cfg["study_groups"] = groups
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return item

    async def delete_camp_group(self, event_id: UUID, group_id: str) -> bool:
        """Delete a study group definition by group_id in Postgres config_json."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                before = list(cfg.get("study_groups") or [])
                after = [g for g in before if g.get("group_id") != group_id]
                cfg["study_groups"] = after
                await self._save_event_cfg_pg(conn, event_id, cfg)
                return len(after) < len(before)

    async def resolve_local_id_to_gid(self, event_id: UUID, local_id: str) -> UUID | None:
        """Resolve an event-scoped local_id back to its global subject gid in Postgres."""
        async with self._pool.acquire() as conn:
            return await conn.fetchval(
                "SELECT gid FROM core.id_map WHERE event_id = $1 AND local_id = $2",
                event_id,
                local_id,
            )

    async def user_has_event_access_to_subject(self, user_id: UUID, gid: UUID) -> bool:
        """Return True if user_id has a staff role on any event where gid is registered in Postgres."""
        async with self._pool.acquire() as conn:
            val = await conn.fetchval(
                "SELECT 1 FROM core.event_roles era "
                "JOIN core.id_map m ON m.event_id = era.event_id "
                "WHERE era.user_id = $1 AND m.gid = $2 LIMIT 1",
                user_id,
                gid,
            )
            return val is not None

    async def get_student_dossier(
        self, gid: UUID, pii_cipher: Any = None, include_full: bool = False
    ) -> dict[str, Any] | None:
        """Build brief or full student dossier from Postgres subjects, pii_vault, facts, and camp records."""
        async with self._pool.acquire() as conn:
            subj = await conn.fetchrow(
                "SELECT s.gid, s.grade, s.region, s.status, u.login, p.ciphertext, p.nonce "
                "FROM core.subjects s "
                "LEFT JOIN core.users u ON u.subject_gid = s.gid "
                "LEFT JOIN pii_vault.subject_pii p ON p.gid = s.gid "
                "WHERE s.gid = $1",
                gid,
            )
            if subj is None:
                return None
            pii: dict[str, Any] = {}
            if pii_cipher is not None and subj["ciphertext"] is not None and subj["nonce"] is not None:
                try:
                    pii = dict(pii_cipher.decrypt_pii(bytes(subj["ciphertext"]), bytes(subj["nonce"]), str(gid)))
                except Exception:
                    pii = {}

            parent_rows = await conn.fetch(
                "SELECT u.login, r.relation_type FROM core.subject_relations r "
                "JOIN core.users u ON u.user_id = r.user_id WHERE r.child_gid = $1",
                gid,
            )
            linked_parents = [{"login": pr["login"], "relation_type": pr["relation_type"]} for pr in parent_rows]

            ev_rows = await conn.fetch(
                "SELECT e.event_id, e.title, e.module_id, e.config_json, m.local_id, "
                "a.status AS camp_status, a.questionnaire_json, a.docs_json, a.moderator_comment "
                "FROM core.id_map m "
                "JOIN core.events e ON e.event_id = m.event_id "
                "LEFT JOIN core.camp_applications a ON a.event_id = m.event_id AND a.gid = m.gid "
                "WHERE m.gid = $1 ORDER BY e.created_at DESC",
                gid,
            )
            fact_rows = await conn.fetch(
                "SELECT event_id, field_key, value_json, created_at FROM core.facts "
                "WHERE gid = $1 ORDER BY created_at DESC",
                gid,
            )
            facts_by_ev: dict[UUID, list[dict[str, Any]]] = {}
            for fr in fact_rows:
                val = json.loads(fr["value_json"]) if isinstance(fr["value_json"], str) else fr["value_json"]
                facts_by_ev.setdefault(fr["event_id"], []).append(
                    {"field_key": fr["field_key"], "value": val, "recorded_at": str(fr["created_at"])[:16]}
                )

            events_history: list[dict[str, Any]] = []
            roommate_history: list[dict[str, Any]] = []
            documents: list[dict[str, Any]] = []
            staff_notes: list[dict[str, Any]] = []

            for er in ev_rows:
                cfg = json.loads(er["config_json"]) if isinstance(er["config_json"], str) else dict(er["config_json"] or {})
                info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
                sheet_vals = (cfg.get("sheet_values") or {}).get(er["local_id"], {})
                room = str(sheet_vals.get("room") or "").strip()
                study_group = str(sheet_vals.get("study_group") or "").strip()
                q_json = json.loads(er["questionnaire_json"]) if isinstance(er["questionnaire_json"], str) else dict(er["questionnaire_json"] or {})
                if not pii.get("parent_phone") and q_json.get("parent_phone"):
                    pii["parent_phone"] = str(q_json.get("parent_phone"))
                events_history.append(
                    {
                        "event_id": er["event_id"],
                        "title": er["title"],
                        "module_id": er["module_id"],
                        "event_dates": str(info.get("dates") or "").strip(),
                        "local_id": er["local_id"],
                        "status": er["camp_status"] or "PARTICIPANT",
                        "study_group": study_group,
                        "room": room,
                        "scores": facts_by_ev.get(er["event_id"], []),
                    }
                )
                if include_full:
                    if er["moderator_comment"]:
                        staff_notes.append({"event_title": er["title"], "note": er["moderator_comment"]})
                    if sheet_vals.get("notes"):
                        staff_notes.append({"event_title": er["title"], "note": str(sheet_vals.get("notes"))})
                    d_json = json.loads(er["docs_json"]) if isinstance(er["docs_json"], str) else dict(er["docs_json"] or {})
                    for dk, dv in d_json.items():
                        if isinstance(dv, dict) and dv.get("file_id"):
                            documents.append(
                                {
                                    "event_id": er["event_id"],
                                    "event_title": er["title"],
                                    "doc_key": dk,
                                    "file_id": dv["file_id"],
                                    "filename": dv.get("filename") or dk,
                                }
                            )
                    if room:
                        mate_lids = [
                            lid for lid, cells in (cfg.get("sheet_values") or {}).items()
                            if lid != er["local_id"] and str((cells or {}).get("room") or "").strip() == room
                        ]
                        mate_names: list[str] = []
                        if mate_lids:
                            m_rows = await conn.fetch(
                                "SELECT m.local_id, m.gid, u.login, p.ciphertext, p.nonce "
                                "FROM core.id_map m "
                                "LEFT JOIN core.users u ON u.subject_gid = m.gid "
                                "LEFT JOIN pii_vault.subject_pii p ON p.gid = m.gid "
                                "WHERE m.event_id = $1 AND m.local_id = ANY($2::text[])",
                                er["event_id"],
                                mate_lids,
                            )
                            for mr in m_rows:
                                mn = ""
                                if pii_cipher is not None and mr["ciphertext"] is not None and mr["nonce"] is not None:
                                    try:
                                        mp = pii_cipher.decrypt_pii(bytes(mr["ciphertext"]), bytes(mr["nonce"]), str(mr["gid"]))
                                        mn = str(mp.get("full_name") or "").strip()
                                    except Exception:
                                        mn = ""
                                mate_names.append(mn or str(mr["login"] or mr["local_id"]))
                        roommate_history.append(
                            {
                                "event_id": er["event_id"],
                                "title": er["title"],
                                "event_dates": str(info.get("dates") or "").strip(),
                                "room": room,
                                "roommates": mate_names,
                            }
                        )

        return {
            "gid": subj["gid"],
            "login": subj["login"] or "",
            "grade": subj["grade"],
            "region": subj["region"] or "",
            "status": subj["status"],
            "pii": pii,
            "linked_parents": linked_parents,
            "events_history": events_history,
            "roommate_history": roommate_history if include_full else [],
            "documents": documents if include_full else [],
            "staff_notes": staff_notes if include_full else [],
        }

    async def update_student_pii_card(
        self,
        gid: UUID,
        updates: dict[str, Any],
        grade: int | None = None,
        region: str | None = None,
        pii_cipher: Any = None,
    ) -> bool:
        """Merge updated PII fields into Postgres pii_vault.subject_pii and optionally update grade/region."""
        async with self._pool.acquire() as conn:
            exists = await conn.fetchval("SELECT 1 FROM core.subjects WHERE gid = $1", gid)
            if not exists:
                return False
            if grade is not None or region is not None:
                await conn.execute(
                    "UPDATE core.subjects SET grade = COALESCE($2, grade), region = COALESCE($3, region) WHERE gid = $1",
                    gid,
                    grade,
                    region,
                )
            if pii_cipher is not None:
                row = await conn.fetchrow(
                    "SELECT ciphertext, nonce FROM pii_vault.subject_pii WHERE gid = $1", gid
                )
                merged: dict[str, Any] = {}
                if row is not None and row["ciphertext"] is not None:
                    try:
                        merged = dict(pii_cipher.decrypt_pii(bytes(row["ciphertext"]), bytes(row["nonce"]), str(gid)))
                    except Exception:
                        merged = {}
                for k, v in updates.items():
                    if v is not None:
                        merged[k] = str(v).strip()
                ct, nonce = pii_cipher.encrypt_pii(merged, aad_gid=str(gid))
                fn = str(merged.get("full_name") or "").lower()
                id_hash = pii_cipher.identity_hash(f"{fn}|{grade or ''}|{gid}")
                await conn.execute(
                    "INSERT INTO pii_vault.subject_pii (gid, ciphertext, nonce, key_version, identity_hash) "
                    "VALUES ($1, $2, $3, $4, $5) "
                    "ON CONFLICT (gid) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, nonce = EXCLUDED.nonce, updated_at = NOW()",
                    gid,
                    ct,
                    nonce,
                    pii_cipher.key_version,
                    id_hash,
                )
        return True

    async def update_event_settings(
        self,
        event_id: UUID,
        start_date: str = "",
        end_date: str = "",
        dates_label: str = "",
        metric_key: str = "",
        title: str = "",
    ) -> bool:
        """Update event title, dates, and optional default metric key in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                if title.strip():
                    await conn.execute(
                        "UPDATE core.events SET title = $2 WHERE event_id = $1",
                        event_id,
                        title.strip()[:200],
                    )
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                info = cfg.setdefault("info", {})
                if start_date.strip():
                    info["start_date"] = start_date.strip()
                if end_date.strip():
                    info["end_date"] = end_date.strip()
                if dates_label.strip():
                    info["dates"] = dates_label.strip()
                elif start_date.strip():
                    info["dates"] = f"{start_date.strip()} — {end_date.strip()}" if end_date.strip() and end_date.strip() != start_date.strip() else start_date.strip()
                if metric_key.strip():
                    cfg["default_metric_key"] = metric_key.strip()
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return True

    async def get_work_tasks_and_scores(self, event_id: UUID) -> dict[str, Any]:
        """Return tasks, per-participant task scores, and default metric key for a work event in Postgres."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        return {
            "tasks": list(cfg.get("tasks") or []),
            "scores": dict(cfg.get("task_scores") or {}),
            "metric_key": str(cfg.get("default_metric_key") or "").strip(),
        }

    async def save_work_tasks(self, event_id: UUID, tasks: list[dict[str, Any]], metric_key: str = "") -> None:
        """Persist task definitions and optional metric_key in Postgres event config_json."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                cfg["tasks"] = tasks
                if metric_key.strip():
                    cfg["default_metric_key"] = metric_key.strip()
                await self._save_event_cfg_pg(conn, event_id, cfg)

    async def add_work_task(self, event_id: UUID, label: str = "", max_score: float = 10.0) -> dict[str, Any]:
        """Append a single task column to a work event in Postgres config_json."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                tasks = list(cfg.get("tasks") or [])
                idx = len(tasks) + 1
                lbl = label.strip() or f"З{idx}"
                try:
                    mx = max(0.0, float(max_score))
                except (TypeError, ValueError):
                    mx = 10.0
                task = {"task_id": f"t_{uuid4().hex[:6]}", "label": lbl, "max_score": mx}
                tasks.append(task)
                cfg["tasks"] = tasks
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return task

    async def set_work_task_score(
        self,
        event_id: UUID,
        local_id: str,
        task_id: str,
        score: float | None,
        actor: str,
    ) -> dict[str, Any]:
        """Set a participant's score on a work task in Postgres, recompute sum, and sync to core.facts."""
        now_iso = datetime.now(timezone.utc).isoformat()
        total = 0.0
        metric_key = ""
        gid_val: UUID | None = None
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT module_id, config_json FROM core.events WHERE event_id = $1 FOR UPDATE", event_id
                )
                if row is None:
                    return {"total": 0.0, "metric_key": ""}
                cfg = json.loads(row["config_json"]) if isinstance(row["config_json"], str) else dict(row["config_json"] or {})
                tscores = cfg.setdefault("task_scores", {})
                st = tscores.setdefault(local_id, {})
                if score is None:
                    st.pop(task_id, None)
                else:
                    st[task_id] = round(float(score), 2)
                total = round(sum(float(v) for v in st.values()), 2)
                metric_key = str(cfg.get("default_metric_key") or f"mod.{row['module_id']}.ev_{str(event_id)[:8]}_score")
                cfg["default_metric_key"] = metric_key
                await self._save_event_cfg_pg(conn, event_id, cfg)
                gid_val = await conn.fetchval(
                    "SELECT gid FROM core.id_map WHERE event_id = $1 AND local_id = $2", event_id, local_id
                )
        if gid_val is not None:
            await self.write_fact(
                gid=gid_val,
                event_id=event_id,
                field_key=metric_key,
                value=total,
                idempotency_key=f"work-{event_id}-{local_id}-{total}-{now_iso}",
                created_by=actor,
            )
        return {"total": total, "metric_key": metric_key}

    async def get_camp_timetable(self, event_id: UUID) -> dict[str, Any]:
        """Return template-driven matrix timetable from Postgres config_json."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        tt = cfg.get("timetable") if isinstance(cfg.get("timetable"), dict) else {}
        return {"days": dict(tt.get("days") or {})}

    async def init_camp_timetable_day(
        self,
        event_id: UUID,
        day_key: str,
        day_label: str = "",
        pairs_count: int = 5,
        pair_times: list[str] | None = None,
    ) -> dict[str, Any]:
        """Initialize or reset a camp timetable day from the customizable template in Postgres."""
        dk = day_key.strip() or "День 1"
        day_obj = {
            "label": day_label.strip() or dk,
            "rows": _build_default_timetable_rows(pairs_count=pairs_count, pair_times=pair_times),
        }
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                tt = cfg.setdefault("timetable", {"days": {}})
                tt.setdefault("days", {})[dk] = day_obj
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return day_obj

    async def update_camp_timetable_cell(
        self,
        event_id: UUID,
        day_key: str,
        row_id: str,
        group_name: str,
        subject: str,
        teacher: str = "",
        room: str = "",
        span: int = 1,
    ) -> dict[str, Any]:
        """Update one (row, group) cell with optional colspan in the camp timetable matrix in Postgres."""
        sp = max(1, min(20, int(span or 1)))
        cell = {"subject": subject.strip(), "teacher": teacher.strip(), "room": room.strip(), "span": sp}
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                days = cfg.setdefault("timetable", {"days": {}}).setdefault("days", {})
                day_obj = days.get(day_key)
                if day_obj:
                    for r in day_obj.get("rows") or []:
                        if r.get("row_id") == row_id:
                            r.setdefault("cells", {})[group_name.strip()] = cell
                            break
                    await self._save_event_cfg_pg(conn, event_id, cfg)
        return cell

    async def update_camp_timetable_row(
        self,
        event_id: UUID,
        day_key: str,
        row_id: str = "",
        kind: str = "pair",
        label: str = "",
        time_str: str = "",
        title: str = "",
        delete: bool = False,
        action: str = "",
        insert_at: int | None = None,
    ) -> bool:
        """Add, reorder, update, or delete a row in a camp timetable day in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                days = cfg.setdefault("timetable", {"days": {}}).setdefault("days", {})
                day_obj = days.get(day_key)
                if not day_obj:
                    return False
                rows = day_obj.setdefault("rows", [])
                if delete and row_id:
                    day_obj["rows"] = [r for r in rows if r.get("row_id") != row_id]
                elif action in {"move_up", "move_down"} and row_id:
                    idx = next((i for i, r in enumerate(rows) if r.get("row_id") == row_id), -1)
                    if action == "move_up" and idx > 0:
                        rows[idx - 1], rows[idx] = rows[idx], rows[idx - 1]
                    elif action == "move_down" and 0 <= idx < len(rows) - 1:
                        rows[idx], rows[idx + 1] = rows[idx + 1], rows[idx]
                elif row_id:
                    for r in rows:
                        if r.get("row_id") == row_id:
                            r["label"] = label.strip()
                            r["time"] = time_str.strip()
                            r["title"] = title.strip()
                            break
                else:
                    new_row = {
                        "row_id": f"r_{uuid4().hex[:6]}",
                        "kind": "common" if kind == "common" else "pair",
                        "label": label.strip(),
                        "time": time_str.strip(),
                        "title": title.strip(),
                        "cells": {},
                    }
                    if insert_at is not None and 0 <= int(insert_at) <= len(rows):
                        rows.insert(int(insert_at), new_row)
                    else:
                        rows.append(new_row)
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return True

    async def get_camp_plusnik(self, event_id: UUID) -> dict[str, Any]:
        """Return olympiad plusnik sheets, sheet_groups, and marks from Postgres config_json."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        pl = cfg.get("plusnik") if isinstance(cfg.get("plusnik"), dict) else {}
        return {
            "sheets": list(pl.get("sheets") or []),
            "sheet_groups": _normalize_plusnik_sheet_groups(pl),
            "marks": dict(pl.get("marks") or {}),
        }

    async def create_camp_plusnik_sheet(
        self,
        event_id: UUID,
        title: str,
        problems_count: int = 6,
        group_name: str = "",
        problem_labels: list[str] | None = None,
        date_str: str = "",
        default_max: float = 1.0,
        sheet_group_id: str = "",
    ) -> dict[str, Any]:
        """Create a new problem sheet inside the camp plusnik in Postgres config_json."""
        sid = f"sh_{uuid4().hex[:8]}"
        probs = (
            [str(x).strip() for x in problem_labels if str(x).strip()]
            if problem_labels
            else [str(i) for i in range(1, max(1, min(30, int(problems_count))) + 1)]
        )
        try:
            dmax = max(0.1, float(default_max))
        except (TypeError, ValueError):
            dmax = 1.0
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
                sg_list = _normalize_plusnik_sheet_groups(pl)
                pl["sheet_groups"] = sg_list
                valid_sg = {g["group_id"] for g in sg_list}
                sgid = sheet_group_id.strip() if sheet_group_id.strip() in valid_sg else _default_plusnik_sheet_group_id(pl)
                sheet = {
                    "sheet_id": sid,
                    "title": title.strip() or "Листок",
                    "group_name": group_name.strip(),
                    "sheet_group_id": sgid,
                    "date": date_str.strip() or datetime.now(timezone.utc).strftime("%d.%m.%Y"),
                    "default_max": dmax,
                    "problem_max": {},
                    "problems": probs,
                }
                pl.setdefault("sheets", []).append(sheet)
                pl.setdefault("marks", {})[sid] = {}
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return sheet

    async def add_camp_plusnik_problem(
        self,
        event_id: UUID,
        sheet_id: str,
        label: str = "",
        max_score: float = 1.0,
    ) -> dict[str, Any] | None:
        """Append a new problem column to an existing plusnik sheet in Postgres config_json."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
                target = None
                for sh in pl.get("sheets") or []:
                    if sh.get("sheet_id") == sheet_id:
                        target = sh
                        break
                if target is None:
                    return None
                probs = list(target.get("problems") or [])
                lbl = label.strip() or str(len(probs) + 1)
                while lbl in probs:
                    lbl = f"{lbl}'"
                probs.append(lbl)
                target["problems"] = probs
                pmax = dict(target.get("problem_max") or {})
                try:
                    mx = max(0.1, float(max_score))
                except (TypeError, ValueError):
                    mx = float(target.get("default_max") or 1.0)
                pmax[lbl] = mx
                target["problem_max"] = pmax
                await self._save_event_cfg_pg(conn, event_id, cfg)
                return target

    async def set_camp_plusnik_mark(
        self,
        event_id: UUID,
        sheet_id: str,
        local_id: str,
        problem: str,
        mark: str,
        graded_by: str,
    ) -> dict[str, Any]:
        """Record a plusnik mark (symbol or numeric) in Postgres config_json and sync sheet total to core.facts."""
        now_iso = datetime.now(timezone.utc).isoformat()
        sheet_title = sheet_id
        total = 0.0
        max_total = 0.0
        clean_mark = ""
        val = 0.0
        gid_val: UUID | None = None
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
                target_sh: dict[str, Any] = {}
                for sh in pl.get("sheets") or []:
                    if sh.get("sheet_id") == sheet_id:
                        target_sh = sh
                        sheet_title = str(sh.get("title") or sheet_id)
                        break
                clean_mark, val = _parse_plusnik_mark_value(mark, _sheet_problem_max(target_sh, problem))
                sheet_marks = pl.setdefault("marks", {}).setdefault(sheet_id, {})
                stu_marks = sheet_marks.setdefault(local_id, {})
                if clean_mark:
                    stu_marks[problem] = {"mark": clean_mark, "by": graded_by, "at": now_iso}
                else:
                    stu_marks.pop(problem, None)
                total = round(
                    sum(_parse_plusnik_mark_value(str(v.get("mark", "")), _sheet_problem_max(target_sh, str(pk)))[1] for pk, v in stu_marks.items()),
                    2,
                )
                max_total = round(sum(_sheet_problem_max(target_sh, str(p)) for p in (target_sh.get("problems") or [])), 2)
                await self._save_event_cfg_pg(conn, event_id, cfg)
                gid_val = await conn.fetchval(
                    "SELECT gid FROM core.id_map WHERE event_id = $1 AND local_id = $2",
                    event_id,
                    local_id,
                )
        det_totals = _compute_plusnik_totals_detailed(pl)
        ev_hex = str(event_id).replace("-", "")[:12]
        if gid_val is not None:
            await self.write_fact(
                gid=gid_val,
                event_id=event_id,
                field_key=f"mod.camp_plusnik.{sheet_id}",
                value=total,
                idempotency_key=f"plusnik-{event_id}-{sheet_id}-{local_id}-{total}-{now_iso}",
                created_by=f"staff:{graded_by}",
            )
            ov_tot = det_totals["totals"].get(local_id, 0.0)
            await self.write_fact(
                gid=gid_val,
                event_id=event_id,
                field_key=f"mod.camp_plusnik.{ev_hex}.all",
                value=ov_tot,
                idempotency_key=f"plusnik-all-{ev_hex}-{local_id}-{ov_tot}-{now_iso}",
                created_by=f"staff:{graded_by}",
            )
            for sg_id, sg_val in (det_totals["by_group"].get(local_id) or {}).items():
                await self.write_fact(
                    gid=gid_val,
                    event_id=event_id,
                    field_key=f"mod.camp_plusnik.{ev_hex}.grp.{sg_id}",
                    value=sg_val,
                    idempotency_key=f"plusnik-grp-{ev_hex}-{sg_id}-{local_id}-{sg_val}-{now_iso}",
                    created_by=f"staff:{graded_by}",
                )
        pct = round((total / max_total) * 100) if max_total > 0 else 0
        return {"mark": clean_mark, "value": val, "total": total, "max_total": max_total, "pct": pct, "sheet_title": sheet_title}

    async def toggle_camp_presence_day(
        self,
        event_id: UUID,
        kind: str,
        person_key: str,
        day_iso: str,
        present: bool | None = None,
        event_type: str = "",
        meal_pos: str = "",
    ) -> dict[str, Any]:
        """Toggle or explicitly set a person's presence (with optional meal position) on a camp day in Postgres."""
        k_norm = "student" if kind == "student" else "staff"
        d_clean = day_iso.strip()[:10]
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                hc = dict(cfg.get("headcount") or {})
                ov = dict(hc.get("daily_overrides") or {})
                bucket = dict(ov.get(k_norm) or {})
                person_days = dict(bucket.get(person_key) or {})
                if event_type in {"depart", "arrive"}:
                    pos = meal_pos if meal_pos in MEAL_POS_LABELS else "before_breakfast"
                    person_days[d_clean] = {"present": event_type == "arrive", "event": event_type, "meal_pos": pos}
                    new_val = event_type == "arrive"
                else:
                    if present is None:
                        cur_entry = person_days.get(d_clean, True)
                        _, _, _, cur_p, _ = _meals_from_override(cur_entry)
                        new_val = not cur_p
                    else:
                        new_val = bool(present)
                    person_days[d_clean] = new_val
                bucket[person_key] = person_days
                ov[k_norm] = bucket
                hc["daily_overrides"] = ov
                cfg["headcount"] = hc
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return {"day": d_clean, "present": new_val}

    async def record_camp_presence_event(
        self,
        event_id: UUID,
        kind: str,
        person_key: str,
        event_type: str,
        day_iso: str,
        meal_pos: str = "before_breakfast",
        reason: str = "",
        return_date: str = "",
        return_meal_pos: str = "before_breakfast",
        actor: str = "",
    ) -> dict[str, Any]:
        """Log a departure/arrival event and cascade daily overrides forward in Postgres."""
        k_norm = "student" if kind == "student" else "staff"
        ev_t = "depart" if event_type == "depart" else "arrive"
        pos = meal_pos if meal_pos in MEAL_POS_LABELS else "before_breakfast"
        ret_pos = return_meal_pos if return_meal_pos in MEAL_POS_LABELS else "before_breakfast"
        d_start = _parse_iso_date(day_iso)
        if d_start is None:
            d_start = datetime.now(timezone.utc).date()
        d_ret = _parse_iso_date(return_date) if return_date else None
        now_iso = datetime.now(timezone.utc).isoformat()
        log_entry = {
            "id": f"pe_{uuid4().hex[:8]}",
            "kind": k_norm,
            "person_key": person_key,
            "event_type": ev_t,
            "date": d_start.isoformat(),
            "meal_pos": pos,
            "reason": reason.strip(),
            "return_date": d_ret.isoformat() if d_ret else "",
            "return_meal_pos": ret_pos if d_ret else "",
            "actor": actor.strip(),
            "created_at": now_iso,
        }
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                hc = dict(cfg.get("headcount") or {})
                info_cfg = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
                camp_end = _parse_iso_date(hc.get("end_date")) or _parse_iso_date(info_cfg.get("end_date")) or (d_start + timedelta(days=14))
                if camp_end < d_start:
                    camp_end = d_start
                ov = dict(hc.get("daily_overrides") or {})
                bucket = dict(ov.get(k_norm) or {})
                person_days = dict(bucket.get(person_key) or {})
                person_days[d_start.isoformat()] = {"present": ev_t == "arrive", "event": ev_t, "meal_pos": pos}
                cur = d_start + timedelta(days=1)
                while cur <= camp_end:
                    if ev_t == "depart":
                        if d_ret and cur == d_ret:
                            person_days[cur.isoformat()] = {"present": True, "event": "arrive", "meal_pos": ret_pos}
                        elif d_ret and cur > d_ret:
                            person_days[cur.isoformat()] = True
                        else:
                            person_days[cur.isoformat()] = False
                    else:
                        person_days[cur.isoformat()] = True
                    cur += timedelta(days=1)
                bucket[person_key] = person_days
                ov[k_norm] = bucket
                hc["daily_overrides"] = ov
                logs = list(hc.get("presence_log") or [])
                logs.append(log_entry)
                hc["presence_log"] = logs[-200:]
                cfg["headcount"] = hc
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return log_entry

    async def save_camp_plusnik_sheet_group(
        self,
        event_id: UUID,
        name: str = "",
        group_id: str = "",
        is_default: bool = False,
        delete: bool = False,
    ) -> list[dict[str, Any]]:
        """Create, rename, set default, or delete a configurable plusnik sheet group in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
                groups = _normalize_plusnik_sheet_groups(pl)
                if delete and group_id and len(groups) > 1:
                    groups = [g for g in groups if g["group_id"] != group_id]
                    if not any(g["is_default"] for g in groups):
                        groups[0]["is_default"] = True
                    fallback_id = groups[0]["group_id"]
                    for sh in pl.get("sheets") or []:
                        if sh.get("sheet_group_id") == group_id:
                            sh["sheet_group_id"] = fallback_id
                elif group_id:
                    for g in groups:
                        if g["group_id"] == group_id:
                            if name.strip():
                                g["name"] = name.strip()
                            if is_default:
                                for gg in groups:
                                    gg["is_default"] = gg["group_id"] == group_id
                            break
                elif name.strip():
                    new_id = f"sg_{uuid4().hex[:6]}"
                    if is_default:
                        for gg in groups:
                            gg["is_default"] = False
                    groups.append({"group_id": new_id, "name": name.strip(), "is_default": bool(is_default)})
                pl["sheet_groups"] = groups
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return groups

    async def update_camp_plusnik_sheet(
        self,
        event_id: UUID,
        sheet_id: str,
        title: str | None = None,
        sheet_group_id: str | None = None,
        study_group: str | None = None,
        date_str: str | None = None,
        default_max: float | None = None,
    ) -> dict[str, Any] | None:
        """Edit an existing plusnik sheet's title, sheet group, study group, date, or default max in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
                target = None
                for sh in pl.get("sheets") or []:
                    if sh.get("sheet_id") == sheet_id:
                        target = sh
                        break
                if target is None:
                    return None
                if title is not None and title.strip():
                    target["title"] = title.strip()
                if sheet_group_id is not None and sheet_group_id.strip():
                    target["sheet_group_id"] = sheet_group_id.strip()
                if study_group is not None:
                    target["group_name"] = study_group.strip()
                if date_str is not None and date_str.strip():
                    target["date"] = date_str.strip()
                if default_max is not None:
                    try:
                        target["default_max"] = max(0.1, float(default_max))
                    except (TypeError, ValueError):
                        pass
                await self._save_event_cfg_pg(conn, event_id, cfg)
                return dict(target)

    async def update_camp_plusnik_problem(
        self,
        event_id: UUID,
        sheet_id: str,
        problem_id: str,
        new_label: str = "",
        max_score: float | None = None,
    ) -> dict[str, Any] | None:
        """Rename a problem column or update its max score inside a plusnik sheet in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
                target = None
                for sh in pl.get("sheets") or []:
                    if sh.get("sheet_id") == sheet_id:
                        target = sh
                        break
                if target is None:
                    return None
                probs = list(target.get("problems") or [])
                if problem_id not in probs:
                    return None
                pmax = dict(target.get("problem_max") or {})
                lbl_clean = new_label.strip() or problem_id
                if lbl_clean != problem_id and lbl_clean not in probs:
                    idx = probs.index(problem_id)
                    probs[idx] = lbl_clean
                    target["problems"] = probs
                    if problem_id in pmax:
                        pmax[lbl_clean] = pmax.pop(problem_id)
                    smarks = pl.setdefault("marks", {}).setdefault(sheet_id, {})
                    for lid, stu_m in smarks.items():
                        if isinstance(stu_m, dict) and problem_id in stu_m:
                            stu_m[lbl_clean] = stu_m.pop(problem_id)
                else:
                    lbl_clean = problem_id
                if max_score is not None:
                    try:
                        pmax[lbl_clean] = max(0.1, float(max_score))
                    except (TypeError, ValueError):
                        pass
                target["problem_max"] = pmax
                await self._save_event_cfg_pg(conn, event_id, cfg)
                return dict(target)

    async def bulk_assign_camp_group(
        self,
        event_id: UUID,
        local_ids: list[str],
        group_name: str,
    ) -> int:
        """Assign multiple camp participants to a study group and record group_history in Postgres."""
        grp = group_name.strip()
        cnt = 0
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                vals = cfg.setdefault("sheet_values", {})
                hist = cfg.setdefault("group_history", {})
                for lid in local_ids:
                    lid_s = str(lid).strip()
                    if not lid_s:
                        continue
                    row = vals.setdefault(lid_s, {})
                    prev = str(row.get("study_group") or "").strip()
                    hlist = list(hist.get(lid_s) or [])
                    if prev and prev not in hlist:
                        hlist.append(prev)
                    if grp and grp not in hlist:
                        hlist.append(grp)
                    hist[lid_s] = hlist
                    row["study_group"] = grp
                    cnt += 1
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return cnt

    async def get_camp_group_history(self, event_id: UUID) -> dict[str, list[str]]:
        """Return mapping local_id -> list of study groups the participant ever belonged to in Postgres."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        raw = cfg.get("group_history") if isinstance(cfg.get("group_history"), dict) else {}
        return {str(k): list(v or []) for k, v in raw.items()}

    async def get_metric_scores_by_gid(self, field_key: str) -> dict[UUID, float]:
        """Return latest numeric score per subject gid for any metric/rating/plusnik field_key in Postgres."""
        fk = field_key.strip()
        if not fk:
            return {}
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT DISTINCT ON (gid) gid, value_json FROM core.facts "
                "WHERE field_key = $1 AND jsonb_typeof(value_json) = 'number' "
                "ORDER BY gid, created_at DESC",
                fk,
            )
        out: dict[UUID, float] = {}
        for r in rows:
            val = json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"]
            if isinstance(val, (int, float)):
                out[r["gid"]] = float(val)
        return out

    async def toggle_camp_doc_original(
        self, event_id: UUID, local_id: str, doc_key: str, received: bool
    ) -> dict[str, Any]:
        """Mark or unmark physical original document receipt for a camp participant in Postgres."""
        now_iso = datetime.now(timezone.utc).isoformat()
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                orig = cfg.setdefault("doc_originals", {})
                stu = orig.setdefault(local_id, {})
                stu[doc_key] = {"received": bool(received), "at": now_iso}
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return {"local_id": local_id, "doc_key": doc_key, "received": bool(received)}

    async def get_camp_doc_originals(self, event_id: UUID) -> dict[str, dict[str, Any]]:
        """Return mapping local_id -> {doc_key: {received, at}} in Postgres."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        raw = cfg.get("doc_originals") if isinstance(cfg.get("doc_originals"), dict) else {}
        return dict(raw)

    async def list_camp_surveys(self, event_id: UUID) -> list[dict[str, Any]]:
        """List additional camp surveys/forms from Postgres config_json."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        return list(cfg.get("surveys") or [])

    async def create_camp_survey(
        self, event_id: UUID, title: str, audience: str = "all"
    ) -> dict[str, Any]:
        """Create an additional camp survey/questionnaire in Postgres config_json."""
        s_obj = {
            "survey_id": f"srv_{uuid4().hex[:8]}",
            "title": title.strip() or "Дополнительный опрос",
            "audience": audience.strip() or "all",
            "questions": [],
            "sent_at": "",
            "responses": {},
        }
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                cfg.setdefault("surveys", []).append(s_obj)
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return s_obj

    async def update_camp_survey_questions(
        self, event_id: UUID, survey_id: str, questions: list[dict[str, Any]]
    ) -> dict[str, Any] | None:
        """Replace questions list in an additional camp survey in Postgres config_json."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                for s in cfg.get("surveys") or []:
                    if s.get("survey_id") == survey_id:
                        s["questions"] = questions
                        await self._save_event_cfg_pg(conn, event_id, cfg)
                        return dict(s)
        return None

    async def send_camp_survey(self, event_id: UUID, survey_id: str) -> int:
        """Publish an additional camp survey to target participants and mark sent_at in Postgres."""
        now_iso = datetime.now(timezone.utc).isoformat()
        apps = await self.list_camp_applications(event_id)
        sheet = await self.get_camp_sheet(event_id)
        grp_by_lid = {r["local_id"]: str((r.get("cells") or {}).get("study_group") or "") for r in sheet["rows"]}
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                target = None
                for s in cfg.get("surveys") or []:
                    if s.get("survey_id") == survey_id:
                        target = s
                        break
                if target is None:
                    return 0
                aud = str(target.get("audience") or "all")
                cnt = 0
                for a in apps:
                    lid = str(a["local_id"])
                    if aud == "confirmed" and a.get("status") not in {"CONFIRMED", "CHECKED_IN"}:
                        continue
                    if aud.startswith("group:") and grp_by_lid.get(lid, "") != aud[6:]:
                        continue
                    cnt += 1
                target["sent_at"] = now_iso
                target["sent_count"] = cnt
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return cnt

    async def submit_camp_survey_response(
        self, event_id: UUID, survey_id: str, local_id: str, answers: dict[str, Any]
    ) -> bool:
        """Save a participant's response to an additional camp survey in Postgres."""
        now_iso = datetime.now(timezone.utc).isoformat()
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                for s in cfg.get("surveys") or []:
                    if s.get("survey_id") == survey_id:
                        s.setdefault("responses", {})[local_id] = {"answers": answers, "at": now_iso}
                        await self._save_event_cfg_pg(conn, event_id, cfg)
                        return True
        return False

    async def list_camp_social_entries(
        self, event_id: UUID, local_id: str | None = None
    ) -> list[dict[str, Any]]:
        """List camp social rating and remarks entries from Postgres config_json."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        entries = list(cfg.get("social_entries") or [])
        if local_id:
            entries = [e for e in entries if str(e.get("local_id") or "") == str(local_id)]
        entries.sort(key=lambda e: str(e.get("created_at") or ""), reverse=True)
        return entries

    async def add_camp_social_entry(
        self,
        event_id: UUID,
        local_id: str,
        kind: str,
        delta: int,
        reason: str,
        author_id: str,
        author_login: str,
    ) -> dict[str, Any]:
        """Append a new social rating or remark entry in Postgres config_json."""
        entry = {
            "entry_id": f"soc_{uuid4().hex[:10]}",
            "local_id": str(local_id).strip(),
            "kind": str(kind or "REMARK").strip().upper(),
            "delta": int(delta),
            "reason": str(reason or "").strip(),
            "author_id": str(author_id or ""),
            "author_login": str(author_login or ""),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "cancelled_at": "",
            "cancelled_by": "",
        }
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                cfg.setdefault("social_entries", []).append(entry)
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return entry

    async def cancel_camp_social_entry(
        self, event_id: UUID, entry_id: str, actor_login: str, restore: bool = False
    ) -> bool:
        """Soft-cancel or restore a social rating entry in Postgres config_json."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                for e in cfg.get("social_entries") or []:
                    if e.get("entry_id") == entry_id:
                        if restore:
                            e["cancelled_at"] = ""
                            e["cancelled_by"] = ""
                        else:
                            e["cancelled_at"] = datetime.now(timezone.utc).isoformat()
                            e["cancelled_by"] = str(actor_login or "")
                        await self._save_event_cfg_pg(conn, event_id, cfg)
                        return True
        return False

    async def update_camp_social_delta(
        self, event_id: UUID, entry_id: str, delta: int
    ) -> bool:
        """Update numeric delta on an existing social rating/remark entry in Postgres."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                for e in cfg.get("social_entries") or []:
                    if e.get("entry_id") == entry_id:
                        e["delta"] = int(delta)
                        if int(delta) < 0:
                            e["kind"] = "PENALTY"
                        elif int(delta) > 0:
                            e["kind"] = "BONUS"
                        await self._save_event_cfg_pg(conn, event_id, cfg)
                        return True
        return False

    async def list_delivery_tickets(self, limit: int = 30) -> list[dict[str, Any]]:
        """List recent notification delivery tickets from Postgres."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT ticket_id, gid, event_id, template_id, flat_vars, status, attempts, next_retry_at, created_at "
                "FROM core.delivery_tickets ORDER BY created_at DESC LIMIT $1",
                int(limit),
            )
        out: list[dict[str, Any]] = []
        for r in rows:
            fv = json.loads(r["flat_vars"]) if isinstance(r["flat_vars"], str) else (r["flat_vars"] or {})
            out.append({
                "ticket_id": r["ticket_id"],
                "gid": r["gid"],
                "event_id": r["event_id"],
                "template_id": r["template_id"],
                "status": r["status"],
                "attempts": int(r["attempts"] or 0),
                "channel_used": str(fv.get("_channel_used") or ""),
                "last_error": str(fv.get("_last_error") or ""),
                "created_at": r["created_at"].isoformat() if r["created_at"] else "",
            })
        return out

    async def list_event_delivery_tickets(
        self, event_id: UUID, pii_cipher: Any = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        """List delivery tickets (mailings log) for an event in Postgres."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT t.ticket_id, t.gid, t.template_id, t.flat_vars, t.status, t.attempts, "
                "t.created_at, t.consumed_at, u.login, p.ciphertext, p.nonce "
                "FROM core.delivery_tickets t "
                "LEFT JOIN core.users u ON u.subject_gid = t.gid "
                "LEFT JOIN pii_vault.subject_pii p ON p.gid = t.gid "
                "WHERE t.event_id = $1 "
                "ORDER BY t.created_at DESC LIMIT $2",
                event_id,
                int(limit),
            )
        out: list[dict[str, Any]] = []
        for r in rows:
            fv = json.loads(r["flat_vars"]) if isinstance(r["flat_vars"], str) else (dict(r["flat_vars"]) if isinstance(r["flat_vars"], dict) else {})
            name = ""
            if pii_cipher is not None and r["ciphertext"] is not None and r["nonce"] is not None:
                try:
                    pd = pii_cipher.decrypt_pii(bytes(r["ciphertext"]), bytes(r["nonce"]), str(r["gid"]))
                    name = str(pd.get("full_name") or "").strip()
                except Exception:
                    pass
            login = str(r["login"] or "").strip()
            label = f"{name} ({login})" if (name and login) else (name or login or str(r["gid"])[:8])
            out.append(
                {
                    "ticket_id": r["ticket_id"],
                    "gid": r["gid"],
                    "recipient_name": label,
                    "template_id": r["template_id"],
                    "status": str(r["status"]),
                    "attempts": int(r["attempts"] or 0),
                    "channel_used": str(fv.get("_channel_used") or ""),
                    "last_error": str(fv.get("_last_error") or ""),
                    "flat_vars": fv,
                    "created_at": r["created_at"],
                }
            )
        return out

    async def cancel_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool:
        """Cancel a PENDING/RETRY delivery ticket in Postgres."""
        async with self._pool.acquire() as conn:
            res = await conn.execute(
                "UPDATE core.delivery_tickets SET status = 'CANCELLED' "
                "WHERE ticket_id = $1 AND event_id = $2 AND status IN ('PENDING', 'RETRY')",
                ticket_id,
                event_id,
            )
            return res.endswith("1")

    async def retry_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool:
        """Reset a delivery ticket back to PENDING for re-delivery in Postgres."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT flat_vars FROM core.delivery_tickets WHERE ticket_id = $1 AND event_id = $2",
                ticket_id,
                event_id,
            )
            if not row:
                return False
            fv = json.loads(row["flat_vars"]) if isinstance(row["flat_vars"], str) else (dict(row["flat_vars"]) if isinstance(row["flat_vars"], dict) else {})
            fv.pop("_last_error", None)
            await conn.execute(
                "UPDATE core.delivery_tickets SET status = 'PENDING', next_retry_at = NOW(), flat_vars = $1::jsonb "
                "WHERE ticket_id = $2 AND event_id = $3",
                json.dumps(fv, ensure_ascii=False),
                ticket_id,
                event_id,
            )
            return True

    async def enqueue_camp_custom_mailing(
        self, event_id: UUID, title: str, body: str, audience: str, portal_url: str
    ) -> int:
        """Enqueue custom camp_announcement delivery tickets for matching participants in Postgres."""
        apps = await self.list_camp_applications(event_id, pii_cipher=None)
        ev_title = ""
        async with self._pool.acquire() as conn:
            ev_title = str(await conn.fetchval("SELECT title FROM core.events WHERE event_id = $1", event_id) or "Сборы")
        aud = (audience or "all").strip().lower()
        stamp = secrets.token_hex(4)
        cnt = 0
        for a in apps:
            st = str(a.get("status") or "")
            if aud == "confirmed" and st not in {"CONFIRMED", "CHECKED_IN", "DEPARTED"}:
                continue
            if aud == "selected" and st != "SELECTED":
                continue
            if aud == "invited" and st not in {"INVITED", "REMINDED"}:
                continue
            if aud == "active" and st == "DECLINED":
                continue
            gid = a.get("gid") or await self.resolve_local_id_to_gid(event_id, a["local_id"])
            if not gid:
                continue
            await self.enqueue_delivery_ticket(
                gid=gid,
                event_id=event_id,
                template_id="camp_announcement",
                flat_vars={"event_title": ev_title, "title": title.strip(), "body": body.strip(), "portal_url": portal_url},
                idempotency_key=f"camp_custom:{event_id}:{stamp}:{gid}",
            )
            cnt += 1
        return cnt

    async def get_delivery_ticket_stats(self) -> dict[str, int]:
        """Return counts of delivery tickets grouped by status in Postgres."""
        stats = {"PENDING": 0, "RETRY": 0, "SENT": 0, "DEAD_LETTER": 0, "CANCELLED": 0}
        async with self._pool.acquire() as conn:
            rows = await conn.fetch("SELECT status, COUNT(*) AS cnt FROM core.delivery_tickets GROUP BY status")
        for r in rows:
            st = str(r["status"])
            if st in stats:
                stats[st] = int(r["cnt"])
        return stats

    async def fetch_due_delivery_tickets(self, limit: int = 20) -> list[dict[str, Any]]:
        """Fetch due PENDING/RETRY delivery tickets from Postgres."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT ticket_id, gid, event_id, template_id, flat_vars, status, attempts "
                "FROM core.delivery_tickets "
                "WHERE status IN ('PENDING', 'RETRY') AND next_retry_at <= NOW() "
                "ORDER BY created_at ASC LIMIT $1",
                int(limit),
            )
        out: list[dict[str, Any]] = []
        for r in rows:
            fv = json.loads(r["flat_vars"]) if isinstance(r["flat_vars"], str) else (r["flat_vars"] or {})
            out.append({
                "ticket_id": r["ticket_id"],
                "gid": r["gid"],
                "event_id": r["event_id"],
                "template_id": r["template_id"],
                "flat_vars": fv,
                "status": r["status"],
                "attempts": int(r["attempts"] or 0),
            })
        return out

    async def update_delivery_ticket_status(
        self,
        ticket_id: UUID,
        status: str,
        channel_used: str | None = None,
        error: str | None = None,
        backoff_sec: int = 0,
    ) -> None:
        """Update delivery ticket status and diagnostic metadata in Postgres."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow("SELECT flat_vars, attempts FROM core.delivery_tickets WHERE ticket_id = $1", ticket_id)
            if not row:
                return
            fv = json.loads(row["flat_vars"]) if isinstance(row["flat_vars"], str) else dict(row["flat_vars"] or {})
            if channel_used:
                fv["_channel_used"] = channel_used
            if error:
                fv["_last_error"] = str(error)[:300]
            elif status == "SENT":
                fv.pop("_last_error", None)
            new_attempts = int(row["attempts"] or 0) + 1
            next_at = datetime.now(timezone.utc) + timedelta(seconds=max(0, int(backoff_sec)))
            consumed_at = datetime.now(timezone.utc) if status == "SENT" else None
            await conn.execute(
                "UPDATE core.delivery_tickets SET status = $2, attempts = $3, flat_vars = $4::jsonb, "
                "next_retry_at = $5, consumed_at = COALESCE($6, consumed_at) WHERE ticket_id = $1",
                ticket_id,
                status,
                new_attempts,
                json.dumps(fv, ensure_ascii=False),
                next_at,
                consumed_at,
            )

    async def get_subject_contacts(self, gid: UUID, pii_cipher: Any) -> dict[str, str]:
        """Decrypt subject PII card from Postgres and return channel contact map."""
        pii = await self.get_subject_profile_fields(gid, pii_cipher=pii_cipher)
        out: dict[str, str] = {}
        if pii.get("email"):
            out["EMAIL"] = str(pii["email"]).strip()
        if pii.get("telegram_chat_id"):
            out["TG"] = str(pii["telegram_chat_id"]).strip()
        if pii.get("vk_user_id"):
            out["VK"] = str(pii["vk_user_id"]).strip()
        if pii.get("max_user_id"):
            out["MAX"] = str(pii["max_user_id"]).strip()
        return out

    async def find_subject_by_messenger_id(
        self, channel: str, external_chat_id: str, pii_cipher: Any
    ) -> dict[str, Any] | None:
        """Scan active subjects in Postgres to locate one bound to a Telegram chat_id or VK user_id."""
        field = "telegram_chat_id" if channel.upper() == "TG" else "vk_user_id"
        target = str(external_chat_id).strip()
        if not target or pii_cipher is None:
            return None
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT s.gid, s.grade, s.region, p.ciphertext, p.nonce "
                "FROM core.subjects s JOIN pii_vault.subject_pii p ON p.gid = s.gid"
            )
        for r in rows:
            try:
                pii = pii_cipher.decrypt_pii(bytes(r["ciphertext"]), bytes(r["nonce"]), str(r["gid"]))
            except Exception:
                continue
            if str(pii.get(field) or "").strip() == target:
                return {"gid": r["gid"], "grade": r["grade"], "region": r["region"], "pii": pii}
        return None

    async def get_camp_permissions(self, event_id: UUID) -> dict[str, dict[str, str]]:
        """Return camp section-by-role permissions matrix from Postgres config_json."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        return _normalize_camp_permissions(cfg.get("permissions"))

    async def update_camp_permissions(
        self, event_id: UUID, perms: dict[str, dict[str, str]]
    ) -> dict[str, dict[str, str]]:
        """Save updated camp section-by-role permissions matrix in Postgres config_json."""
        norm = _normalize_camp_permissions(perms)
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                cfg["permissions"] = norm
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return norm

    async def get_camp_base_token(self, event_id: UUID) -> str:
        """Return active anonymous base-view share token for camp meals & housing in Postgres."""
        async with self._pool.acquire() as conn:
            cfg = await self._get_event_cfg_pg(conn, event_id)
        return str(cfg.get("base_share_token") or "")

    async def rotate_camp_base_token(self, event_id: UUID, disable: bool = False) -> str:
        """Generate a new (or disable) anonymous base-view share token in Postgres."""
        tok = "" if disable else secrets.token_urlsafe(18)
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                cfg = await self._get_event_cfg_pg(conn, event_id, for_update=True)
                cfg["base_share_token"] = tok
                await self._save_event_cfg_pg(conn, event_id, cfg)
        return tok

    async def resolve_camp_by_base_token(self, token: str) -> dict[str, Any] | None:
        """Resolve camp event metadata by anonymous base_share_token in Postgres."""
        t = token.strip()
        if not t:
            return None
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT event_id, title, config_json FROM core.events "
                "WHERE config_json->>'base_share_token' = $1 LIMIT 1",
                t,
            )
            if not row:
                return None
            cfg = json.loads(row["config_json"]) if isinstance(row["config_json"], str) else dict(row["config_json"] or {})
            return {"event_id": row["event_id"], "title": row["title"], "season": str(cfg.get("season") or "")}

    async def search_staff_candidates(self, query: str = "") -> list[dict[str, Any]]:
        """Search users eligible for camp staff roles, strictly excluding users whose sole role is STUDENT."""
        all_u = await self.list_users_admin()
        q = _norm_search(query)
        out: list[dict[str, Any]] = []
        for u in all_u:
            roles = set(u.get("global_roles") or [])
            if not roles:
                roles = {str(u.get("role") or "STUDENT").upper()}
            # Exclude users whose ONLY role is STUDENT
            if roles == {"STUDENT"}:
                continue
            login = str(u.get("login") or "")
            if q and q not in _norm_search(f"{login} {u.get('display_name') or ''}") and not any(q in _norm_search(r) for r in roles):
                continue
            out.append(u)
        return out[:30]

    async def get_camp_sheet(self, event_id: UUID, pii_cipher: Any = None) -> dict[str, Any]:
        """Return camp spreadsheet columns, plusnik sheet-group totals, and participant rows."""
        apps = await self.list_camp_applications(event_id, pii_cipher=pii_cipher)
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
        cfg = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
        cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
        vals = cfg.get("sheet_values") if isinstance(cfg.get("sheet_values"), dict) else {}
        det_pl = _compute_plusnik_totals_detailed(cfg.get("plusnik"))
        pl_totals = det_pl["totals"]
        pl_by_grp = det_pl["by_group"]
        lid_to_gid: dict[str, UUID] = {}
        for a in apps:
            agid = a.get("gid") or await self.resolve_local_id_to_gid(event_id, a["local_id"])
            if agid:
                lid_to_gid[str(a["local_id"])] = agid
        linked_vals: dict[str, dict[UUID, Any]] = {}
        linked_keys = [c["source_metric_key"] for c in cols if c.get("source_metric_key")]
        if linked_keys:
            app_gids = list(lid_to_gid.values())
            for mk in set(linked_keys):
                if mk.startswith("camp_plusnik_group:"):
                    parts_mk = mk.split(":")
                    if len(parts_mk) == 3:
                        try:
                            src_eid = UUID(parts_mk[1])
                            src_sg = parts_mk[2]
                            src_sheet = await self.get_camp_sheet(src_eid, pii_cipher=None) if src_eid != event_id else None
                            if src_sheet:
                                linked_vals[mk] = {
                                    r["gid"]: r["plusnik_by_group"].get(src_sg, 0)
                                    for r in src_sheet["rows"]
                                    if r.get("gid")
                                }
                        except Exception:
                            pass
                elif app_gids:
                    linked_vals[mk] = await self.get_metric_scores_by_gid(mk)
        rows_out: list[dict[str, Any]] = []
        for a in apps:
            lid = str(a["local_id"])
            row_cells = vals.get(lid) if isinstance(vals.get(lid), dict) else {}
            resolved_cells: dict[str, Any] = {}
            for c in cols:
                mk = str(c.get("source_metric_key") or "").strip()
                if mk:
                    v = (linked_vals.get(mk) or {}).get(lid_to_gid.get(lid))
                    resolved_cells[c["key"]] = ("" if v is None else f"{v:g}" if isinstance(v, (int, float)) else str(v))
                else:
                    resolved_cells[c["key"]] = row_cells.get(c["key"], "")
            rows_out.append(
                {
                    "local_id": lid,
                    "gid": lid_to_gid.get(lid),
                    "full_name": a.get("full_name") or a.get("display_label") or "",
                    "login": a.get("login") or "",
                    "grade": a.get("grade"),
                    "region": a.get("region") or "",
                    "status": a.get("status") or "",
                    "plusnik_total": pl_totals.get(lid, 0.0),
                    "plusnik_by_group": pl_by_grp.get(lid, {}),
                    "cells": resolved_cells,
                }
            )
        return {"columns": cols, "plusnik_groups": det_pl["sheet_groups"], "rows": rows_out}

    async def add_camp_sheet_column(
        self,
        event_id: UUID,
        col_key: str,
        label: str,
        col_type: str,
        visible_to_student: bool,
        source_metric_key: str = "",
    ) -> dict[str, Any] | None:
        """Add a custom column to the camp spreadsheet schema."""
        ctype = col_type if col_type in {"text", "number"} else "text"
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow("SELECT title, config_json FROM core.events WHERE event_id = $1", event_id)
            if row is None:
                return None
            raw = row["config_json"]
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
            existing_keys = {c["key"] for c in cols}
            key = col_key
            idx = 2
            while key in existing_keys:
                key = f"{col_key}_{idx}"
                idx += 1
            col = {"key": key, "label": label.strip(), "type": ctype, "visible_to_student": bool(visible_to_student), "source_metric_key": str(source_metric_key or "").strip()}
            cols.append(col)
            cfg["sheet_columns"] = cols
            await conn.execute(
                "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                json.dumps(cfg, ensure_ascii=False),
                event_id,
            )
        return col

    async def remove_camp_sheet_column(self, event_id: UUID, col_key: str) -> bool:
        """Remove a custom column from the camp spreadsheet schema."""
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
            if raw is None:
                return False
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
            new_cols = [c for c in cols if c["key"] != col_key]
            if len(new_cols) == len(cols):
                return False
            cfg["sheet_columns"] = new_cols
            await conn.execute(
                "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                json.dumps(cfg, ensure_ascii=False),
                event_id,
            )
            return True

    async def set_camp_sheet_cell(
        self, event_id: UUID, local_id: str, col_key: str, raw_value: str
    ) -> dict[str, Any] | None:
        """Set a cell in the camp spreadsheet and sync numeric columns to core.facts."""
        async with self._pool.acquire() as conn:
            ev = await conn.fetchrow("SELECT title, config_json FROM core.events WHERE event_id = $1", event_id)
            if ev is None:
                return None
            gid = await conn.fetchval(
                "SELECT gid FROM core.id_map WHERE event_id = $1 AND local_id = $2",
                event_id,
                local_id,
            )
            if gid is None:
                return None
            raw = ev["config_json"]
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
            col = next((c for c in cols if c["key"] == col_key), None)
            if col is None:
                return None
            vals = dict(cfg.get("sheet_values") or {})
            row_cells = dict(vals.get(local_id) or {})
            val_str = str(raw_value or "").strip()
            stored: Any = val_str
            if col["type"] == "number":
                num = _parse_optional_number(val_str)
                stored = num if num is not None else ""
                if num is not None:
                    fkey = _sheet_fact_key(event_id, col_key)
                    desc = f"{ev['title']}: {col['label']}"
                    vis = "public_to_modules" if col.get("visible_to_student") else "private_to_owner"
                    await conn.execute(
                        "INSERT INTO core.field_registry (field_key, namespace, owner_module, data_type, visibility, description) "
                        "VALUES ($1, 'mod.camp_sheet', 'camp', 'decimal', $2::core.field_visibility, $3) "
                        "ON CONFLICT (field_key) DO UPDATE SET description = EXCLUDED.description, visibility = EXCLUDED.visibility",
                        fkey,
                        vis,
                        desc,
                    )
                    grade = await conn.fetchval("SELECT grade FROM core.subjects WHERE gid = $1", gid)
                    idem = f"sheet-{event_id}-{gid}-{fkey}-{secrets.token_hex(6)}"
                    await conn.execute(
                        "INSERT INTO core.facts (gid, event_id, field_key, value_json, grade_at_event, idempotency_key, created_by) "
                        "VALUES ($1, $2, $3, $4::jsonb, $5, $6, 'user:camp_sheet') ON CONFLICT (idempotency_key) DO NOTHING",
                        gid,
                        event_id,
                        fkey,
                        json.dumps(num),
                        grade,
                        idem,
                    )
            if col_key == "study_group":
                hist = dict(cfg.get("group_history") or {})
                hlist = list(hist.get(local_id) or [])
                prev_g = str(row_cells.get("study_group") or "").strip()
                if prev_g and prev_g not in hlist:
                    hlist.append(prev_g)
                if str(stored).strip() and str(stored).strip() not in hlist:
                    hlist.append(str(stored).strip())
                hist[local_id] = hlist
                cfg["group_history"] = hist
            row_cells[col_key] = stored
            vals[local_id] = row_cells
            cfg["sheet_values"] = vals
            await conn.execute(
                "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                json.dumps(cfg, ensure_ascii=False),
                event_id,
            )
        return {"local_id": local_id, "col_key": col_key, "value": stored}

    async def bulk_import_camp_sheet(
        self, event_id: UUID, rows: list[dict[str, str]], pii_cipher: Any = None
    ) -> dict[str, Any]:
        """Bulk-import pasted TSV/CSV or table rows into the camp spreadsheet."""
        sheet = await self.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        by_lid = {r["local_id"].strip().lower(): r["local_id"] for r in sheet["rows"]}
        by_login = {r["login"].strip().lower(): r["local_id"] for r in sheet["rows"] if r["login"]}
        by_fio = {_norm_search(r["full_name"]): r["local_id"] for r in sheet["rows"] if r["full_name"]}

        id_headers = {"фио", "участник", "имя", "full_name", "fio", "name", "логин", "login", "код", "local_id", "id"}
        cols_by_label = {_norm_search(c["label"]): c["key"] for c in sheet["columns"]}
        cols_by_key = {c["key"].lower(): c["key"] for c in sheet["columns"]}

        created_columns: list[str] = []
        if rows:
            all_headers = list(rows[0].keys())
            for h in all_headers:
                hn = _norm_search(h)
                if not hn or hn in id_headers:
                    continue
                if hn not in cols_by_label and hn not in cols_by_key:
                    non_empty = [str(r.get(h, "")).strip() for r in rows if str(r.get(h, "")).strip()]
                    is_num = bool(non_empty) and all(_parse_optional_number(v) is not None for v in non_empty)
                    base_k = "".join(ch if ch.isalnum() else "_" for ch in hn).strip("_")[:28] or "col"
                    col = await self.add_camp_sheet_column(event_id, base_k, h.strip(), "number" if is_num else "text", False)
                    if col:
                        cols_by_label[hn] = col["key"]
                        cols_by_key[col["key"].lower()] = col["key"]
                        created_columns.append(col["label"])

        matched = 0
        updated_cells = 0
        unmatched: list[str] = []
        for idx, r in enumerate(rows, start=1):
            target_lid: str | None = None
            id_hint = ""
            for h, v in r.items():
                hn = _norm_search(h)
                vs = str(v or "").strip()
                if not vs:
                    continue
                if hn in {"код", "local_id", "id"} and vs.lower() in by_lid:
                    target_lid = by_lid[vs.lower()]
                    break
                if hn in {"логин", "login"} and vs.lower() in by_login:
                    target_lid = by_login[vs.lower()]
                    break
                if hn in {"фио", "участник", "имя", "full_name", "fio", "name"}:
                    id_hint = vs
                    nv = _norm_search(vs)
                    if nv in by_fio:
                        target_lid = by_fio[nv]
                        break
                    if vs.lower() in by_login:
                        target_lid = by_login[vs.lower()]
                        break
            if target_lid is None:
                unmatched.append(id_hint or f"Строка #{idx}")
                continue
            matched += 1
            for h, v in r.items():
                hn = _norm_search(h)
                if not hn or hn in id_headers:
                    continue
                ckey = cols_by_label.get(hn) or cols_by_key.get(hn)
                if not ckey:
                    continue
                vs = str(v or "").strip()
                if vs == "":
                    continue
                res = await self.set_camp_sheet_cell(event_id, target_lid, ckey, vs)
                if res is not None:
                    updated_cells += 1
        return {
            "matched": matched,
            "updated_cells": updated_cells,
            "created_columns": created_columns,
            "unmatched": unmatched,
        }

    async def get_my_camp_sheet_visible(self, event_id: UUID, gid: UUID) -> list[dict[str, Any]]:
        """Return student-visible camp spreadsheet columns and values."""
        async with self._pool.acquire() as conn:
            lid = await conn.fetchval(
                "SELECT local_id FROM core.id_map WHERE event_id = $1 AND gid = $2",
                event_id,
                gid,
            )
            if not lid:
                return []
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
        cfg = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
        cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
        vals = (cfg.get("sheet_values") or {}).get(str(lid), {})
        out: list[dict[str, Any]] = []
        for c in cols:
            if not c.get("visible_to_student"):
                continue
            v = vals.get(c["key"], "")
            if v != "" and v is not None:
                out.append({"label": c["label"], "value": v})
        return out

    async def list_camp_announcements(self, event_id: UUID) -> list[dict[str, Any]]:
        """List camp announcements sorted by pinned flag and timestamp."""
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
        cfg = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
        return _sort_announcements(cfg.get("announcements") or [])

    async def publish_camp_announcement(
        self,
        event_id: UUID,
        title: str,
        body: str,
        pinned: bool,
        audience: str,
        author_login: str,
        notify: bool,
        portal_url: str,
    ) -> dict[str, Any] | None:
        """Publish a camp announcement and optionally enqueue delivery tickets."""
        aud = audience if audience in CAMP_ANNOUNCEMENT_AUDIENCE_STATUSES else "confirmed_and_checked_in"
        statuses = sorted(CAMP_ANNOUNCEMENT_AUDIENCE_STATUSES[aud])
        ann_id = str(uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        async with self._pool.acquire() as conn:
            ev_row = await conn.fetchrow("SELECT title, config_json FROM core.events WHERE event_id = $1", event_id)
            if ev_row is None:
                return None
            ev_title = ev_row["title"] or "Сборы"
            raw = ev_row["config_json"]
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            notified = 0
            async with conn.transaction():
                if notify:
                    rows = await conn.fetch(
                        "SELECT gid FROM core.camp_applications WHERE event_id = $1 AND status = ANY($2::text[])",
                        event_id,
                        statuses,
                    )
                    for r in rows:
                        await conn.execute(
                            "INSERT INTO core.delivery_tickets (gid, event_id, template_id, flat_vars, idempotency_key) "
                            "VALUES ($1, $2, 'camp_announcement', $3::jsonb, $4) ON CONFLICT (idempotency_key) DO NOTHING",
                            r["gid"],
                            event_id,
                            json.dumps(
                                {"event_title": ev_title, "title": title, "body": body, "portal_url": portal_url},
                                ensure_ascii=False,
                            ),
                            f"camp-ann-{ann_id}-{r['gid']}",
                        )
                        notified += 1
                item = {
                    "id": ann_id,
                    "title": title,
                    "body": body,
                    "pinned": bool(pinned),
                    "audience": aud,
                    "created_at": now_iso,
                    "author_login": author_login,
                    "notified_count": notified,
                }
                anns = list(cfg.get("announcements") or [])
                anns.append(item)
                cfg["announcements"] = anns
                await conn.execute(
                    "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                    json.dumps(cfg, ensure_ascii=False),
                    event_id,
                )
        return item

    async def toggle_pin_camp_announcement(self, event_id: UUID, ann_id: str) -> bool:
        """Toggle pinned status on a camp announcement."""
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
            if raw is None:
                return False
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            anns = list(cfg.get("announcements") or [])
            changed = False
            for a in anns:
                if isinstance(a, dict) and str(a.get("id")) == ann_id:
                    a["pinned"] = not bool(a.get("pinned"))
                    changed = True
                    break
            if changed:
                cfg["announcements"] = anns
                await conn.execute(
                    "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                    json.dumps(cfg, ensure_ascii=False),
                    event_id,
                )
            return changed

    async def delete_camp_announcement(self, event_id: UUID, ann_id: str) -> bool:
        """Delete a camp announcement by ID."""
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
            if raw is None:
                return False
            cfg = json.loads(raw) if isinstance(raw, str) else (dict(raw) if isinstance(raw, dict) else {})
            anns = list(cfg.get("announcements") or [])
            new_anns = [a for a in anns if not (isinstance(a, dict) and str(a.get("id")) == ann_id)]
            if len(new_anns) == len(anns):
                return False
            cfg["announcements"] = new_anns
            await conn.execute(
                "UPDATE core.events SET config_json = $1::jsonb WHERE event_id = $2",
                json.dumps(cfg, ensure_ascii=False),
                event_id,
            )
            return True

    async def list_my_camp_announcements(self, gid: UUID, event_id: UUID | None = None) -> list[dict[str, Any]]:
        """List camp announcements visible to a student by their application status."""
        async with self._pool.acquire() as conn:
            if event_id is not None:
                rows = await conn.fetch(
                    "SELECT ca.event_id, ca.status, e.title, e.config_json "
                    "FROM core.camp_applications ca JOIN core.events e ON e.event_id = ca.event_id "
                    "WHERE ca.gid = $1 AND ca.event_id = $2",
                    gid,
                    event_id,
                )
            else:
                rows = await conn.fetch(
                    "SELECT ca.event_id, ca.status, e.title, e.config_json "
                    "FROM core.camp_applications ca JOIN core.events e ON e.event_id = ca.event_id "
                    "WHERE ca.gid = $1",
                    gid,
                )
        out: list[dict[str, Any]] = []
        for r in rows:
            st = str(r["status"] or "")
            raw = r["config_json"]
            cfg = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
            for a in _sort_announcements(cfg.get("announcements") or []):
                aud = str(a.get("audience") or "confirmed_and_checked_in")
                allowed = CAMP_ANNOUNCEMENT_AUDIENCE_STATUSES.get(aud, {"CONFIRMED", "CHECKED_IN"})
                if st in allowed:
                    item = dict(a)
                    item["event_id"] = r["event_id"]
                    item["event_title"] = r["title"]
                    out.append(item)
        return _sort_announcements(out)

    async def get_camp_form_config(self, event_id: UUID) -> dict[str, Any]:
        """Read customizable camp form_schema from event config_json, falling back to site default_camp_form."""
        async with self._pool.acquire() as conn:
            raw_cfg = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
            cfg = json.loads(raw_cfg) if isinstance(raw_cfg, str) else dict(raw_cfg or {})
            if isinstance(cfg.get("form_schema"), dict) and (cfg["form_schema"].get("questions") or cfg["form_schema"].get("documents")):
                return _normalize_camp_form_config(cfg.get("form_schema"))
            raw_def = await conn.fetchval("SELECT value_json FROM core.site_settings WHERE key = 'default_camp_form'")
            def_form = json.loads(raw_def) if isinstance(raw_def, str) else raw_def
            return _normalize_camp_form_config(def_form if isinstance(def_form, dict) else None)

    async def update_camp_form_config(self, event_id: UUID, form_config: dict[str, Any]) -> dict[str, Any] | None:
        """Persist customized camp form_schema in core.events.config_json."""
        clean = _normalize_camp_form_config(form_config)
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE core.events "
                "SET config_json = jsonb_set(COALESCE(config_json, '{}'::jsonb), '{form_schema}', $2::jsonb, true) "
                "WHERE event_id = $1 RETURNING event_id",
                event_id,
                json.dumps(clean, ensure_ascii=False),
            )
            return clean if row else None

    async def list_event_participants(self, event_id: UUID, pii_cipher: Any = None) -> list[dict[str, Any]]:
        """List all participants enrolled in any event (via id_map) with their recorded facts/scores."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT m.gid, m.local_id, s.grade, s.region, u.login, p.ciphertext, p.nonce "
                "FROM core.id_map m "
                "JOIN core.subjects s ON s.gid = m.gid "
                "LEFT JOIN core.users u ON u.subject_gid = m.gid "
                "LEFT JOIN pii_vault.subject_pii p ON p.gid = m.gid "
                "WHERE m.event_id = $1 ORDER BY m.local_id ASC",
                event_id,
            )
            fact_rows = await conn.fetch(
                "SELECT DISTINCT ON (f.gid, f.field_key) f.gid, f.field_key, f.value_json, f.created_at "
                "FROM core.facts f WHERE f.event_id = $1 "
                "ORDER BY f.gid, f.field_key, f.created_at DESC",
                event_id,
            )
            facts_by_gid: dict[UUID, dict[str, Any]] = {}
            for fr in fact_rows:
                val = json.loads(fr["value_json"]) if isinstance(fr["value_json"], str) else fr["value_json"]
                facts_by_gid.setdefault(fr["gid"], {})[str(fr["field_key"])] = val
            out: list[dict[str, Any]] = []
            for r in rows:
                full_name = ""
                if pii_cipher is not None and r["ciphertext"] is not None and r["nonce"] is not None:
                    try:
                        pii = pii_cipher.decrypt_pii(bytes(r["ciphertext"]), bytes(r["nonce"]), str(r["gid"]))
                        full_name = str(pii.get("full_name", "") or "").strip()
                    except Exception:
                        full_name = ""
                login = str(r["login"] or "").strip()
                if full_name and login:
                    label = f"{full_name} ({login})"
                else:
                    label = full_name or login or str(r["local_id"])
                scores = facts_by_gid.get(r["gid"], {})
                numeric_vals = [float(v) for v in scores.values() if isinstance(v, (int, float))]
                out.append(
                    {
                        "local_id": str(r["local_id"]),
                        "display_label": label,
                        "grade": r["grade"],
                        "region": r["region"],
                        "scores": scores,
                        "primary_score": numeric_vals[0] if numeric_vals else None,
                    }
                )
            out.sort(key=lambda x: (-(x["primary_score"] if x["primary_score"] is not None else -1e9), x["display_label"]))
            return out

    async def record_event_score(
        self,
        event_id: UUID,
        local_id: str,
        field_key: str,
        score: float,
        actor_user_id: UUID | None = None,
        description: str = "",
    ) -> dict[str, Any] | None:
        """Record a numeric score fact for an event participant by local_id."""
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None:
            return None
        async with self._pool.acquire() as conn:
            ev = await conn.fetchrow(
                "SELECT module_id, title, frozen_at FROM core.events WHERE event_id = $1",
                event_id,
            )
            if not ev or ev["frozen_at"] is not None:
                return None
            mod_id = str(ev["module_id"])
            clean_fk = field_key.strip()
            if not clean_fk.startswith("mod."):
                suffix = "".join(ch for ch in clean_fk.lower() if ch.isalnum() or ch == "_") or "score"
                clean_fk = f"mod.{mod_id}.{suffix}"
            ns = ".".join(clean_fk.split(".")[:2])
            desc = description.strip() or f"{ev['title']} ({clean_fk})"
            grade = await conn.fetchval("SELECT grade FROM core.subjects WHERE gid = $1", gid)
            await conn.execute(
                "INSERT INTO core.field_registry (field_key, namespace, owner_module, data_type, visibility, description) "
                "VALUES ($1, $2, $3, 'decimal', 'public_to_modules'::core.field_visibility, $4) "
                "ON CONFLICT (field_key) DO UPDATE SET description = EXCLUDED.description",
                clean_fk,
                ns,
                mod_id,
                desc,
            )
            created_by = f"user:{actor_user_id}" if actor_user_id else "user:admin"
            idem_key = f"ev-score-{event_id}-{gid}-{clean_fk}-{secrets.token_hex(6)}"
            await conn.execute(
                "INSERT INTO core.facts (gid, event_id, field_key, value_json, grade_at_event, idempotency_key, created_by) "
                "VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7) ON CONFLICT (idempotency_key) DO NOTHING",
                gid,
                event_id,
                clean_fk,
                json.dumps(float(score)),
                grade,
                idem_key,
                created_by,
            )
        return {"local_id": local_id, "field_key": clean_fk, "score": float(score)}

    async def get_rating_config(self, event_id: UUID) -> dict[str, Any]:
        """Return weighted rating configuration stored in core.events.config_json['weights']."""
        async with self._pool.acquire() as conn:
            raw = await conn.fetchval("SELECT config_json FROM core.events WHERE event_id = $1", event_id)
        cfg = json.loads(raw) if isinstance(raw, str) else dict(raw or {})
        return _normalize_rating_config(event_id, cfg.get("weights"))

    async def update_rating_config(self, event_id: UUID, rating_cfg: dict[str, Any]) -> dict[str, Any] | None:
        """Persist weighted rating configuration in core.events.config_json['weights']."""
        clean = _normalize_rating_config(event_id, rating_cfg)
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE core.events "
                "SET config_json = jsonb_set(COALESCE(config_json, '{}'::jsonb), '{weights}', $2::jsonb, true) "
                "WHERE event_id = $1 RETURNING event_id",
                event_id,
                json.dumps(clean, ensure_ascii=False),
            )
            return clean if row else None

    async def compute_weighted_rating(
        self,
        event_id: UUID,
        actor_user_id: UUID | None = None,
        pii_cipher: Any = None,
        persist: bool = True,
    ) -> dict[str, Any] | None:
        """Compute weighted rating leaderboard in Postgres (supporting event-scoped keys, live plusnik scores, and participant filters)."""
        async with self._pool.acquire() as conn:
            ev = await conn.fetchrow(
                "SELECT title, config_json, frozen_at FROM core.events WHERE event_id = $1",
                event_id,
            )
            if not ev:
                return None
            cfg = json.loads(ev["config_json"]) if isinstance(ev["config_json"], str) else dict(ev["config_json"] or {})
            rcfg = _normalize_rating_config(event_id, cfg.get("weights"))
            active = [c for c in rcfg["components"] if abs(float(c["weight"])) > 1e-12]
            if not active:
                return {"output_field_key": rcfg["output_field_key"], "components": [], "leaderboard": [], "filters": rcfg["filters"]}

            scores_by_gid: dict[UUID, dict[str, float]] = {}
            plain_keys: list[str] = []
            scoped_keys: list[tuple[str, UUID, str]] = []
            plusnik_keys: list[tuple[str, str, str | None]] = []

            for c in active:
                fk = c["field_key"]
                if fk.startswith("ev:"):
                    parts = fk.split(":", 2)
                    if len(parts) == 3:
                        try:
                            scoped_keys.append((fk, UUID(parts[1]), parts[2]))
                            continue
                        except ValueError:
                            pass
                if fk.startswith("mod.camp_plusnik."):
                    parts = fk.split(".")
                    if len(parts) == 4 and parts[3] == "all":
                        plusnik_keys.append((fk, parts[2], None))
                        plain_keys.append(fk)
                        continue
                    if len(parts) == 5 and parts[3] == "grp":
                        plusnik_keys.append((fk, parts[2], parts[4]))
                        plain_keys.append(fk)
                        continue
                plain_keys.append(fk)

            if plain_keys:
                rows = await conn.fetch(
                    "SELECT DISTINCT ON (f.gid, f.field_key) f.gid, f.field_key, f.value_json "
                    "FROM core.facts f JOIN core.subjects s ON s.gid = f.gid "
                    "WHERE f.field_key = ANY($1::text[]) AND s.merged_into_gid IS NULL "
                    "ORDER BY f.gid, f.field_key, f.created_at DESC",
                    plain_keys,
                )
                for r in rows:
                    val = json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"]
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        scores_by_gid.setdefault(r["gid"], {})[str(r["field_key"])] = float(val)

            for comp_key, src_eid, real_fk in scoped_keys:
                rows = await conn.fetch(
                    "SELECT DISTINCT ON (f.gid) f.gid, f.value_json "
                    "FROM core.facts f JOIN core.subjects s ON s.gid = f.gid "
                    "WHERE f.event_id = $1 AND f.field_key = $2 AND s.merged_into_gid IS NULL "
                    "ORDER BY f.gid, f.created_at DESC",
                    src_eid,
                    real_fk,
                )
                for r in rows:
                    val = json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"]
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        scores_by_gid.setdefault(r["gid"], {})[comp_key] = float(val)

            if plusnik_keys:
                camp_rows = await conn.fetch("SELECT event_id, config_json FROM core.events WHERE module_id = 'camp'")
                camp_by_hex = {str(cr["event_id"]).replace("-", "")[:12]: cr for cr in camp_rows}
                for comp_key, ev_hex, grp_id in plusnik_keys:
                    cr = camp_by_hex.get(ev_hex)
                    if not cr:
                        continue
                    c_cfg = json.loads(cr["config_json"]) if isinstance(cr["config_json"], str) else dict(cr["config_json"] or {})
                    pl = c_cfg.get("plusnik") if isinstance(c_cfg.get("plusnik"), dict) else {}
                    id_rows = await conn.fetch("SELECT local_id, gid FROM core.id_map WHERE event_id = $1", cr["event_id"])
                    lid_to_gid = {str(ir["local_id"]): ir["gid"] for ir in id_rows}
                    live_sc = _compute_plusnik_scores_from_cfg(pl, lid_to_gid, grp_id)
                    for g, sc_val in live_sc.items():
                        scores_by_gid.setdefault(g, {})[comp_key] = float(sc_val)

            if not scores_by_gid:
                return {"output_field_key": rcfg["output_field_key"], "components": active, "leaderboard": [], "filters": rcfg["filters"]}

            gids_list = list(scores_by_gid.keys())
            sub_rows = await conn.fetch(
                "SELECT s.gid, s.grade, s.region, u.login, p.ciphertext, p.nonce "
                "FROM core.subjects s "
                "LEFT JOIN core.users u ON u.subject_gid = s.gid "
                "LEFT JOIN pii_vault.subject_pii p ON p.gid = s.gid "
                "WHERE s.gid = ANY($1::uuid[]) AND s.merged_into_gid IS NULL",
                gids_list,
            )
            flt = rcfg["filters"]
            allowed_grades = _parse_grade_filter(flt.get("grades", ""))
            region_q = _norm_ru_py(flt.get("region", ""))
            school_q = _norm_ru_py(flt.get("school", ""))

            leaderboard: list[dict[str, Any]] = []
            seen_gids: set[UUID] = set()
            for r in sub_rows:
                gid = r["gid"]
                if gid in seen_gids:
                    continue
                seen_gids.add(gid)
                full_name = ""
                school = ""
                if pii_cipher is not None and r["ciphertext"] is not None and r["nonce"] is not None:
                    try:
                        pii = pii_cipher.decrypt_pii(bytes(r["ciphertext"]), bytes(r["nonce"]), str(gid))
                        full_name = str(pii.get("full_name", "") or "").strip()
                        school = str(pii.get("school", "") or "").strip()
                    except Exception:
                        full_name = ""
                        school = ""
                if allowed_grades and (r["grade"] not in allowed_grades):
                    continue
                if region_q and region_q not in _norm_ru_py(str(r["region"] or "")):
                    continue
                if school_q and school_q not in _norm_ru_py(school):
                    continue

                login = str(r["login"] or "").strip()
                label = f"{full_name} ({login})" if (full_name and login) else (full_name or login or str(gid)[:8])
                comps = scores_by_gid.get(gid, {})
                total = round(
                    sum(float(comps.get(c["field_key"], 0.0)) * float(c["weight"]) for c in active),
                    2,
                )
                lid = await self.manual_add_subject(event_id, gid) if persist else (
                    await conn.fetchval(
                        "SELECT local_id FROM core.id_map WHERE event_id = $1 AND gid = $2", event_id, gid
                    ) or str(gid)[:8]
                )
                leaderboard.append(
                    {
                        "gid": gid,
                        "local_id": str(lid),
                        "display_label": label,
                        "grade": r["grade"],
                        "region": r["region"],
                        "school": school,
                        "components": comps,
                        "total": total,
                    }
                )
            leaderboard.sort(key=lambda x: (-x["total"], x["display_label"]))
            for idx, item in enumerate(leaderboard, start=1):
                item["rank"] = idx

            if persist and ev["frozen_at"] is None:
                out_fk = rcfg["output_field_key"]
                await conn.execute(
                    "INSERT INTO core.field_registry (field_key, namespace, owner_module, data_type, visibility, description) "
                    "VALUES ($1, 'mod.rating', 'rating', 'decimal', 'public_to_modules'::core.field_visibility, $2) "
                    "ON CONFLICT (field_key) DO UPDATE SET description = EXCLUDED.description",
                    out_fk,
                    f"{ev['title']} (сводный рейтинг)",
                )
                created_by = f"user:{actor_user_id}" if actor_user_id else "user:admin"
                for item in leaderboard:
                    idem = f"rating-{event_id}-{item['gid']}-{out_fk}-{secrets.token_hex(6)}"
                    await conn.execute(
                        "INSERT INTO core.facts (gid, event_id, field_key, value_json, grade_at_event, idempotency_key, created_by) "
                        "VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7) ON CONFLICT (idempotency_key) DO NOTHING",
                        item["gid"],
                        event_id,
                        out_fk,
                        json.dumps(item["total"]),
                        item["grade"],
                        idem,
                        created_by,
                    )
            for item in leaderboard:
                item.pop("gid", None)
            return {"output_field_key": rcfg["output_field_key"], "components": active, "leaderboard": leaderboard, "filters": rcfg["filters"]}


class InMemoryCoreStore:
    """Deterministic in-memory CoreStore for fast security & API unit testing without Postgres."""

    def __init__(self) -> None:
        """Initialize empty tables mirroring 001_init_core.sql."""
        self.users: dict[str, dict[str, Any]] = {}
        self.sessions: dict[UUID, tuple[HumanPrincipal, datetime]] = {}
        self.modules: dict[str, tuple[str, dict[str, Any], str]] = {}
        self.subjects: dict[UUID, dict[str, Any]] = {}
        self.events: dict[UUID, dict[str, Any]] = {}
        self.id_map: dict[tuple[UUID, str], UUID] = {}
        self.rev_id_map: dict[tuple[UUID, UUID], str] = {}
        self.field_registry: dict[str, FieldCatalogItem] = {
            "core.grade": FieldCatalogItem(
                field_key="core.grade",
                namespace="core",
                owner_module="core",
                data_type="int",
                visibility="public_to_modules",
                description="Текущий класс участника",
            ),
            "core.region": FieldCatalogItem(
                field_key="core.region",
                namespace="core",
                owner_module="core",
                data_type="string",
                visibility="public_to_modules",
                description="Регион участника",
            ),
            "pii.full_name": FieldCatalogItem(
                field_key="pii.full_name",
                namespace="pii",
                owner_module="core",
                data_type="string",
                visibility="pii_only",
                description="ФИО участника",
            ),
        }
        self.facts: list[dict[str, Any]] = []
        self.fact_keys: set[str] = set()
        self.tickets: dict[str, UUID] = {}
        self.delivery_tickets: dict[str, dict[str, Any]] = {}
        self.files: dict[UUID, dict[str, Any]] = {}
        self.event_roles: list[dict[str, Any]] = []
        self.pick_cache: dict[tuple[UUID, str], UUID] = {}
        self.rev_pick_cache: dict[tuple[UUID, UUID], str] = {}
        self.site_settings: dict[str, Any] = dict(DEFAULT_SITE_SETTINGS)
        self.invites: dict[str, dict[str, Any]] = {}
        self.sso_tickets: dict[str, dict[str, Any]] = {}
        self.subject_relations: list[dict[str, Any]] = []
        self.camp_applications: dict[tuple[UUID, UUID], dict[str, Any]] = {}
        self.import_batches: list[dict[str, Any]] = []
        self.delivery_ticket_rows: list[dict[str, Any]] = []

    async def authenticate_human(
        self, login: str, password: str
    ) -> tuple[HumanPrincipal, UUID, datetime] | None:
        """Verify scrypt password against in-memory users table."""
        user = self.users.get(login)
        if not user or user.get("status", "ACTIVE") != "ACTIVE" or not verify_password(password, user["password_hash"]):
            return None
        sid = uuid4()
        exp = datetime.now(timezone.utc) + timedelta(hours=24)
        g_roles = frozenset(user.get("global_roles") or ({"SYSTEM_ADMIN"} if user["role"] == "ADMIN" else {"USER"}))
        principal = HumanPrincipal(
            user_id=user["user_id"],
            role=user["role"],
            subject_gid=user.get("subject_gid"),
            global_roles=g_roles,
            session_id=sid,
            login=user.get("login", login),
        )
        self.sessions[sid] = (principal, exp)
        return principal, sid, exp

    async def resolve_session(self, session_id: UUID) -> HumanPrincipal | None:
        """Return principal if session exists and has not expired."""
        entry = self.sessions.get(session_id)
        if not entry or entry[1] <= datetime.now(timezone.utc):
            return None
        return entry[0]

    async def revoke_session(self, session_id: UUID) -> None:
        """Remove an active session from in-memory sessions store."""
        self.sessions.pop(session_id, None)

    async def change_own_password(
        self,
        user_id: UUID,
        current_password: str,
        new_password: str,
        *,
        keep_session_id: UUID | None = None,
    ) -> tuple[bool, int]:
        """Verify current scrypt hash, update password, and revoke other sessions in memory."""
        target = next((u for u in self.users.values() if u["user_id"] == user_id), None)
        if not target or not verify_password(current_password, target["password_hash"]):
            return False, 0
        target["password_hash"] = hash_password(new_password)
        dead = [
            sid for sid, (p, _exp) in self.sessions.items()
            if p.user_id == user_id and (keep_session_id is None or sid != keep_session_id)
        ]
        for sid in dead:
            self.sessions.pop(sid, None)
        return True, len(dead)

    async def admin_reset_user_password(self, user_id: UUID, new_password: str) -> tuple[str | None, int]:
        """Overwrite user password hash and revoke all active sessions in memory."""
        target = next((u for u in self.users.values() if u["user_id"] == user_id), None)
        if not target:
            return None, 0
        target["password_hash"] = hash_password(new_password)
        dead = [sid for sid, (p, _exp) in self.sessions.items() if p.user_id == user_id]
        for sid in dead:
            self.sessions.pop(sid, None)
        return str(target["login"]), len(dead)

    async def authenticate_module(self, module_id: str, api_key: str) -> ModulePrincipal | None:
        """Verify module API key against in-memory module_registry."""
        entry = self.modules.get(module_id)
        if not entry:
            return None
        version, manifest, api_key_hash = entry
        if not verify_api_key(api_key, api_key_hash):
            return None
        return ModulePrincipal(module_id=module_id, version=version, manifest=manifest)

    async def list_field_catalog(self) -> list[FieldCatalogItem]:
        """Return sorted field catalog entries."""
        return [self.field_registry[k] for k in sorted(self.field_registry)]

    async def event_belongs_to_module(self, event_id: UUID, module_id: str) -> bool:
        """Check whether event_id is registered under module_id."""
        ev = self.events.get(event_id)
        return bool(ev and ev["module_id"] == module_id)

    async def is_event_frozen(self, event_id: UUID) -> bool:
        """Check whether event_id has frozen_at set."""
        ev = self.events.get(event_id)
        return bool(ev and ev.get("frozen_at") is not None)

    async def get_event_audit_level(self, event_id: UUID) -> str:
        """Return configured audit_level for in-memory event."""
        ev = self.events.get(event_id)
        return str(ev.get("audit_level", "STANDARD")) if ev else "STANDARD"

    async def freeze_event(self, event_id: UUID) -> dict[str, Any] | None:
        """Mark in-memory event as FROZEN."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        ev["status"] = "FROZEN"
        if ev.get("frozen_at") is None:
            ev["frozen_at"] = datetime.now(timezone.utc)
        return {
            "event_id": event_id,
            "status": ev["status"],
            "audit_level": ev.get("audit_level", "STANDARD"),
            "frozen": True,
        }

    async def set_event_audit_level(self, event_id: UUID, level: str) -> dict[str, Any] | None:
        """Update audit_level for in-memory event."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        ev["audit_level"] = level
        return {
            "event_id": event_id,
            "status": ev.get("status", "OPEN"),
            "audit_level": level,
            "frozen": ev.get("frozen_at") is not None,
        }

    async def get_my_profile(self, gid: UUID) -> dict[str, Any]:
        """Return own metadata and strictly visible_to_subject=True facts."""
        subj = self.subjects.get(gid, {})
        vis: dict[str, Any] = {}
        for f in self.facts:
            if f["gid"] != gid:
                continue
            reg = self.field_registry.get(f["field_key"])
            if reg and reg.visible_to_subject:
                vis[f["field_key"]] = f["value"]
        return {"grade": subj.get("grade"), "region": subj.get("region"), "visible_facts": vis}

    async def get_event_allowed_roles(self, event_id: UUID) -> list[str]:
        """Read declared event_roles from module manifest in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return []
        mod = self.modules.get(ev["module_id"])
        if not mod:
            return []
        return [r["role_code"] for r in mod[1].get("event_roles", [])]

    async def assign_event_role(
        self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID
    ) -> dict[str, Any]:
        """Store local role assignment in memory."""
        entry = {"event_id": event_id, "user_id": user_id, "role_code": role_code, "scope": scope}
        self.event_roles.append(entry)
        return entry

    def _mint_pick_uid(self, session_id: UUID, gid: UUID) -> str:
        existing = self.rev_pick_cache.get((session_id, gid))
        if existing:
            return existing
        pick_uid = "pick_" + secrets.token_hex(6)
        self.rev_pick_cache[(session_id, gid)] = pick_uid
        self.pick_cache[(session_id, pick_uid)] = gid
        return pick_uid

    async def search_subjects_pick(
        self, session_id: UUID, query: str, masked: bool, limit: int = 15, pii_cipher: Any = None
    ) -> list[dict[str, Any]]:
        """Filter in-memory subjects by full_name/login/region/grade with stable session-bound pick_uid."""
        q = _norm_search(query)
        gid_to_login = {u.get("subject_gid"): login for login, u in self.users.items() if u.get("subject_gid")}
        out: list[dict[str, Any]] = []
        for gid, subj in self.subjects.items():
            if subj.get("status") == "MERGED" or subj.get("merged_into_gid"):
                continue
            name = str(subj.get("full_name", "") or "").strip()
            login = str(gid_to_login.get(gid, "") or "").strip()
            region = str(subj.get("region", "") or "").strip()
            grade_str = str(subj.get("grade", "") or "")
            haystack = _norm_search(f"{name} {login} {region} {grade_str}")
            if q and q not in haystack:
                continue
            pick_uid = self._mint_pick_uid(session_id, gid)
            if masked:
                display = _mask_full_name(name) or login or "Участник"
            else:
                display = f"{name} ({login})" if (name and login) else (name or login or "Участник")
            out.append(
                {
                    "pick_uid": pick_uid,
                    "display_label": display,
                    "login": login,
                    "grade": subj.get("grade"),
                    "region": subj.get("region"),
                }
            )
            if len(out) >= limit:
                break
        return out

    async def resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None:
        """Resolve session-bound pick_uid to internal gid."""
        return self.pick_cache.get((session_id, pick_uid))

    async def manual_add_subject(self, event_id: UUID, gid: UUID) -> str:
        """Allocate or reuse local_id for manual override."""
        existing = self.rev_id_map.get((event_id, gid))
        if existing:
            return existing
        lid = "loc_" + secrets.token_hex(6)
        self.rev_id_map[(event_id, gid)] = lid
        self.id_map[(event_id, lid)] = gid
        return lid

    async def merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int:
        """Re-link in-memory facts from loser_gid to winner_gid and mark loser MERGED."""
        moved = 0
        for f in self.facts:
            if f["gid"] == loser_gid:
                f["gid"] = winner_gid
                moved += 1
        if loser_gid in self.subjects:
            self.subjects[loser_gid]["status"] = "MERGED"
            self.subjects[loser_gid]["merged_into_gid"] = winner_gid
        return moved

    async def list_events(self) -> list[dict[str, Any]]:
        """Return all in-memory events formatted for Admin UI including dates and archive flag."""
        out: list[dict[str, Any]] = []
        for eid, ev in self.events.items():
            cfg = ev.get("config_json") or {}
            info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
            out.append(
                {
                    "event_id": eid,
                    "module_id": ev["module_id"],
                    "module_version": ev.get("module_version", "1.0.0"),
                    "title": ev.get("title", ev["module_id"]),
                    "status": ev.get("status", "OPEN"),
                    "audit_level": ev.get("audit_level", "STANDARD"),
                    "frozen": ev.get("frozen_at") is not None,
                    "archived": bool(cfg.get("archived", False)),
                    "event_dates": str(info.get("dates") or cfg.get("dates") or "").strip(),
                    "start_date": str(info.get("start_date") or cfg.get("start_date") or "").strip(),
                    "end_date": str(info.get("end_date") or cfg.get("end_date") or info.get("start_date") or "").strip(),
                }
            )
        return out

    async def toggle_event_archived(self, event_id: UUID, archived: bool) -> dict[str, Any] | None:
        """Set or clear the archived flag in an in-memory event's config_json."""
        ev = self.events.get(event_id)
        if ev is None:
            return None
        cfg = ev.setdefault("config_json", {})
        cfg["archived"] = bool(archived)
        info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
        return {
            "event_id": event_id,
            "module_id": ev["module_id"],
            "module_version": ev.get("module_version", "1.0.0"),
            "title": ev.get("title", ev["module_id"]),
            "status": ev.get("status", "OPEN"),
            "audit_level": ev.get("audit_level", "STANDARD"),
            "frozen": ev.get("frozen_at") is not None,
            "archived": bool(cfg.get("archived", False)),
            "event_dates": str(info.get("dates") or cfg.get("dates") or "").strip(),
            "start_date": str(info.get("start_date") or cfg.get("start_date") or "").strip(),
            "end_date": str(info.get("end_date") or cfg.get("end_date") or info.get("start_date") or "").strip(),
        }

    async def create_event(
        self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]
    ) -> dict[str, Any]:
        """Insert a new in-memory event."""
        eid = uuid4()
        self.events[eid] = {
            "event_id": eid,
            "module_id": module_id,
            "module_version": module_version,
            "title": title,
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen_at": None,
            "config_json": config_json,
        }
        return {
            "event_id": eid,
            "module_id": module_id,
            "module_version": module_version,
            "title": title,
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen": False,
        }

    async def register_module(self, manifest: dict[str, Any], api_key_hash: str) -> None:
        """Register a module manifest in memory."""
        mod_id = str(manifest["module_id"])
        version = str(manifest.get("version", "1.0.0"))
        self.modules[mod_id] = (version, manifest, api_key_hash)

    async def list_modules(self) -> list[dict[str, Any]]:
        """Return registered in-memory modules."""
        return [
            {
                "module_id": mid,
                "version": ver,
                "display_name": manifest.get("display_name", mid),
                "manifest": manifest,
            }
            for mid, (ver, manifest, _h) in self.modules.items()
        ]

    async def list_my_events(self, gid: UUID) -> list[dict[str, Any]]:
        """Return events where gid has an id_map entry, enriched with camp application_status."""
        eids = {eid for (eid, g) in self.rev_id_map if g == gid}
        out: list[dict[str, Any]] = []
        for eid in eids:
            if eid not in self.events:
                continue
            app = self.camp_applications.get((eid, gid))
            out.append(
                {
                    "event_id": eid,
                    "module_id": self.events[eid]["module_id"],
                    "title": self.events[eid].get("title", self.events[eid]["module_id"]),
                    "status": self.events[eid].get("status", "OPEN"),
                    "application_status": app["status"] if app else None,
                }
            )
        return out

    async def query_cohort_blind(
        self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int
    ) -> list[BlindSubjectRecord]:
        """Filter in-memory subjects and mint deterministic pairwise local_id per event."""
        out: list[BlindSubjectRecord] = []
        for gid, subj in self.subjects.items():
            if "core.grade" in filters and subj.get("grade") != filters["core.grade"]:
                continue
            if "core.region" in filters and subj.get("region") != filters["core.region"]:
                continue
            local_id = self.rev_id_map.get((event_id, gid))
            if not local_id:
                local_id = "loc_" + secrets.token_hex(6)
                self.rev_id_map[(event_id, gid)] = local_id
                self.id_map[(event_id, local_id)] = gid
            row_fields: dict[str, Any] = {}
            for f in fields:
                if f == "core.grade":
                    row_fields[f] = subj.get("grade")
                elif f == "core.region":
                    row_fields[f] = subj.get("region")
            out.append(BlindSubjectRecord(local_id=local_id, fields=row_fields))
            if len(out) >= limit:
                break
        return out

    async def resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None:
        """Translate event-scoped local_id back to internal gid."""
        return self.id_map.get((event_id, local_id))

    async def write_fact(
        self,
        gid: UUID,
        event_id: UUID,
        field_key: str,
        value: Any,
        idempotency_key: str,
        created_by: str,
    ) -> bool:
        """Record fact idempotently with grade_at_event snapshot."""
        if idempotency_key in self.fact_keys:
            return False
        self.fact_keys.add(idempotency_key)
        self.facts.append(
            {
                "gid": gid,
                "event_id": event_id,
                "field_key": field_key,
                "value": value,
                "grade_at_event": self.subjects[gid].get("grade"),
                "created_by": created_by,
            }
        )
        return True

    async def query_facts(
        self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str
    ) -> dict[str, dict[str, Any]]:
        """Return facts visible to requester_module keyed by local_id."""
        out: dict[str, dict[str, Any]] = {lid: {} for lid in local_ids}
        for lid in local_ids:
            gid = self.id_map.get((event_id, lid))
            if not gid:
                continue
            for fact in self.facts:
                if fact["gid"] != gid or fact["field_key"] not in field_keys:
                    continue
                reg = self.field_registry.get(fact["field_key"])
                if reg and (reg.visibility == "public_to_modules" or reg.owner_module == requester_module):
                    out[lid][fact["field_key"]] = fact["value"]
        return out

    async def enqueue_delivery_ticket(
        self,
        gid: UUID,
        event_id: UUID,
        template_id: str,
        flat_vars: dict[str, Any],
        idempotency_key: str,
    ) -> UUID:
        """Store one-time delivery ticket idempotently."""
        if idempotency_key not in self.tickets:
            tid = uuid4()
            self.tickets[idempotency_key] = tid
            self.delivery_tickets[idempotency_key] = {
                "ticket_id": tid,
                "gid": gid,
                "event_id": event_id,
                "template_id": template_id,
                "flat_vars": dict(flat_vars or {}),
                "status": "PENDING",
                "attempts": 0,
                "next_retry_at": datetime.now(timezone.utc).isoformat(),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        return self.tickets[idempotency_key]

    async def register_file_slot(
        self,
        file_class: str,
        owner_gid: UUID,
        event_id: UUID,
        mime_type: str,
        size_bytes: int,
        ttl_days: int | None,
    ) -> UUID:
        """Register opaque file_id in memory."""
        fid = uuid4()
        self.files[fid] = {
            "file_class": file_class,
            "owner_gid": owner_gid,
            "event_id": event_id,
            "mime_type": mime_type,
            "size_bytes": size_bytes,
            "ttl_days": ttl_days,
        }
        return fid


    async def get_site_settings(self) -> dict[str, Any]:
        """Return copy of in-memory site settings."""
        return dict(self.site_settings)

    async def update_site_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Update allowed keys in in-memory site settings."""
        for key, val in updates.items():
            if key in DEFAULT_SITE_SETTINGS:
                self.site_settings[key] = val
        return dict(self.site_settings)

    async def create_invite(
        self,
        label: str,
        preset_global_role: str,
        preset_event_id: UUID | None,
        preset_event_role: str | None,
        max_uses: int | None,
        requires_approval: bool,
        expires_hours: int | None,
        created_by: UUID | None,
        link_to_subject_gid: UUID | None = None,
        link_relation_type: str | None = None,
    ) -> dict[str, Any]:
        """Create an in-memory invite entry."""
        code = "inv_" + secrets.token_urlsafe(9)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(hours=expires_hours)
            if expires_hours is not None and expires_hours > 0
            else None
        )
        inv: dict[str, Any] = {
            "code": code,
            "label": label.strip(),
            "preset_global_role": preset_global_role,
            "preset_event_id": preset_event_id,
            "preset_event_role": preset_event_role,
            "max_uses": max_uses,
            "used_count": 0,
            "requires_approval": requires_approval,
            "link_to_subject_gid": link_to_subject_gid,
            "link_relation_type": link_relation_type,
            "expires_at": expires_at,
            "revoked_at": None,
            "created_by": created_by,
            "created_at": datetime.now(timezone.utc),
        }
        self.invites[code] = inv
        return dict(inv)

    async def list_invites(self) -> list[dict[str, Any]]:
        """List in-memory invites newest first."""
        return sorted(self.invites.values(), key=lambda x: x["created_at"], reverse=True)

    async def revoke_invite(self, code: str) -> bool:
        """Revoke an in-memory invite."""
        inv = self.invites.get(code)
        if not inv or inv["revoked_at"] is not None:
            return False
        inv["revoked_at"] = datetime.now(timezone.utc)
        return True

    async def register_user(
        self,
        login: str,
        password: str,
        grade: int | None = None,
        region: str | None = None,
        invite_code: str | None = None,
    ) -> dict[str, Any]:
        """Register an in-memory user respecting registration_mode and invite constraints."""
        mode = str(self.site_settings.get("registration_mode", "closed"))
        clean_code = (invite_code or "").strip() or None
        if mode == "closed":
            return {"ok": False, "error": "Самостоятельная регистрация сейчас закрыта."}
        if mode == "invite_only" and not clean_code:
            return {"ok": False, "error": "Для регистрации требуется действительный инвайт-код."}
        clean_login = login.strip()
        if len(clean_login) < 3 or len(password) < 6:
            return {"ok": False, "error": "Логин должен быть от 3 символов, пароль — от 6 символов."}
        if clean_login in self.users:
            return {"ok": False, "error": "Пользователь с таким логином уже существует."}

        inv: dict[str, Any] | None = None
        if clean_code:
            inv = self.invites.get(clean_code)
            if not inv:
                return {"ok": False, "error": "Инвайт-код не найден."}
            if inv["revoked_at"] is not None:
                return {"ok": False, "error": "Инвайт-код был отозван."}
            if inv["expires_at"] is not None and inv["expires_at"] <= datetime.now(timezone.utc):
                return {"ok": False, "error": "Срок действия инвайт-кода истёк."}
            if inv["max_uses"] is not None and inv["used_count"] >= inv["max_uses"]:
                return {"ok": False, "error": "Лимит регистраций по этой ссылке исчерпан."}

        preset_role = inv["preset_global_role"] if inv else "STUDENT"
        requires_approval = bool(inv["requires_approval"]) if inv else False
        user_status = "PENDING" if requires_approval else "ACTIVE"
        legacy_role = _map_legacy_role(preset_role)

        gid = uuid4()
        uid = uuid4()
        self.subjects[gid] = {"grade": grade, "region": region.strip() if region else None, "full_name": clean_login}
        self.users[clean_login] = {
            "user_id": uid,
            "login": clean_login,
            "password_hash": hash_password(password),
            "role": legacy_role,
            "subject_gid": gid,
            "global_roles": {preset_role},
            "status": user_status,
            "invited_by_code": clean_code,
            "created_at": datetime.now(timezone.utc),
        }
        if inv:
            inv["used_count"] += 1
            if inv["preset_event_id"]:
                lid = await self.manual_add_subject(inv["preset_event_id"], gid)
                _ = lid
                if inv["preset_event_role"]:
                    self.event_roles.append(
                        {"event_id": inv["preset_event_id"], "user_id": uid, "role_code": inv["preset_event_role"], "scope": {}}
                    )
            if inv["link_to_subject_gid"] and inv["link_relation_type"]:
                self.subject_relations.append(
                    {"from_gid": gid, "to_gid": inv["link_to_subject_gid"], "relation_type": inv["link_relation_type"]}
                )
        return {"ok": True, "user_id": uid, "status": user_status, "role": preset_role}

    async def list_users_admin(self) -> list[dict[str, Any]]:
        """List in-memory users without exposing gid or PII."""
        out: list[dict[str, Any]] = []
        for login, u in self.users.items():
            out.append(
                {
                    "user_id": u["user_id"],
                    "login": login,
                    "role": u["role"],
                    "status": u.get("status", "ACTIVE"),
                    "global_roles": sorted(u.get("global_roles") or ({u["role"]})),
                    "invited_by_code": u.get("invited_by_code"),
                    "created_at": u.get("created_at", datetime.now(timezone.utc)),
                }
            )
        return out

    async def search_users_admin(
        self,
        query: str = "",
        status_filter: str = "",
        limit: int = 40,
        pii_cipher: Any | None = None,
        role_filter: str = "",
        school_filter: str = "",
        grade_filter: str = "",
        region_filter: str = "",
    ) -> list[dict[str, Any]]:
        """Search in-memory human accounts by login, FIO, status, role, school, grade, or region."""
        needle = _norm_search(query or "")
        st_f = (status_filter or "").strip().upper()
        role_f = (role_filter or "").strip().upper()
        sch_f = _norm_search(school_filter or "")
        grd_f = (grade_filter or "").strip()
        reg_f = _norm_search(region_filter or "")
        out: list[dict[str, Any]] = []
        for login, u in self.users.items():
            st = str(u.get("status", "ACTIVE"))
            if st_f and st.upper() != st_f:
                continue
            roles_list = sorted(u.get("global_roles") or ({u["role"]}))
            roles_upper = {str(x).upper() for x in roles_list}
            if role_f == "STAFF":
                if roles_upper == {"STUDENT"}:
                    continue
            elif role_f and role_f not in roles_upper:
                continue
            gid = u.get("subject_gid")
            subj = self.subjects.get(gid) if gid else None
            pii_d = (subj or {}).get("pii") if isinstance((subj or {}).get("pii"), dict) else {}
            display_name = str(pii_d.get("full_name") or (subj or {}).get("full_name") or "").strip()
            school = str(pii_d.get("school") or (subj or {}).get("school") or "").strip()
            grade = (subj or {}).get("grade")
            region = (subj or {}).get("region")
            if grd_f and str(grade or "") != grd_f:
                continue
            if reg_f and reg_f not in _norm_search(str(region or "")):
                continue
            if sch_f and sch_f not in _norm_search(school):
                continue
            if needle:
                hay = _norm_search(f"{login} {display_name} {region or ''} {school}")
                if needle not in hay:
                    continue
            out.append(
                {
                    "user_id": u["user_id"],
                    "login": login,
                    "display_name": display_name,
                    "subject_gid": gid,
                    "grade": grade,
                    "region": region,
                    "school": school,
                    "role": u["role"],
                    "status": st,
                    "global_roles": roles_list,
                    "invited_by_code": u.get("invited_by_code"),
                    "created_at": u.get("created_at", datetime.now(timezone.utc)),
                }
            )
            if len(out) >= limit:
                break
        return out

    async def get_subject_profile_fields(self, gid: UUID, pii_cipher: Any = None) -> dict[str, str]:
        """Return standard profile card fields for an in-memory subject."""
        subj = self.subjects.get(gid)
        if not subj:
            return {}
        out: dict[str, str] = {}
        if subj.get("grade") is not None:
            out["grade"] = str(subj["grade"])
        if subj.get("region"):
            out["region"] = str(subj["region"])
        if subj.get("full_name"):
            out["full_name"] = str(subj["full_name"])
        pii_d = subj.get("pii") if isinstance(subj.get("pii"), dict) else {}
        for k, v in pii_d.items():
            if v is not None and str(v).strip():
                out[str(k)] = str(v).strip()
        for k in ("phone", "email", "telegram", "parent_name", "parent_phone", "school", "birth_date"):
            if subj.get(k) and k not in out:
                out[k] = str(subj[k]).strip()
        return out

    async def set_user_status(self, user_id: UUID, status_val: str) -> bool:
        """Update in-memory user status and drop active sessions if blocked/pending."""
        for u in self.users.values():
            if u["user_id"] == user_id:
                u["status"] = status_val
                if status_val != "ACTIVE":
                    dead_sids = [sid for sid, (p, _exp) in self.sessions.items() if p.user_id == user_id]
                    for sid in dead_sids:
                        self.sessions.pop(sid, None)
                return True
        return False

    async def set_user_global_role(self, user_id: UUID, role_code: str, action: str) -> list[str]:
        """Add or remove a global role in memory and demote legacy ADMIN/SUPPORT role column."""
        for u in self.users.values():
            if u["user_id"] == user_id:
                roles = set(u.get("global_roles") or set())
                if action == "remove":
                    roles.discard(role_code)
                    if u.get("role") == role_code:
                        u["role"] = next(iter(sorted(roles)), "USER")
                else:
                    roles.add(role_code)
                if "SYSTEM_ADMIN" not in roles and u.get("role") == "ADMIN":
                    u["role"] = "USER"
                if "SUPPORT" not in roles and u.get("role") == "SUPPORT":
                    u["role"] = "USER"
                u["global_roles"] = roles
                return sorted(roles)
        return []

    async def delete_user_if_clean(self, user_id: UUID) -> tuple[bool, str]:
        """Delete in-memory user only if zero facts/files exist."""
        target_login: str | None = None
        target_gid: UUID | None = None
        for login, u in self.users.items():
            if u["user_id"] == user_id:
                target_login = login
                target_gid = u.get("subject_gid")
                break
        if target_login is None:
            return False, "Пользователь не найден."
        if target_gid:
            has_facts = any(f["gid"] == target_gid for f in self.facts)
            has_files = any(f["owner_gid"] == target_gid for f in self.files.values())
            if has_facts or has_files:
                return False, "У пользователя уже есть факты или файлы — вместо удаления используйте блокировку (BLOCKED)."
            self.subjects.pop(target_gid, None)
        self.users.pop(target_login, None)
        return True, "Учётная запись удалена."

    def _inmem_blind_introspect(self, principal: HumanPrincipal, event_id: UUID | None) -> dict[str, Any]:
        local_id: str | None = None
        ev_roles: list[str] = []
        if event_id is not None:
            if principal.subject_gid is not None:
                local_id = self.rev_id_map.get((event_id, principal.subject_gid))
            ev_roles = sorted(
                r["role_code"]
                for r in self.event_roles
                if r["event_id"] == event_id and r["user_id"] == principal.user_id
            )
        return {
            "active": True,
            "local_id": local_id,
            "global_roles": sorted(principal.global_roles),
            "event_roles": ev_roles,
        }

    async def introspect_session_for_module(
        self, session_id: UUID, module_id: str, event_id: UUID | None = None
    ) -> dict[str, Any]:
        """Return blind roles/local_id for an active in-memory session."""
        principal = await self.resolve_session(session_id)
        if principal is None:
            return {"active": False, "local_id": None, "global_roles": [], "event_roles": []}
        return self._inmem_blind_introspect(principal, event_id)

    async def issue_sso_ticket(self, user_id: UUID, module_id: str, ttl_seconds: int = 30) -> str:
        """Mint an in-memory 30-second single-use SSO ticket."""
        ticket = "sso_" + secrets.token_urlsafe(24)
        self.sso_tickets[ticket] = {
            "user_id": user_id,
            "module_id": module_id,
            "expires_at": datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds),
            "used": False,
        }
        return ticket

    async def exchange_sso_ticket(
        self, ticket: str, module_id: str, event_id: UUID | None = None
    ) -> dict[str, Any]:
        """Consume a single-use in-memory SSO ticket."""
        entry = self.sso_tickets.get(ticket)
        if (
            not entry
            or entry["used"]
            or entry["module_id"] != module_id
            or entry["expires_at"] <= datetime.now(timezone.utc)
        ):
            return {"active": False, "local_id": None, "global_roles": [], "event_roles": []}
        entry["used"] = True
        for u in self.users.values():
            if u["user_id"] == entry["user_id"] and u.get("status", "ACTIVE") == "ACTIVE":
                g_roles = frozenset(u.get("global_roles") or ({u["role"]}))
                principal = HumanPrincipal(
                    user_id=u["user_id"],
                    role=u["role"],
                    subject_gid=u.get("subject_gid"),
                    global_roles=g_roles,
                    login=u.get("login", ""),
                )
                return self._inmem_blind_introspect(principal, event_id)
        return {"active": False, "local_id": None, "global_roles": [], "event_roles": []}


    async def list_subjects_for_import(self) -> list[dict[str, Any]]:
        """Return in-memory candidate list for tabular import matching."""
        login_by_gid = {u.get("subject_gid"): login for login, u in self.users.items() if u.get("subject_gid")}
        out: list[dict[str, Any]] = []
        for gid, s in self.subjects.items():
            if s.get("merged_into_gid"):
                continue
            out.append(
                {
                    "gid": gid,
                    "login": login_by_gid.get(gid, ""),
                    "full_name": s.get("full_name", "") or login_by_gid.get(gid, ""),
                    "grade": s.get("grade"),
                    "region": s.get("region"),
                }
            )
        return out

    async def record_import_batch(
        self,
        event_id: UUID | None,
        field_key: str,
        filename: str,
        total_rows: int,
        matched_rows: int,
        rejected_rows: int,
        created_by: UUID | None,
    ) -> UUID:
        """Record an in-memory import batch."""
        bid = uuid4()
        self.import_batches.insert(
            0,
            {
                "batch_id": bid,
                "event_id": event_id,
                "field_key": field_key,
                "filename": filename,
                "total_rows": total_rows,
                "matched_rows": matched_rows,
                "rejected_rows": rejected_rows,
                "created_by": created_by,
                "created_at": datetime.now(timezone.utc),
            },
        )
        return bid

    async def list_import_batches(self) -> list[dict[str, Any]]:
        """List in-memory import batches newest first."""
        return list(self.import_batches[:30])

    async def select_camp_by_rating(
        self, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None = None
    ) -> int:
        """Select in-memory subjects whose latest fact on metric_key >= min_score."""
        src_eid, raw_fk = _parse_event_scoped_metric(metric_key)
        latest_by_gid: dict[UUID, Any] = {}
        for f in self.facts:
            if f["field_key"] == raw_fk and (src_eid is None or f.get("event_id") == src_eid):
                latest_by_gid[f["gid"]] = f["value"]
        added = 0
        for gid, val in latest_by_gid.items():
            subj = self.subjects.get(gid)
            if not subj or subj.get("merged_into_gid"):
                continue
            if grade_filter is not None and subj.get("grade") != grade_filter:
                continue
            try:
                score = float(val)
            except (TypeError, ValueError):
                continue
            if score < min_score:
                continue
            await self.manual_add_subject(event_id, gid)
            if (event_id, gid) not in self.camp_applications:
                self.camp_applications[(event_id, gid)] = {
                    "event_id": event_id,
                    "gid": gid,
                    "status": "SELECTED",
                    "selection_source": "rating",
                    "questionnaire": {},
                    "docs": {},
                    "moderator_comment": "",
                    "invited_at": None,
                    "reminded_at": None,
                    "updated_at": datetime.now(timezone.utc),
                }
                added += 1
        return added

    async def add_camp_application(self, event_id: UUID, gid: UUID, source: str = "manual") -> dict[str, Any]:
        """Bind gid to camp event and ensure an in-memory camp application exists."""
        lid = await self.manual_add_subject(event_id, gid)
        if (event_id, gid) not in self.camp_applications:
            self.camp_applications[(event_id, gid)] = {
                "event_id": event_id,
                "gid": gid,
                "status": "SELECTED",
                "selection_source": source,
                "questionnaire": {},
                "docs": {},
                "moderator_comment": "",
                "invited_at": None,
                "reminded_at": None,
                "updated_at": datetime.now(timezone.utc),
            }
        return {"event_id": event_id, "local_id": lid, "status": self.camp_applications[(event_id, gid)]["status"]}

    async def list_camp_applications(self, event_id: UUID, pii_cipher: Any = None) -> list[dict[str, Any]]:
        """List in-memory camp applications keyed by local_id (no gid)."""
        out: list[dict[str, Any]] = []
        for (eid, gid), app in self.camp_applications.items():
            if eid != event_id:
                continue
            lid = self.rev_id_map.get((event_id, gid)) or await self.manual_add_subject(event_id, gid)
            subj = self.subjects.get(gid, {})
            login = next((l for l, u in self.users.items() if u.get("subject_gid") == gid), "")
            out.append(
                {
                    "local_id": lid,
                    "display_label": subj.get("full_name") or login or lid,
                    "login": login,
                    "grade": subj.get("grade"),
                    "region": subj.get("region"),
                    "status": app["status"],
                    "selection_source": app["selection_source"],
                    "questionnaire": dict(app["questionnaire"]),
                    "docs": dict(app["docs"]),
                    "moderator_comment": app["moderator_comment"],
                    "invited_at": app["invited_at"],
                    "reminded_at": app["reminded_at"],
                }
            )
        return out

    async def get_my_camp_application(self, event_id: UUID, gid: UUID) -> dict[str, Any] | None:
        """Fetch student's own in-memory camp application including participant memo."""
        app = self.camp_applications.get((event_id, gid))
        if not app:
            return None
        ev = self.events.get(event_id, {})
        cfg = ev.get("config_json") or {}
        raw_info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
        event_info = {
            k: str(raw_info.get(k, "") or "")
            for k in ("dates", "location", "packing_list", "contacts", "notes")
        }
        return {
            "event_id": event_id,
            "title": ev.get("title", "Сборы"),
            "status": app["status"],
            "questionnaire": dict(app["questionnaire"]),
            "docs": dict(app["docs"]),
            "moderator_comment": app["moderator_comment"],
            "event_info": event_info,
            "form_config": _normalize_camp_form_config(cfg.get("form_schema")),
        }

    async def send_camp_invitations(self, event_id: UUID, portal_url: str, deadline_text: str) -> int:
        """Transition SELECTED -> INVITED and record camp_invite tickets."""
        ev_title = self.events.get(event_id, {}).get("title", "Сборы")
        sent = 0
        for (eid, gid), app in self.camp_applications.items():
            if eid == event_id and app["status"] == "SELECTED":
                app["status"] = "INVITED"
                app["invited_at"] = datetime.now(timezone.utc)
                app["updated_at"] = datetime.now(timezone.utc)
                fv = {"event_title": ev_title, "portal_url": portal_url, "deadline_text": deadline_text}
                self.delivery_ticket_rows.append(
                    {
                        "gid": gid,
                        "event_id": event_id,
                        "template_id": "camp_invite",
                        "flat_vars": fv,
                    }
                )
                await self.enqueue_delivery_ticket(
                    gid=gid,
                    event_id=event_id,
                    template_id="camp_invite",
                    flat_vars=fv,
                    idempotency_key=f"camp_invite:{event_id}:{gid}",
                )
                sent += 1
        return sent

    async def send_camp_reminders(self, event_id: UUID, stale_hours: int, portal_url: str) -> int:
        """Transition stale INVITED -> REMINDED and record camp_reminder tickets."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max(0, stale_hours))
        ev_title = self.events.get(event_id, {}).get("title", "Сборы")
        sent = 0
        for (eid, gid), app in self.camp_applications.items():
            if eid == event_id and app["status"] == "INVITED" and (app["invited_at"] is None or app["invited_at"] <= cutoff):
                app["status"] = "REMINDED"
                app["reminded_at"] = datetime.now(timezone.utc)
                app["updated_at"] = datetime.now(timezone.utc)
                fv = {"event_title": ev_title, "portal_url": portal_url, "hours_left": f"{stale_hours} ч."}
                self.delivery_ticket_rows.append(
                    {
                        "gid": gid,
                        "event_id": event_id,
                        "template_id": "camp_reminder",
                        "flat_vars": fv,
                    }
                )
                await self.enqueue_delivery_ticket(
                    gid=gid,
                    event_id=event_id,
                    template_id="camp_reminder",
                    flat_vars=fv,
                    idempotency_key=f"camp_reminder:{event_id}:{gid}:{secrets.token_hex(3)}",
                )
                sent += 1
        return sent

    async def submit_camp_student_data(
        self,
        event_id: UUID,
        gid: UUID,
        action: str,
        questionnaire: dict[str, Any],
        docs: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Update student's in-memory camp application."""
        app = self.camp_applications.get((event_id, gid))
        if not app:
            return None
        app["status"] = "DECLINED" if action == "decline" else "DOCS_UPLOADED"
        app["questionnaire"] = dict(questionnaire)
        app["docs"] = dict(docs)
        app["updated_at"] = datetime.now(timezone.utc)
        return await self.get_my_camp_application(event_id, gid)

    async def moderate_camp_application(
        self, event_id: UUID, local_id: str, decision: str, comment: str, portal_url: str
    ) -> dict[str, Any] | None:
        """Approve (CONFIRMED) or reject (DOCS_REJECTED) in-memory camp application."""
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None or (event_id, gid) not in self.camp_applications:
            return None
        app = self.camp_applications[(event_id, gid)]
        new_status = "CONFIRMED" if decision == "approve" else "DOCS_REJECTED"
        app["status"] = new_status
        app["moderator_comment"] = comment.strip()
        app["updated_at"] = datetime.now(timezone.utc)
        ev_title = self.events.get(event_id, {}).get("title", "Сборы")
        tpl = "camp_confirmed" if decision == "approve" else "camp_docs_rejected"
        vars_map = {"event_title": ev_title, "portal_url": portal_url}
        if decision != "approve":
            vars_map["comment"] = comment.strip() or "Проверьте документы."
        self.delivery_ticket_rows.append({"gid": gid, "event_id": event_id, "template_id": tpl, "flat_vars": vars_map})
        return {"local_id": local_id, "status": new_status}

    async def request_camp_status_change(
        self, event_id: UUID, gid: UUID, requested_action: str, reason: str
    ) -> dict[str, Any] | None:
        """Store an explicit participation status-change request in memory."""
        app = self.camp_applications.get((event_id, gid))
        if not app:
            return None
        act = "restore" if requested_action == "restore" else "decline"
        q = dict(app.get("questionnaire") or {})
        q["_status_change_request"] = {
            "requested_action": act,
            "reason": (reason or "").strip(),
            "from_status": app["status"],
            "requested_at": datetime.now(timezone.utc).isoformat(),
        }
        app["questionnaire"] = q
        app["updated_at"] = datetime.now(timezone.utc)
        return await self.get_my_camp_application(event_id, gid)

    async def resolve_camp_status_change(
        self, event_id: UUID, local_id: str, decision: str, comment: str = ""
    ) -> dict[str, Any] | None:
        """Approve or reject a pending in-memory status change request."""
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None or (event_id, gid) not in self.camp_applications:
            return None
        app = self.camp_applications[(event_id, gid)]
        q = dict(app.get("questionnaire") or {})
        req = q.pop("_status_change_request", None)
        if decision == "approve" and isinstance(req, dict):
            if req.get("requested_action") == "decline":
                app["status"] = "DECLINED"
            elif req.get("requested_action") == "restore":
                app["status"] = "INVITED"
        app["questionnaire"] = q
        if comment.strip():
            app["moderator_comment"] = comment.strip()
        app["updated_at"] = datetime.now(timezone.utc)
        return {"local_id": local_id, "status": app["status"], "decision": decision}

    async def promote_academic_year(self) -> dict[str, int]:
        """Advance in-memory active student grades by +1 and graduate 11th graders."""
        promoted = 0
        graduated = 0
        for s in self.subjects.values():
            if s.get("merged_into_gid") or s.get("status", "ACTIVE") != "ACTIVE":
                continue
            g = s.get("grade")
            if g is None:
                continue
            if g >= 11:
                s["status"] = "GRADUATED"
                graduated += 1
            elif g < 11:
                s["grade"] = g + 1
                promoted += 1
        return {"promoted": promoted, "graduated": graduated}

    async def bulk_import_students(
        self, records: list[dict[str, Any]], default_role: str = "STUDENT", pii_cipher: Any = None
    ) -> list[dict[str, Any]]:
        """Create or update a batch of student subjects and accounts in memory."""
        _ = pii_cipher
        results: list[dict[str, Any]] = []
        legacy_role = _map_legacy_role(default_role)
        for rec in records:
            full_name = str(rec["full_name"]).strip()
            base_login = str(rec["login"]).strip().lower()
            grade = rec.get("grade")
            region = rec.get("region")
            if base_login in self.users and self.users[base_login].get("subject_gid"):
                gid = self.users[base_login]["subject_gid"]
                subj = self.subjects[gid]
                if grade is not None:
                    subj["grade"] = grade
                if region:
                    subj["region"] = region
                subj["full_name"] = full_name
                results.append(
                    {
                        "full_name": full_name,
                        "grade": grade,
                        "region": region or "",
                        "login": base_login,
                        "password": "(уже существует)",
                        "status": "UPDATED",
                    }
                )
                continue
            login = base_login
            suffix = 2
            while login in self.users:
                login = f"{base_login}_{suffix}"
                suffix += 1
            raw_pw = str(rec.get("password") or "").strip() or secrets.token_urlsafe(8)
            gid = uuid4()
            uid = uuid4()
            self.subjects[gid] = {
                "grade": grade,
                "region": region,
                "full_name": full_name,
                "school": rec.get("school"),
                "email": rec.get("email"),
                "telegram": rec.get("telegram"),
                "status": "ACTIVE",
            }
            self.users[login] = {
                "user_id": uid,
                "login": login,
                "password_hash": hash_password(raw_pw),
                "role": legacy_role,
                "subject_gid": gid,
                "global_roles": {default_role},
                "status": "ACTIVE",
                "invited_by_code": None,
                "created_at": datetime.now(timezone.utc),
            }
            results.append(
                {
                    "full_name": full_name,
                    "grade": grade,
                    "region": region or "",
                    "login": login,
                    "password": raw_pw,
                    "status": "CREATED",
                }
            )
        return results

    async def set_camp_operational_status(
        self, event_id: UUID, local_id: str, status_val: str, comment: str = ""
    ) -> dict[str, Any] | None:
        """Update in-memory operational status on camp."""
        if status_val not in {"CONFIRMED", "CHECKED_IN", "DEPARTED", "DECLINED"}:
            return None
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None or (event_id, gid) not in self.camp_applications:
            return None
        app = self.camp_applications[(event_id, gid)]
        app["status"] = status_val
        if comment.strip():
            app["moderator_comment"] = comment.strip()
        app["updated_at"] = datetime.now(timezone.utc)
        return {"local_id": local_id, "status": status_val}

    async def record_camp_score(
        self,
        event_id: UUID,
        local_id: str,
        tour_key: str,
        score: float,
        actor_user_id: UUID | None = None,
    ) -> dict[str, Any] | None:
        """Record an internal camp test score in memory."""
        ev = self.events.get(event_id)
        if not ev or ev.get("frozen"):
            return None
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None:
            return None
        clean_tour = "".join(ch for ch in tour_key.strip().lower() if ch.isalnum() or ch == "_") or "tour_1"
        field_key = f"mod.camp_training.{clean_tour}"
        self.facts = [
            f for f in self.facts if not (f["event_id"] == event_id and f["gid"] == gid and f["field_key"] == field_key)
        ]
        self.facts.append(
            {
                "event_id": event_id,
                "gid": gid,
                "field_key": field_key,
                "value": score,
                "grade_at_event": self.subjects.get(gid, {}).get("grade"),
                "recorded_by": actor_user_id,
            }
        )
        return {"local_id": local_id, "field_key": field_key, "score": score}

    async def list_camp_scores(self, event_id: UUID) -> dict[str, dict[str, Any]]:
        """Return in-memory internal camp scores and totals keyed by local_id."""
        out: dict[str, dict[str, Any]] = {}
        for f in self.facts:
            if f["event_id"] != event_id or not str(f["field_key"]).startswith("mod.camp_training."):
                continue
            lid = self.rev_id_map.get((event_id, f["gid"]))
            if not lid:
                continue
            tour = str(f["field_key"]).removeprefix("mod.camp_training.")
            val = f["value"]
            entry = out.setdefault(lid, {"tours": {}, "total": 0.0})
            entry["tours"][tour] = val
            if isinstance(val, (int, float)):
                entry["total"] = round(entry["total"] + float(val), 2)
        return out

    async def list_event_staff(self, event_id: UUID) -> list[dict[str, Any]]:
        """List staff assigned to an in-memory event."""
        uid_to_login = {u["user_id"]: login for login, u in self.users.items()}
        out = []
        for er in self.event_roles:
            if er["event_id"] == event_id:
                out.append(
                    {
                        "user_id": er["user_id"],
                        "login": uid_to_login.get(er["user_id"], "user"),
                        "role_code": er["role_code"],
                    }
                )
        return sorted(out, key=lambda x: (x["role_code"], x["login"]))

    async def remove_event_role(self, event_id: UUID, user_id: UUID, role_code: str) -> bool:
        """Remove an in-memory event role assignment."""
        before = len(self.event_roles)
        self.event_roles = [
            er
            for er in self.event_roles
            if not (er["event_id"] == event_id and er["user_id"] == user_id and er["role_code"] == role_code)
        ]
        return len(self.event_roles) < before

    async def has_event_role(
        self, user_id: UUID, event_id: UUID, allowed_roles: set[str] | None = None
    ) -> bool:
        """Check if user_id holds a staff role on event_id in memory."""
        for er in self.event_roles:
            if er["user_id"] == user_id and er["event_id"] == event_id:
                if allowed_roles is None or er["role_code"] in allowed_roles:
                    return True
        return False

    async def list_staff_events(self, user_id: UUID) -> list[dict[str, Any]]:
        """List events where user_id is assigned in self.event_roles."""
        by_event: dict[UUID, list[str]] = {}
        for er in self.event_roles:
            if er["user_id"] == user_id:
                by_event.setdefault(er["event_id"], []).append(er["role_code"])
        out: list[dict[str, Any]] = []
        for eid, roles in by_event.items():
            ev = self.events.get(eid)
            if not ev:
                continue
            out.append(
                {
                    "event_id": eid,
                    "module_id": ev["module_id"],
                    "title": ev.get("title", ev["module_id"]),
                    "status": ev.get("status", "OPEN"),
                    "frozen": ev.get("frozen_at") is not None,
                    "role_codes": sorted(set(roles)),
                }
            )
        return out

    async def get_event_info(self, event_id: UUID) -> dict[str, str]:
        """Read participant memo from in-memory event config_json['info']."""
        ev = self.events.get(event_id) or {}
        cfg = ev.get("config_json") or {}
        info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
        return {
            k: str(info.get(k, "") or "")
            for k in ("dates", "location", "packing_list", "contacts", "notes")
        }

    async def update_event_info(self, event_id: UUID, info: dict[str, str]) -> dict[str, str] | None:
        """Update participant memo inside in-memory event config_json['info']."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        clean = {
            k: str(info.get(k, "") or "").strip()
            for k in ("dates", "location", "packing_list", "contacts", "notes")
        }
        cfg = dict(ev.get("config_json") or {})
        cfg["info"] = clean
        ev["config_json"] = cfg
        return clean

    async def register_file_record(
        self,
        file_id: UUID,
        file_class: str,
        owner_gid: UUID,
        event_id: UUID,
        storage_key: str,
        mime_type: str,
        size_bytes: int,
        is_encrypted: bool,
        key_version: int | None,
        ttl_days: int | None = None,
    ) -> UUID:
        """Persist a FileVaultDriver object record in memory."""
        self.files[file_id] = {
            "file_id": file_id,
            "file_class": file_class,
            "owner_gid": owner_gid,
            "event_id": event_id,
            "storage_key": storage_key,
            "mime_type": mime_type,
            "size_bytes": size_bytes,
            "is_encrypted": is_encrypted,
            "key_version": key_version,
            "ttl_days": ttl_days,
        }
        return file_id

    async def get_file_record(self, file_id: UUID) -> dict[str, Any] | None:
        """Fetch an in-memory file record by file_id."""
        rec = self.files.get(file_id)
        return dict(rec) if rec else None

    async def find_reusable_student_docs(
        self, gid: UUID, reusable_keys: list[str], exclude_event_id: UUID | None = None
    ) -> dict[str, dict[str, Any]]:
        """Find most recent valid previously uploaded files in memory for this student matching reusable_keys."""
        wanted = {_normalize_reusable_doc_key(k) for k in reusable_keys if _normalize_reusable_doc_key(k)}
        if not wanted:
            return {}
        now = datetime.now(timezone.utc)
        found: dict[str, dict[str, Any]] = {}
        apps = [
            (eid, app)
            for (eid, agid), app in self.camp_applications.items()
            if agid == gid and (exclude_event_id is None or eid != exclude_event_id)
        ]
        apps.sort(key=lambda pair: pair[1].get("updated_at") or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        for eid, app in apps:
            docs = app.get("docs") or {}
            if not docs:
                continue
            ev = self.events.get(eid, {})
            cfg = ev.get("config_json") or {}
            fcfg = _normalize_camp_form_config(cfg.get("form_schema"))
            slot_to_rk = {d["key"]: d.get("reusable_key", "") for d in fcfg.get("documents", [])}
            for slot_key, dval in docs.items():
                if not isinstance(dval, dict) or not dval.get("file_id"):
                    continue
                rk = _normalize_reusable_doc_key(dval.get("reusable_key") or slot_to_rk.get(slot_key, ""))
                if not rk and slot_key == "passport_scan":
                    rk = "passport"
                if not rk or rk not in wanted or rk in found:
                    continue
                try:
                    fid = UUID(str(dval["file_id"]))
                except ValueError:
                    continue
                frec = self.files.get(fid)
                if not frec or frec.get("owner_gid") != gid:
                    continue
                exp = frec.get("expires_at")
                if exp is not None and exp <= now:
                    continue
                upd = app.get("updated_at")
                found[rk] = {
                    "file_id": str(fid),
                    "filename": str(dval.get("filename") or f"{rk}.pdf"),
                    "mime": str(frec.get("mime_type") or dval.get("mime") or "application/octet-stream"),
                    "size_bytes": int(frec.get("size_bytes") or dval.get("size_bytes") or 0),
                    "source_event_title": str(ev.get("title") or "Предыдущие сборы"),
                    "updated_at": upd.strftime("%d.%m.%Y") if hasattr(upd, "strftime") else "",
                }
                if len(found) == len(wanted):
                    return found
        return found

    async def is_file_linked_to_camp(self, event_id: UUID, file_id: UUID, owner_gid: UUID | None = None) -> bool:
        """Return True if file_id is referenced in any in-memory camp application for event_id."""
        fid_s = str(file_id)
        for (eid, agid), app in self.camp_applications.items():
            if eid != event_id:
                continue
            if owner_gid is not None and agid != owner_gid:
                continue
            for dval in (app.get("docs") or {}).values():
                if isinstance(dval, dict) and str(dval.get("file_id") or "") == fid_s:
                    return True
        return False

    async def get_field_descriptions(self) -> dict[str, str]:
        """Return field_key -> description map from in-memory field_registry."""
        return {k: item.description for k, item in self.field_registry.items()}

    async def list_available_rating_metrics(self) -> list[dict[str, Any]]:
        """List all selectable score columns in memory: per-event works/probniks, camp plusniks (live counts), ratings, and standalone facts."""
        out: list[dict[str, Any]] = []
        seen_fk: set[str] = set()
        ev_stats: dict[tuple[UUID | None, str], dict[str, Any]] = {}
        for idx, f in enumerate(self.facts):
            val = f.get("value")
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                continue
            eid = f.get("event_id")
            fk = str(f["field_key"])
            entry = ev_stats.setdefault((eid, fk), {"gids": set(), "last_idx": idx})
            entry["gids"].add(f["gid"])
            entry["last_idx"] = idx
        for (eid, fk), info in sorted(ev_stats.items(), key=lambda kv: -kv[1]["last_idx"]):
            cnt = len(info["gids"])
            desc = self.field_registry[fk].description if fk in self.field_registry else fk
            if eid is not None and eid in self.events:
                ev = self.events[eid]
                if ev.get("is_archived") or (ev.get("config_json") or {}).get("archived"):
                    continue
                mid = str(ev.get("module_id") or "")
                if mid == "camp" and fk.startswith("mod.camp_plusnik."):
                    continue
                ev_title = str(ev.get("title") or "").strip()
                if mid == "rating":
                    comp_key = fk
                    cat = "rating"
                    lbl = f"{ev_title} ({cnt} чел.)"
                else:
                    comp_key = f"ev:{eid}:{fk}"
                    cat = "works" if mid in {"works", "probnik"} else "other"
                    base_label = f"{ev_title} — {desc}" if (ev_title and ev_title.lower() not in desc.lower()) else (ev_title or desc)
                    lbl = f"{base_label} ({cnt} чел.)"
            else:
                comp_key = fk
                cat = "other"
                lbl = f"{desc} ({cnt} чел.)"
            if comp_key not in seen_fk:
                out.append({
                    "field_key": comp_key,
                    "label": lbl,
                    "count": cnt,
                    "participants_count": cnt,
                    "category": cat,
                    "latest_at": "",
                })
                seen_fk.add(comp_key)

        for eid, ev in self.events.items():
            if ev.get("module_id") != "camp" or ev.get("is_archived") or (ev.get("config_json") or {}).get("archived"):
                continue
            pl = (ev.get("config_json") or {}).get("plusnik") or {}
            if not (pl.get("sheets") or []):
                continue
            lid_to_gid = {str(lid): g for (e_k, lid), g in self.id_map.items() if e_k == eid}
            ev_hex = str(eid).replace("-", "")[:12]
            c_title = str(ev.get("title") or "Сборы")
            all_scores = _compute_plusnik_scores_from_cfg(pl, lid_to_gid, None)
            all_fk = f"mod.camp_plusnik.{ev_hex}.all"
            if all_fk not in seen_fk:
                out.append({
                    "field_key": all_fk,
                    "label": f"{c_title} — Плюсник (все листики) ({len(all_scores)} чел.)",
                    "count": len(all_scores),
                    "participants_count": len(all_scores),
                    "category": "camp",
                    "latest_at": "",
                })
                seen_fk.add(all_fk)
            for sg in _normalize_plusnik_sheet_groups(pl):
                sg_scores = _compute_plusnik_scores_from_cfg(pl, lid_to_gid, str(sg["group_id"]))
                sg_fk = f"mod.camp_plusnik.{ev_hex}.grp.{sg['group_id']}"
                if sg_fk not in seen_fk:
                    out.append({
                        "field_key": sg_fk,
                        "label": f"{c_title} — Плюсник: {sg['name']} ({len(sg_scores)} чел.)",
                        "count": len(sg_scores),
                        "participants_count": len(sg_scores),
                        "category": "camp",
                        "latest_at": "",
                    })
                    seen_fk.add(sg_fk)
        return out


    async def preview_camp_by_rating(
        self,
        session_id: UUID,
        event_id: UUID,
        metric_key: str,
        min_score: float,
        grade_filter: int | None = None,
        pii_cipher: Any = None,
    ) -> list[dict[str, Any]]:
        """Preview in-memory candidates meeting metric_key >= min_score."""
        src_eid, raw_fk = _parse_event_scoped_metric(metric_key)
        latest_by_gid: dict[UUID, Any] = {}
        for f in self.facts:
            if f["field_key"] == raw_fk and (src_eid is None or f.get("event_id") == src_eid):
                latest_by_gid[f["gid"]] = f["value"]
        gid_to_login = {u.get("subject_gid"): login for login, u in self.users.items() if u.get("subject_gid")}
        candidates: list[dict[str, Any]] = []
        for gid, val in latest_by_gid.items():
            existing_app = self.camp_applications.get((event_id, gid))
            subj = self.subjects.get(gid)
            if not subj or subj.get("merged_into_gid") or subj.get("status") == "MERGED":
                continue
            if grade_filter is not None and subj.get("grade") != grade_filter:
                continue
            try:
                score = float(val)
            except (TypeError, ValueError):
                continue
            if score < min_score:
                continue
            name = str(subj.get("full_name", "") or "").strip()
            login = str(gid_to_login.get(gid, "") or "").strip()
            label = f"{name} ({login})" if (name and login) else (name or login or "Участник")
            candidates.append(
                {
                    "pick_uid": self._mint_pick_uid(session_id, gid),
                    "display_label": label,
                    "grade": subj.get("grade"),
                    "region": subj.get("region"),
                    "score": score,
                    "already_in_camp": existing_app is not None,
                    "camp_status": str(existing_app.get("status") or "") if existing_app else "",
                }
            )
        candidates.sort(key=lambda x: (-x["score"], x["display_label"]))
        return candidates

    async def get_camp_headcount(self, event_id: UUID, pii_cipher: Any = None, *, now_local: datetime | None = None, meal_cutoffs: dict[str, str] | None = None) -> dict[str, Any]:
        """Compute on-site headcount (students + staff) and day-by-day meal forecast."""
        apps = await self.list_camp_applications(event_id, pii_cipher=pii_cipher)
        staff_rows = await self.list_event_staff(event_id)
        ev = self.events.get(event_id) or {}
        cfg = ev.get("config_json") or {}
        return _build_headcount_report(cfg, apps, staff_rows, now_local=now_local, meal_cutoffs=meal_cutoffs)

    async def update_camp_headcount_dates(self, event_id: UUID, start_date: str, end_date: str) -> bool:
        """Update forecast start/end dates for camp headcount and meals."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        cfg = dict(ev.get("config_json") or {})
        hc = dict(cfg.get("headcount") or {})
        hc["start_date"] = start_date.strip()[:10]
        hc["end_date"] = end_date.strip()[:10]
        cfg["headcount"] = hc
        ev["config_json"] = cfg
        return True

    async def update_camp_headcount_person(
        self, event_id: UUID, kind: str, person_key: str, payload: dict[str, Any]
    ) -> bool:
        """Update arrival/departure schedule, on-site flag, and dietary note for a person."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        if kind == "student" and payload.get("status") in {"CONFIRMED", "CHECKED_IN", "DEPARTED", "DECLINED"}:
            await self.set_camp_operational_status(event_id, person_key, str(payload["status"]), "")
        cfg = dict(ev.get("config_json") or {})
        hc = dict(cfg.get("headcount") or {})
        bucket_name = "students" if kind == "student" else "staff"
        bucket = dict(hc.get(bucket_name) or {})
        entry = dict(bucket.get(person_key) or {})
        for k in ("arrival_date", "arrival_slot", "departure_date", "departure_slot"):
            if k in payload:
                entry[k] = str(payload[k] or "").strip()
        if kind == "student" and "dietary" in payload:
            entry["dietary_override"] = str(payload["dietary"] or "").strip()
        if kind == "staff":
            if "on_site" in payload:
                entry["on_site"] = bool(payload["on_site"])
            if "dietary" in payload:
                entry["dietary"] = str(payload["dietary"] or "").strip()
        bucket[person_key] = entry
        hc[bucket_name] = bucket
        cfg["headcount"] = hc
        ev["config_json"] = cfg
        return True

    async def get_camp_schedule(self, event_id: UUID) -> list[dict[str, Any]]:
        """Return in-memory camp lesson schedule slots sorted by day, time, and group."""
        ev = self.events.get(event_id) or {}
        slots = list((ev.get("config_json") or {}).get("schedule") or [])
        slots.sort(key=lambda s: (str(s.get("day", "")), str(s.get("time_range", "")), str(s.get("group_name", ""))))
        return slots

    async def upsert_camp_schedule_slot(
        self,
        event_id: UUID,
        day: str,
        time_range: str,
        group_name: str,
        subject: str,
        teacher: str = "",
        room: str = "",
        note: str = "",
        slot_id: str = "",
    ) -> dict[str, Any]:
        """Create or update an in-memory camp schedule slot."""
        ev = self.events[event_id]
        cfg = ev.setdefault("config_json", {})
        sid = slot_id.strip() or f"slot_{uuid4().hex[:8]}"
        item = {
            "slot_id": sid,
            "day": day.strip(),
            "time_range": time_range.strip(),
            "group_name": group_name.strip(),
            "subject": subject.strip(),
            "teacher": teacher.strip(),
            "room": room.strip(),
            "note": note.strip(),
        }
        slots = [s for s in (cfg.get("schedule") or []) if s.get("slot_id") != sid]
        slots.append(item)
        cfg["schedule"] = slots
        return item

    async def delete_camp_schedule_slot(self, event_id: UUID, slot_id: str) -> bool:
        """Delete an in-memory camp schedule slot by slot_id."""
        ev = self.events.get(event_id)
        if ev is None:
            return False
        cfg = ev.setdefault("config_json", {})
        before = list(cfg.get("schedule") or [])
        after = [s for s in before if s.get("slot_id") != slot_id]
        cfg["schedule"] = after
        return len(after) < len(before)

    async def list_camp_groups(self, event_id: UUID) -> list[dict[str, Any]]:
        """Return in-memory study group definitions for a camp event."""
        ev = self.events.get(event_id) or {}
        return list((ev.get("config_json") or {}).get("study_groups") or [])

    async def save_camp_group(
        self,
        event_id: UUID,
        name: str,
        curator: str = "",
        room: str = "",
        note: str = "",
        group_id: str = "",
    ) -> dict[str, Any]:
        """Create or update an in-memory study group definition."""
        ev = self.events[event_id]
        cfg = ev.setdefault("config_json", {})
        gid_key = group_id.strip() or f"grp_{uuid4().hex[:8]}"
        item = {
            "group_id": gid_key,
            "name": name.strip(),
            "curator": curator.strip(),
            "room": room.strip(),
            "note": note.strip(),
        }
        groups = [g for g in (cfg.get("study_groups") or []) if g.get("group_id") != gid_key]
        groups.append(item)
        cfg["study_groups"] = groups
        return item

    async def delete_camp_group(self, event_id: UUID, group_id: str) -> bool:
        """Delete an in-memory study group definition by group_id."""
        ev = self.events.get(event_id)
        if ev is None:
            return False
        cfg = ev.setdefault("config_json", {})
        before = list(cfg.get("study_groups") or [])
        after = [g for g in before if g.get("group_id") != group_id]
        cfg["study_groups"] = after
        return len(after) < len(before)

    async def resolve_local_id_to_gid(self, event_id: UUID, local_id: str) -> UUID | None:
        """Resolve an in-memory event-scoped local_id back to its global subject gid."""
        return self.id_map.get((event_id, local_id))

    async def user_has_event_access_to_subject(self, user_id: UUID, gid: UUID) -> bool:
        """Return True if user_id is assigned as staff on any in-memory event where gid participates."""
        for er in self.event_roles:
            if er.get("user_id") == user_id and (er.get("event_id"), gid) in self.rev_id_map:
                return True
        return False

    async def get_student_dossier(
        self, gid: UUID, pii_cipher: Any = None, include_full: bool = False
    ) -> dict[str, Any] | None:
        """Build brief or full in-memory student dossier including events, scores, parents, and roommate history."""
        subj = self.subjects.get(gid)
        if subj is None:
            return None
        login = next((l for l, u in self.users.items() if u.get("subject_gid") == gid), "")
        pii: dict[str, Any] = {
            k: str(subj.get(k) or "").strip()
            for k in ("full_name", "birth_date", "school", "phone", "email", "telegram", "parent_name", "parent_phone", "notes", "_updated_at")
            if subj.get(k)
        }
        linked_parents: list[dict[str, Any]] = []
        for rel in getattr(self, "subject_relations", []):
            if rel.get("subject_gid") == gid:
                p_login = next((l for l, u in self.users.items() if u["user_id"] == rel.get("user_id")), "")
                linked_parents.append({"login": p_login, "relation_type": rel.get("relation_type", "PARENT")})

        facts_by_ev: dict[UUID, list[dict[str, Any]]] = {}
        for f in self.facts:
            if f.get("gid") == gid:
                facts_by_ev.setdefault(f["event_id"], []).append(
                    {
                        "field_key": f["field_key"],
                        "value": f["value"],
                        "recorded_at": str(f.get("recorded_at", ""))[:16],
                    }
                )

        events_history: list[dict[str, Any]] = []
        roommate_history: list[dict[str, Any]] = []
        documents: list[dict[str, Any]] = []
        staff_notes: list[dict[str, Any]] = []

        for eid, ev in self.events.items():
            lid = self.rev_id_map.get((eid, gid))
            if lid is None:
                continue
            cfg = ev.get("config_json") or {}
            info = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
            app = self.camp_applications.get((eid, gid)) or {}
            sheet_vals = (cfg.get("sheet_values") or {}).get(lid, {})
            room = str(sheet_vals.get("room") or "").strip()
            study_group = str(sheet_vals.get("study_group") or "").strip()
            q_json = app.get("questionnaire") or {}
            if not pii.get("parent_phone") and q_json.get("parent_phone"):
                pii["parent_phone"] = str(q_json.get("parent_phone"))
            events_history.append(
                {
                    "event_id": eid,
                    "title": ev.get("title", ev["module_id"]),
                    "module_id": ev["module_id"],
                    "event_dates": str(info.get("dates") or "").strip(),
                    "local_id": lid,
                    "status": app.get("status") or "PARTICIPANT",
                    "study_group": study_group,
                    "room": room,
                    "scores": facts_by_ev.get(eid, []),
                }
            )
            if include_full:
                if app.get("moderator_comment"):
                    staff_notes.append({"event_title": ev.get("title", ""), "note": app["moderator_comment"]})
                if sheet_vals.get("notes"):
                    staff_notes.append({"event_title": ev.get("title", ""), "note": str(sheet_vals["notes"])})
                for dk, dv in (app.get("docs") or {}).items():
                    if isinstance(dv, dict) and dv.get("file_id"):
                        documents.append(
                            {
                                "event_id": eid,
                                "event_title": ev.get("title", ""),
                                "doc_key": dk,
                                "file_id": dv["file_id"],
                                "filename": dv.get("filename") or dk,
                            }
                        )
                if room:
                    mate_names: list[str] = []
                    for other_lid, cells in (cfg.get("sheet_values") or {}).items():
                        if other_lid != lid and str((cells or {}).get("room") or "").strip() == room:
                            other_gid = self.id_map.get((eid, other_lid))
                            other_subj = self.subjects.get(other_gid) if other_gid else None
                            other_name = str((other_subj or {}).get("full_name") or "").strip()
                            other_login = next((l for l, u in self.users.items() if u.get("subject_gid") == other_gid), "")
                            mate_names.append(other_name or other_login or other_lid)
                    roommate_history.append(
                        {
                            "event_id": eid,
                            "title": ev.get("title", ""),
                            "event_dates": str(info.get("dates") or "").strip(),
                            "room": room,
                            "roommates": mate_names,
                        }
                    )

        return {
            "gid": gid,
            "login": login,
            "grade": subj.get("grade"),
            "region": subj.get("region") or "",
            "status": subj.get("status", "ACTIVE"),
            "pii": pii,
            "linked_parents": linked_parents,
            "events_history": events_history,
            "roommate_history": roommate_history if include_full else [],
            "documents": documents if include_full else [],
            "staff_notes": staff_notes if include_full else [],
        }

    async def update_student_pii_card(
        self,
        gid: UUID,
        updates: dict[str, Any],
        grade: int | None = None,
        region: str | None = None,
        pii_cipher: Any = None,
    ) -> bool:
        """Update in-memory subject PII fields, grade, and region."""
        subj = self.subjects.get(gid)
        if subj is None:
            return False
        if grade is not None:
            subj["grade"] = grade
        if region is not None:
            subj["region"] = region
        pii_d = subj.get("pii") if isinstance(subj.get("pii"), dict) else None
        for k, v in updates.items():
            if v is not None:
                clean_v = str(v).strip()
                subj[k] = clean_v
                if pii_d is not None:
                    pii_d[k] = clean_v
        return True

    async def update_event_settings(
        self,
        event_id: UUID,
        start_date: str = "",
        end_date: str = "",
        dates_label: str = "",
        metric_key: str = "",
        title: str = "",
    ) -> bool:
        """Update in-memory event title, dates, and optional default metric key."""
        ev = self.events.get(event_id)
        if ev is None:
            return False
        if title.strip():
            ev["title"] = title.strip()[:200]
        cfg = ev.setdefault("config_json", {})
        info = cfg.setdefault("info", {})
        if start_date.strip():
            info["start_date"] = start_date.strip()
        if end_date.strip():
            info["end_date"] = end_date.strip()
        if dates_label.strip():
            info["dates"] = dates_label.strip()
        elif start_date.strip():
            info["dates"] = f"{start_date.strip()} — {end_date.strip()}" if end_date.strip() and end_date.strip() != start_date.strip() else start_date.strip()
        if metric_key.strip():
            cfg["default_metric_key"] = metric_key.strip()
        return True

    async def get_work_tasks_and_scores(self, event_id: UUID) -> dict[str, Any]:
        """Return tasks, per-participant task scores, and default metric key for an in-memory work event."""
        ev = self.events.get(event_id) or {}
        cfg = ev.get("config_json") or {}
        return {
            "tasks": list(cfg.get("tasks") or []),
            "scores": dict(cfg.get("task_scores") or {}),
            "metric_key": str(cfg.get("default_metric_key") or "").strip(),
        }

    async def save_work_tasks(self, event_id: UUID, tasks: list[dict[str, Any]], metric_key: str = "") -> None:
        """Persist task definitions and optional metric_key in an in-memory event."""
        ev = self.events[event_id]
        cfg = ev.setdefault("config_json", {})
        cfg["tasks"] = tasks
        if metric_key.strip():
            cfg["default_metric_key"] = metric_key.strip()

    async def add_work_task(self, event_id: UUID, label: str = "", max_score: float = 10.0) -> dict[str, Any]:
        """Append a single task column to an in-memory work event."""
        ev = self.events[event_id]
        cfg = ev.setdefault("config_json", {})
        tasks = list(cfg.get("tasks") or [])
        idx = len(tasks) + 1
        lbl = label.strip() or f"З{idx}"
        try:
            mx = max(0.0, float(max_score))
        except (TypeError, ValueError):
            mx = 10.0
        task = {"task_id": f"t_{uuid4().hex[:6]}", "label": lbl, "max_score": mx}
        tasks.append(task)
        cfg["tasks"] = tasks
        return task

    async def set_work_task_score(
        self,
        event_id: UUID,
        local_id: str,
        task_id: str,
        score: float | None,
        actor: str,
    ) -> dict[str, Any]:
        """Set a participant's score on an in-memory work task, recompute sum, and sync to core.facts."""
        ev = self.events.get(event_id)
        if ev is None:
            return {"total": 0.0, "metric_key": ""}
        now_iso = datetime.now(timezone.utc).isoformat()
        cfg = ev.setdefault("config_json", {})
        tscores = cfg.setdefault("task_scores", {})
        st = tscores.setdefault(local_id, {})
        if score is None:
            st.pop(task_id, None)
        else:
            st[task_id] = round(float(score), 2)
        total = round(sum(float(v) for v in st.values()), 2)
        metric_key = str(cfg.get("default_metric_key") or f"mod.{ev['module_id']}.ev_{str(event_id)[:8]}_score")
        cfg["default_metric_key"] = metric_key
        gid_val = self.id_map.get((event_id, local_id))
        if gid_val is not None:
            await self.write_fact(
                gid=gid_val,
                event_id=event_id,
                field_key=metric_key,
                value=total,
                idempotency_key=f"work-{event_id}-{local_id}-{total}-{now_iso}",
                created_by=actor,
            )
        return {"total": total, "metric_key": metric_key}

    async def get_event_config(self, event_id: UUID) -> dict[str, Any]:
        """Return raw JSON config dict for an event from in-memory store."""
        ev = self.events.get(event_id)
        if not ev:
            return {}
        return dict(ev.get("config_json") or {})

    async def save_event_config(self, event_id: UUID, cfg: dict[str, Any]) -> None:
        """Persist raw JSON config dict for an event in in-memory store."""
        ev = self.events.get(event_id)
        if ev is not None:
            ev["config_json"] = dict(cfg)

    async def migrate_module_id(self, old_module_id: str, new_module_id: str) -> dict[str, int]:
        """Idempotently migrate events, field_registry, facts, configs, and settings in-memory."""
        stats = {"events": 0, "fields": 0, "facts": 0, "configs": 0, "modules_removed": 0}
        if not old_module_id or not new_module_id or old_module_id == new_module_id:
            return stats
        old_prefix = f"mod.{old_module_id}."
        new_prefix = f"mod.{new_module_id}."

        if old_module_id in self.modules:
            ver, manifest, key_hash = self.modules.pop(old_module_id)
            if new_module_id not in self.modules:
                new_mf = _replace_module_refs_in_obj(manifest, old_module_id, new_module_id)
                if isinstance(new_mf, dict):
                    new_mf["module_id"] = new_module_id
                self.modules[new_module_id] = (ver, new_mf, key_hash)
            stats["modules_removed"] = 1

        for ev in self.events.values():
            if ev.get("module_id") == old_module_id:
                ev["module_id"] = new_module_id
                stats["events"] += 1
            cfg = ev.get("config_json") or {}
            new_cfg = _replace_module_refs_in_obj(cfg, old_module_id, new_module_id)
            if new_cfg != cfg:
                ev["config_json"] = new_cfg
                stats["configs"] += 1

        key_renames: dict[str, str] = {}
        for fkey, item in list(self.field_registry.items()):
            if item.owner_module == old_module_id or fkey.startswith(old_prefix):
                new_key = (
                    new_prefix + fkey[len(old_prefix):]
                    if fkey.startswith(old_prefix)
                    else fkey
                )
                if new_key != fkey:
                    key_renames[fkey] = new_key
                    self.field_registry.pop(fkey, None)
                if new_key not in self.field_registry:
                    self.field_registry[new_key] = FieldCatalogItem(
                        field_key=new_key,
                        namespace=item.namespace,
                        owner_module=new_module_id,
                        data_type=item.data_type,
                        visibility=item.visibility,
                        description=item.description,
                    )
                else:
                    existing_item = self.field_registry[new_key]
                    self.field_registry[new_key] = FieldCatalogItem(
                        field_key=existing_item.field_key,
                        namespace=existing_item.namespace,
                        owner_module=new_module_id,
                        data_type=existing_item.data_type,
                        visibility=existing_item.visibility,
                        description=existing_item.description,
                    )
                stats["fields"] += 1

        if key_renames:
            for fact in self.facts:
                old_fk = fact.get("field_key")
                if old_fk in key_renames:
                    fact["field_key"] = key_renames[old_fk]
                    stats["facts"] += 1
            for batch in self.import_batches:
                old_fk = batch.get("field_key")
                if old_fk in key_renames:
                    batch["field_key"] = key_renames[old_fk]

        for ticket in self.sso_tickets.values():
            if ticket.get("module_id") == old_module_id:
                ticket["module_id"] = new_module_id

        mod_names = self.site_settings.get("module_names")
        if isinstance(mod_names, dict) and old_module_id in mod_names:
            old_val = mod_names.pop(old_module_id)
            if new_module_id not in mod_names and old_val:
                mod_names[new_module_id] = old_val

        return stats

    async def get_camp_timetable(self, event_id: UUID) -> dict[str, Any]:
        """Return template-driven matrix timetable from in-memory config_json."""
        ev = self.events.get(event_id) or {}
        tt = (ev.get("config_json") or {}).get("timetable")
        return {"days": dict(tt.get("days") or {})} if isinstance(tt, dict) else {"days": {}}

    async def init_camp_timetable_day(
        self,
        event_id: UUID,
        day_key: str,
        day_label: str = "",
        pairs_count: int = 5,
        pair_times: list[str] | None = None,
    ) -> dict[str, Any]:
        """Initialize or reset an in-memory camp timetable day from the customizable template."""
        ev = self.events[event_id]
        cfg = ev.setdefault("config_json", {})
        dk = day_key.strip() or "День 1"
        day_obj = {
            "label": day_label.strip() or dk,
            "rows": _build_default_timetable_rows(pairs_count=pairs_count, pair_times=pair_times),
        }
        cfg.setdefault("timetable", {"days": {}}).setdefault("days", {})[dk] = day_obj
        return day_obj

    async def update_camp_timetable_cell(
        self,
        event_id: UUID,
        day_key: str,
        row_id: str,
        group_name: str,
        subject: str,
        teacher: str = "",
        room: str = "",
        span: int = 1,
    ) -> dict[str, Any]:
        """Update one (row, group) cell with optional colspan in the camp timetable matrix in memory."""
        sp = max(1, min(20, int(span or 1)))
        cell = {"subject": subject.strip(), "teacher": teacher.strip(), "room": room.strip(), "span": sp}
        ev = self.events.get(event_id)
        if ev:
            day_obj = (ev.get("config_json") or {}).get("timetable", {}).get("days", {}).get(day_key)
            if day_obj:
                for r in day_obj.get("rows") or []:
                    if r.get("row_id") == row_id:
                        r.setdefault("cells", {})[group_name.strip()] = cell
                        break
        return cell

    async def update_camp_timetable_row(
        self,
        event_id: UUID,
        day_key: str,
        row_id: str = "",
        kind: str = "pair",
        label: str = "",
        time_str: str = "",
        title: str = "",
        delete: bool = False,
        action: str = "",
        insert_at: int | None = None,
    ) -> bool:
        """Add, reorder, update, or delete a row in a camp timetable day in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        day_obj = (ev.get("config_json") or {}).get("timetable", {}).get("days", {}).get(day_key)
        if not day_obj:
            return False
        rows = day_obj.setdefault("rows", [])
        if delete and row_id:
            day_obj["rows"] = [r for r in rows if r.get("row_id") != row_id]
        elif action in {"move_up", "move_down"} and row_id:
            idx = next((i for i, r in enumerate(rows) if r.get("row_id") == row_id), -1)
            if action == "move_up" and idx > 0:
                rows[idx - 1], rows[idx] = rows[idx], rows[idx - 1]
            elif action == "move_down" and 0 <= idx < len(rows) - 1:
                rows[idx], rows[idx + 1] = rows[idx + 1], rows[idx]
        elif row_id:
            for r in rows:
                if r.get("row_id") == row_id:
                    r["label"] = label.strip()
                    r["time"] = time_str.strip()
                    r["title"] = title.strip()
                    break
        else:
            new_row = {
                "row_id": f"r_{uuid4().hex[:6]}",
                "kind": "common" if kind == "common" else "pair",
                "label": label.strip(),
                "time": time_str.strip(),
                "title": title.strip(),
                "cells": {},
            }
            if insert_at is not None and 0 <= int(insert_at) <= len(rows):
                rows.insert(int(insert_at), new_row)
            else:
                rows.append(new_row)
        return True

    async def get_camp_plusnik(self, event_id: UUID) -> dict[str, Any]:
        """Return olympiad plusnik sheets, sheet_groups, and marks in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return {"sheets": [], "sheet_groups": _normalize_plusnik_sheet_groups({}), "marks": {}}
        pl = (ev.get("config_json") or {}).get("plusnik") or {}
        return {
            "sheets": list(pl.get("sheets") or []),
            "sheet_groups": _normalize_plusnik_sheet_groups(pl),
            "marks": dict(pl.get("marks") or {}),
        }

    async def create_camp_plusnik_sheet(
        self,
        event_id: UUID,
        title: str,
        problems_count: int = 6,
        group_name: str = "",
        problem_labels: list[str] | None = None,
        date_str: str = "",
        default_max: float = 1.0,
        sheet_group_id: str = "",
    ) -> dict[str, Any]:
        """Create a new problem sheet inside the camp plusnik in memory."""
        sid = f"sh_{uuid4().hex[:8]}"
        probs = (
            [str(x).strip() for x in problem_labels if str(x).strip()]
            if problem_labels
            else [str(i) for i in range(1, max(1, min(30, int(problems_count))) + 1)]
        )
        try:
            dmax = max(0.1, float(default_max))
        except (TypeError, ValueError):
            dmax = 1.0
        ev = self.events.get(event_id)
        sgid = sheet_group_id.strip()
        if ev is not None:
            cfg = ev.setdefault("config_json", {})
            pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
            sg_list = _normalize_plusnik_sheet_groups(pl)
            pl["sheet_groups"] = sg_list
            valid_sg = {g["group_id"] for g in sg_list}
            if sgid not in valid_sg:
                sgid = _default_plusnik_sheet_group_id(pl)
        else:
            sgid = sgid or "sg_default"
        sheet = {
            "sheet_id": sid,
            "title": title.strip() or "Листок",
            "group_name": group_name.strip(),
            "sheet_group_id": sgid,
            "date": date_str.strip() or datetime.now(timezone.utc).strftime("%d.%m.%Y"),
            "default_max": dmax,
            "problem_max": {},
            "problems": probs,
        }
        if ev is not None:
            pl.setdefault("sheets", []).append(sheet)
            pl.setdefault("marks", {})[sid] = {}
        return sheet

    async def add_camp_plusnik_problem(
        self,
        event_id: UUID,
        sheet_id: str,
        label: str = "",
        max_score: float = 1.0,
    ) -> dict[str, Any] | None:
        """Append a new problem column to an existing in-memory plusnik sheet."""
        ev = self.events[event_id]
        cfg = ev.setdefault("config_json", {})
        pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
        target = None
        for sh in pl.get("sheets") or []:
            if sh.get("sheet_id") == sheet_id:
                target = sh
                break
        if target is None:
            return None
        probs = list(target.get("problems") or [])
        lbl = label.strip() or str(len(probs) + 1)
        while lbl in probs:
            lbl = f"{lbl}'"
        probs.append(lbl)
        target["problems"] = probs
        pmax = dict(target.get("problem_max") or {})
        try:
            mx = max(0.1, float(max_score))
        except (TypeError, ValueError):
            mx = float(target.get("default_max") or 1.0)
        pmax[lbl] = mx
        target["problem_max"] = pmax
        return target

    async def set_camp_plusnik_mark(
        self,
        event_id: UUID,
        sheet_id: str,
        local_id: str,
        problem: str,
        mark: str,
        graded_by: str,
    ) -> dict[str, Any]:
        """Record an in-memory plusnik mark (symbol or numeric) and sync sheet total to core.facts."""
        ev = self.events[event_id]
        cfg = ev.setdefault("config_json", {})
        pl = cfg.setdefault("plusnik", {"sheets": [], "marks": {}})
        now_iso = datetime.now(timezone.utc).isoformat()
        sheet_title = sheet_id
        target_sh: dict[str, Any] = {}
        for sh in pl.get("sheets") or []:
            if sh.get("sheet_id") == sheet_id:
                target_sh = sh
                sheet_title = str(sh.get("title") or sheet_id)
                break
        clean_mark, val = _parse_plusnik_mark_value(mark, _sheet_problem_max(target_sh, problem))
        sheet_marks = pl.setdefault("marks", {}).setdefault(sheet_id, {})
        stu_marks = sheet_marks.setdefault(local_id, {})
        if clean_mark:
            stu_marks[problem] = {"mark": clean_mark, "by": graded_by, "at": now_iso}
        else:
            stu_marks.pop(problem, None)
        total = round(
            sum(_parse_plusnik_mark_value(str(v.get("mark", "")), _sheet_problem_max(target_sh, str(pk)))[1] for pk, v in stu_marks.items()),
            2,
        )
        max_total = round(sum(_sheet_problem_max(target_sh, str(p)) for p in (target_sh.get("problems") or [])), 2)
        det_totals = _compute_plusnik_totals_detailed(pl)
        ev_hex = str(event_id).replace("-", "")[:12]
        gid_val = self.id_map.get((event_id, local_id))
        if gid_val is not None:
            await self.write_fact(
                gid=gid_val,
                event_id=event_id,
                field_key=f"mod.camp_plusnik.{sheet_id}",
                value=total,
                idempotency_key=f"plusnik-{event_id}-{sheet_id}-{local_id}-{total}-{now_iso}",
                created_by=f"staff:{graded_by}",
            )
            ov_tot = det_totals["totals"].get(local_id, 0.0)
            await self.write_fact(
                gid=gid_val,
                event_id=event_id,
                field_key=f"mod.camp_plusnik.{ev_hex}.all",
                value=ov_tot,
                idempotency_key=f"plusnik-all-{ev_hex}-{local_id}-{ov_tot}-{now_iso}",
                created_by=f"staff:{graded_by}",
            )
            for sg_id, sg_val in (det_totals["by_group"].get(local_id) or {}).items():
                await self.write_fact(
                    gid=gid_val,
                    event_id=event_id,
                    field_key=f"mod.camp_plusnik.{ev_hex}.grp.{sg_id}",
                    value=sg_val,
                    idempotency_key=f"plusnik-grp-{ev_hex}-{sg_id}-{local_id}-{sg_val}-{now_iso}",
                    created_by=f"staff:{graded_by}",
                )
        pct = round((total / max_total) * 100) if max_total > 0 else 0
        return {"mark": clean_mark, "value": val, "total": total, "max_total": max_total, "pct": pct, "sheet_title": sheet_title}

    async def toggle_camp_presence_day(
        self,
        event_id: UUID,
        kind: str,
        person_key: str,
        day_iso: str,
        present: bool | None = None,
        event_type: str = "",
        meal_pos: str = "",
    ) -> dict[str, Any]:
        """Toggle or explicitly set a person's presence (with optional meal position) on a camp day in memory."""
        ev = self.events.get(event_id)
        k_norm = "student" if kind == "student" else "staff"
        d_clean = day_iso.strip()[:10]
        if not ev:
            return {"day": d_clean, "present": False}
        cfg = ev.setdefault("config_json", {})
        hc = cfg.setdefault("headcount", {})
        ov = hc.setdefault("daily_overrides", {})
        bucket = ov.setdefault(k_norm, {})
        person_days = bucket.setdefault(person_key, {})
        if event_type in {"depart", "arrive"}:
            pos = meal_pos if meal_pos in MEAL_POS_LABELS else "before_breakfast"
            person_days[d_clean] = {"present": event_type == "arrive", "event": event_type, "meal_pos": pos}
            new_val = event_type == "arrive"
        else:
            if present is None:
                _, _, _, cur_p, _ = _meals_from_override(person_days.get(d_clean, True))
                new_val = not cur_p
            else:
                new_val = bool(present)
            person_days[d_clean] = new_val
        return {"day": d_clean, "present": new_val}

    async def record_camp_presence_event(
        self,
        event_id: UUID,
        kind: str,
        person_key: str,
        event_type: str,
        day_iso: str,
        meal_pos: str = "before_breakfast",
        reason: str = "",
        return_date: str = "",
        return_meal_pos: str = "before_breakfast",
        actor: str = "",
    ) -> dict[str, Any]:
        """Log a departure/arrival event and cascade daily overrides forward in memory."""
        ev = self.events.get(event_id)
        k_norm = "student" if kind == "student" else "staff"
        ev_t = "depart" if event_type == "depart" else "arrive"
        pos = meal_pos if meal_pos in MEAL_POS_LABELS else "before_breakfast"
        ret_pos = return_meal_pos if return_meal_pos in MEAL_POS_LABELS else "before_breakfast"
        d_start = _parse_iso_date(day_iso) or datetime.now(timezone.utc).date()
        d_ret = _parse_iso_date(return_date) if return_date else None
        now_iso = datetime.now(timezone.utc).isoformat()
        log_entry = {
            "id": f"pe_{uuid4().hex[:8]}",
            "kind": k_norm,
            "person_key": person_key,
            "event_type": ev_t,
            "date": d_start.isoformat(),
            "meal_pos": pos,
            "reason": reason.strip(),
            "return_date": d_ret.isoformat() if d_ret else "",
            "return_meal_pos": ret_pos if d_ret else "",
            "actor": actor.strip(),
            "created_at": now_iso,
        }
        if not ev:
            return log_entry
        cfg = ev.setdefault("config_json", {})
        hc = cfg.setdefault("headcount", {})
        info_cfg = cfg.get("info") if isinstance(cfg.get("info"), dict) else {}
        camp_end = _parse_iso_date(hc.get("end_date")) or _parse_iso_date(info_cfg.get("end_date")) or (d_start + timedelta(days=14))
        if camp_end < d_start:
            camp_end = d_start
        ov = hc.setdefault("daily_overrides", {})
        bucket = ov.setdefault(k_norm, {})
        person_days = bucket.setdefault(person_key, {})
        person_days[d_start.isoformat()] = {"present": ev_t == "arrive", "event": ev_t, "meal_pos": pos}
        cur = d_start + timedelta(days=1)
        while cur <= camp_end:
            if ev_t == "depart":
                if d_ret and cur == d_ret:
                    person_days[cur.isoformat()] = {"present": True, "event": "arrive", "meal_pos": ret_pos}
                elif d_ret and cur > d_ret:
                    person_days[cur.isoformat()] = True
                else:
                    person_days[cur.isoformat()] = False
            else:
                person_days[cur.isoformat()] = True
            cur += timedelta(days=1)
        hc.setdefault("presence_log", []).append(log_entry)
        return log_entry

    async def save_camp_plusnik_sheet_group(
        self,
        event_id: UUID,
        name: str = "",
        group_id: str = "",
        is_default: bool = False,
        delete: bool = False,
    ) -> list[dict[str, Any]]:
        """Create, rename, set default, or delete a configurable plusnik sheet group in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return _normalize_plusnik_sheet_groups({})
        pl = ev.setdefault("config_json", {}).setdefault("plusnik", {"sheets": [], "marks": {}})
        groups = _normalize_plusnik_sheet_groups(pl)
        if delete and group_id and len(groups) > 1:
            groups = [g for g in groups if g["group_id"] != group_id]
            if not any(g["is_default"] for g in groups):
                groups[0]["is_default"] = True
            fallback_id = groups[0]["group_id"]
            for sh in pl.get("sheets") or []:
                if sh.get("sheet_group_id") == group_id:
                    sh["sheet_group_id"] = fallback_id
        elif group_id:
            for g in groups:
                if g["group_id"] == group_id:
                    if name.strip():
                        g["name"] = name.strip()
                    if is_default:
                        for gg in groups:
                            gg["is_default"] = gg["group_id"] == group_id
                    break
        elif name.strip():
            new_id = f"sg_{uuid4().hex[:6]}"
            if is_default:
                for gg in groups:
                    gg["is_default"] = False
            groups.append({"group_id": new_id, "name": name.strip(), "is_default": bool(is_default)})
        pl["sheet_groups"] = groups
        return groups

    async def update_camp_plusnik_sheet(
        self,
        event_id: UUID,
        sheet_id: str,
        title: str | None = None,
        sheet_group_id: str | None = None,
        study_group: str | None = None,
        date_str: str | None = None,
        default_max: float | None = None,
    ) -> dict[str, Any] | None:
        """Edit an existing plusnik sheet's metadata in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        pl = ev.setdefault("config_json", {}).setdefault("plusnik", {"sheets": [], "marks": {}})
        target = next((sh for sh in (pl.get("sheets") or []) if sh.get("sheet_id") == sheet_id), None)
        if target is None:
            return None
        if title is not None and title.strip():
            target["title"] = title.strip()
        if sheet_group_id is not None and sheet_group_id.strip():
            target["sheet_group_id"] = sheet_group_id.strip()
        if study_group is not None:
            target["group_name"] = study_group.strip()
        if date_str is not None and date_str.strip():
            target["date"] = date_str.strip()
        if default_max is not None:
            try:
                target["default_max"] = max(0.1, float(default_max))
            except (TypeError, ValueError):
                pass
        return dict(target)

    async def update_camp_plusnik_problem(
        self,
        event_id: UUID,
        sheet_id: str,
        problem_id: str,
        new_label: str = "",
        max_score: float | None = None,
    ) -> dict[str, Any] | None:
        """Rename a problem column or update its max score inside a plusnik sheet in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        pl = ev.setdefault("config_json", {}).setdefault("plusnik", {"sheets": [], "marks": {}})
        target = next((sh for sh in (pl.get("sheets") or []) if sh.get("sheet_id") == sheet_id), None)
        if target is None:
            return None
        probs = list(target.get("problems") or [])
        if problem_id not in probs:
            return None
        pmax = dict(target.get("problem_max") or {})
        lbl_clean = new_label.strip() or problem_id
        if lbl_clean != problem_id and lbl_clean not in probs:
            idx = probs.index(problem_id)
            probs[idx] = lbl_clean
            target["problems"] = probs
            if problem_id in pmax:
                pmax[lbl_clean] = pmax.pop(problem_id)
            smarks = pl.setdefault("marks", {}).setdefault(sheet_id, {})
            for lid, stu_m in smarks.items():
                if isinstance(stu_m, dict) and problem_id in stu_m:
                    stu_m[lbl_clean] = stu_m.pop(problem_id)
        else:
            lbl_clean = problem_id
        if max_score is not None:
            try:
                pmax[lbl_clean] = max(0.1, float(max_score))
            except (TypeError, ValueError):
                pass
        target["problem_max"] = pmax
        return dict(target)

    async def bulk_assign_camp_group(
        self,
        event_id: UUID,
        local_ids: list[str],
        group_name: str,
    ) -> int:
        """Assign multiple camp participants to a study group and record group_history in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return 0
        cfg = ev.setdefault("config_json", {})
        vals = cfg.setdefault("sheet_values", {})
        hist = cfg.setdefault("group_history", {})
        grp = group_name.strip()
        cnt = 0
        for lid in local_ids:
            lid_s = str(lid).strip()
            if not lid_s:
                continue
            row = vals.setdefault(lid_s, {})
            prev = str(row.get("study_group") or "").strip()
            hlist = list(hist.get(lid_s) or [])
            if prev and prev not in hlist:
                hlist.append(prev)
            if grp and grp not in hlist:
                hlist.append(grp)
            hist[lid_s] = hlist
            row["study_group"] = grp
            cnt += 1
        return cnt

    async def get_camp_group_history(self, event_id: UUID) -> dict[str, list[str]]:
        """Return mapping local_id -> list of study groups the participant ever belonged to in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return {}
        raw = (ev.get("config_json") or {}).get("group_history") or {}
        return {str(k): list(v or []) for k, v in raw.items()}

    async def get_metric_scores_by_gid(self, field_key: str) -> dict[UUID, float]:
        """Return latest numeric score per subject gid for any metric/rating/plusnik field_key in memory."""
        fk = field_key.strip()
        if not fk:
            return {}
        out: dict[UUID, float] = {}
        for f in self.facts:
            if f.get("field_key") == fk and isinstance(f.get("value"), (int, float)):
                out[f["gid"]] = float(f["value"])
        return out

    async def toggle_camp_doc_original(
        self, event_id: UUID, local_id: str, doc_key: str, received: bool
    ) -> dict[str, Any]:
        """Mark or unmark physical original document receipt for a camp participant in memory."""
        ev = self.events.get(event_id)
        if ev:
            orig = ev.setdefault("config_json", {}).setdefault("doc_originals", {})
            orig.setdefault(local_id, {})[doc_key] = {"received": bool(received), "at": datetime.now(timezone.utc).isoformat()}
        return {"local_id": local_id, "doc_key": doc_key, "received": bool(received)}

    async def get_camp_doc_originals(self, event_id: UUID) -> dict[str, dict[str, Any]]:
        """Return mapping local_id -> {doc_key: {received, at}} in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return {}
        return dict((ev.get("config_json") or {}).get("doc_originals") or {})

    async def list_camp_surveys(self, event_id: UUID) -> list[dict[str, Any]]:
        """List additional camp surveys/forms in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return []
        return list((ev.get("config_json") or {}).get("surveys") or [])

    async def create_camp_survey(
        self, event_id: UUID, title: str, audience: str = "all"
    ) -> dict[str, Any]:
        """Create an additional camp survey/questionnaire in memory."""
        s_obj = {
            "survey_id": f"srv_{uuid4().hex[:8]}",
            "title": title.strip() or "Дополнительный опрос",
            "audience": audience.strip() or "all",
            "questions": [],
            "sent_at": "",
            "responses": {},
        }
        ev = self.events.get(event_id)
        if ev:
            ev.setdefault("config_json", {}).setdefault("surveys", []).append(s_obj)
        return s_obj

    async def update_camp_survey_questions(
        self, event_id: UUID, survey_id: str, questions: list[dict[str, Any]]
    ) -> dict[str, Any] | None:
        """Replace questions list in an additional camp survey in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        for s in (ev.get("config_json") or {}).get("surveys") or []:
            if s.get("survey_id") == survey_id:
                s["questions"] = questions
                return dict(s)
        return None

    async def send_camp_survey(self, event_id: UUID, survey_id: str) -> int:
        """Publish an additional camp survey to target participants in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return 0
        apps = await self.list_camp_applications(event_id)
        sheet = await self.get_camp_sheet(event_id)
        grp_by_lid = {r["local_id"]: str((r.get("cells") or {}).get("study_group") or "") for r in sheet["rows"]}
        for s in (ev.get("config_json") or {}).get("surveys") or []:
            if s.get("survey_id") == survey_id:
                aud = str(s.get("audience") or "all")
                cnt = 0
                for a in apps:
                    lid = str(a["local_id"])
                    if aud == "confirmed" and a.get("status") not in {"CONFIRMED", "CHECKED_IN"}:
                        continue
                    if aud.startswith("group:") and grp_by_lid.get(lid, "") != aud[6:]:
                        continue
                    cnt += 1
                s["sent_at"] = datetime.now(timezone.utc).isoformat()
                s["sent_count"] = cnt
                return cnt
        return 0

    async def submit_camp_survey_response(
        self, event_id: UUID, survey_id: str, local_id: str, answers: dict[str, Any]
    ) -> bool:
        """Save a participant's response to an additional camp survey in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        for s in (ev.get("config_json") or {}).get("surveys") or []:
            if s.get("survey_id") == survey_id:
                s.setdefault("responses", {})[local_id] = {"answers": answers, "at": datetime.now(timezone.utc).isoformat()}
                return True
        return False

    async def list_camp_social_entries(
        self, event_id: UUID, local_id: str | None = None
    ) -> list[dict[str, Any]]:
        """List camp social rating and remarks entries in memory."""
        ev = self.events.get(event_id)
        entries = list(((ev.get("config_json") if ev else {}) or {}).get("social_entries") or [])
        if local_id:
            entries = [e for e in entries if str(e.get("local_id") or "") == str(local_id)]
        entries.sort(key=lambda e: str(e.get("created_at") or ""), reverse=True)
        return entries

    async def add_camp_social_entry(
        self,
        event_id: UUID,
        local_id: str,
        kind: str,
        delta: int,
        reason: str,
        author_id: str,
        author_login: str,
    ) -> dict[str, Any]:
        """Append a new social rating or remark entry in memory."""
        entry = {
            "entry_id": f"soc_{uuid4().hex[:10]}",
            "local_id": str(local_id).strip(),
            "kind": str(kind or "REMARK").strip().upper(),
            "delta": int(delta),
            "reason": str(reason or "").strip(),
            "author_id": str(author_id or ""),
            "author_login": str(author_login or ""),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "cancelled_at": "",
            "cancelled_by": "",
        }
        ev = self.events.get(event_id)
        if ev:
            ev.setdefault("config_json", {}).setdefault("social_entries", []).append(entry)
        return entry

    async def cancel_camp_social_entry(
        self, event_id: UUID, entry_id: str, actor_login: str, restore: bool = False
    ) -> bool:
        """Soft-cancel or restore a social rating entry in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        for e in (ev.get("config_json") or {}).get("social_entries") or []:
            if e.get("entry_id") == entry_id:
                if restore:
                    e["cancelled_at"] = ""
                    e["cancelled_by"] = ""
                else:
                    e["cancelled_at"] = datetime.now(timezone.utc).isoformat()
                    e["cancelled_by"] = str(actor_login or "")
                return True
        return False

    async def update_camp_social_delta(
        self, event_id: UUID, entry_id: str, delta: int
    ) -> bool:
        """Update numeric delta on an existing social rating/remark entry in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        for e in (ev.get("config_json") or {}).get("social_entries") or []:
            if e.get("entry_id") == entry_id:
                e["delta"] = int(delta)
                if int(delta) < 0:
                    e["kind"] = "PENALTY"
                elif int(delta) > 0:
                    e["kind"] = "BONUS"
                return True
        return False

    async def list_delivery_tickets(self, limit: int = 30) -> list[dict[str, Any]]:
        """List recent notification delivery tickets in memory."""
        items = list(self.delivery_tickets.values())
        items.sort(key=lambda t: str(t.get("created_at") or ""), reverse=True)
        out: list[dict[str, Any]] = []
        for t in items[: int(limit)]:
            fv = t.get("flat_vars") or {}
            out.append({
                "ticket_id": t["ticket_id"],
                "gid": t["gid"],
                "event_id": t.get("event_id"),
                "template_id": t["template_id"],
                "status": t.get("status", "PENDING"),
                "attempts": int(t.get("attempts") or 0),
                "channel_used": str(fv.get("_channel_used") or ""),
                "last_error": str(fv.get("_last_error") or ""),
                "created_at": str(t.get("created_at") or ""),
            })
        return out

    async def list_event_delivery_tickets(
        self, event_id: UUID, pii_cipher: Any = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        """List delivery tickets (mailings log) for an event in memory."""
        gid_to_login = {u.get("subject_gid"): login for login, u in self.users.items() if u.get("subject_gid")}
        out: list[dict[str, Any]] = []
        for t in self.delivery_tickets.values():
            if t.get("event_id") != event_id:
                continue
            gid = t["gid"]
            subj = self.subjects.get(gid) or {}
            pii_d = subj.get("pii") if isinstance(subj.get("pii"), dict) else {}
            name = str(pii_d.get("full_name") or subj.get("full_name") or "").strip()
            login = str(gid_to_login.get(gid) or "").strip()
            label = f"{name} ({login})" if (name and login) else (name or login or str(gid)[:8])
            fv = dict(t.get("flat_vars") or {})
            out.append(
                {
                    "ticket_id": t["ticket_id"],
                    "gid": gid,
                    "recipient_name": label,
                    "template_id": t["template_id"],
                    "status": str(t.get("status") or "PENDING"),
                    "attempts": int(t.get("attempts") or 0),
                    "channel_used": str(fv.get("_channel_used") or ""),
                    "last_error": str(fv.get("_last_error") or ""),
                    "flat_vars": fv,
                    "created_at": t.get("created_at") or datetime.now(timezone.utc),
                }
            )
        out.sort(key=lambda x: str(x["created_at"]), reverse=True)
        return out[: int(limit)]

    async def cancel_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool:
        """Cancel a PENDING/RETRY delivery ticket in memory."""
        for t in self.delivery_tickets.values():
            if t.get("ticket_id") == ticket_id and t.get("event_id") == event_id:
                if str(t.get("status") or "PENDING") in {"PENDING", "RETRY"}:
                    t["status"] = "CANCELLED"
                    return True
                return False
        return False

    async def retry_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool:
        """Reset a delivery ticket back to PENDING for re-delivery in memory."""
        for t in self.delivery_tickets.values():
            if t.get("ticket_id") == ticket_id and t.get("event_id") == event_id:
                t["status"] = "PENDING"
                t["next_retry_at"] = datetime.now(timezone.utc).isoformat()
                fv = t.setdefault("flat_vars", {})
                fv.pop("_last_error", None)
                return True
        return False

    async def enqueue_camp_custom_mailing(
        self, event_id: UUID, title: str, body: str, audience: str, portal_url: str
    ) -> int:
        """Enqueue custom camp_announcement delivery tickets for matching participants in memory."""
        apps = await self.list_camp_applications(event_id, pii_cipher=None)
        ev_title = str((self.events.get(event_id) or {}).get("title") or "Сборы")
        aud = (audience or "all").strip().lower()
        stamp = secrets.token_hex(4)
        cnt = 0
        for a in apps:
            st = str(a.get("status") or "")
            if aud == "confirmed" and st not in {"CONFIRMED", "CHECKED_IN", "DEPARTED"}:
                continue
            if aud == "selected" and st != "SELECTED":
                continue
            if aud == "invited" and st not in {"INVITED", "REMINDED"}:
                continue
            if aud == "active" and st == "DECLINED":
                continue
            gid = a.get("gid") or await self.resolve_local_id_to_gid(event_id, a["local_id"])
            if not gid:
                continue
            await self.enqueue_delivery_ticket(
                gid=gid,
                event_id=event_id,
                template_id="camp_announcement",
                flat_vars={"event_title": ev_title, "title": title.strip(), "body": body.strip(), "portal_url": portal_url},
                idempotency_key=f"camp_custom:{event_id}:{stamp}:{gid}",
            )
            cnt += 1
        return cnt

    async def get_delivery_ticket_stats(self) -> dict[str, int]:
        """Return counts of delivery tickets grouped by status in memory."""
        stats = {"PENDING": 0, "RETRY": 0, "SENT": 0, "DEAD_LETTER": 0, "CANCELLED": 0}
        for t in self.delivery_tickets.values():
            st = str(t.get("status") or "PENDING")
            if st in stats:
                stats[st] += 1
        return stats

    async def fetch_due_delivery_tickets(self, limit: int = 20) -> list[dict[str, Any]]:
        """Fetch due PENDING/RETRY delivery tickets in memory."""
        now_iso = datetime.now(timezone.utc).isoformat()
        out: list[dict[str, Any]] = []
        for t in self.delivery_tickets.values():
            st = str(t.get("status") or "PENDING")
            nxt = str(t.get("next_retry_at") or "")
            if st in {"PENDING", "RETRY"} and (not nxt or nxt <= now_iso):
                out.append({
                    "ticket_id": t["ticket_id"],
                    "gid": t["gid"],
                    "event_id": t.get("event_id"),
                    "template_id": t["template_id"],
                    "flat_vars": dict(t.get("flat_vars") or {}),
                    "status": st,
                    "attempts": int(t.get("attempts") or 0),
                })
                if len(out) >= int(limit):
                    break
        return out

    async def update_delivery_ticket_status(
        self,
        ticket_id: UUID,
        status: str,
        channel_used: str | None = None,
        error: str | None = None,
        backoff_sec: int = 0,
    ) -> None:
        """Update delivery ticket status and diagnostic metadata in memory."""
        for t in self.delivery_tickets.values():
            if t.get("ticket_id") == ticket_id:
                t["status"] = status
                t["attempts"] = int(t.get("attempts") or 0) + 1
                fv = t.setdefault("flat_vars", {})
                if channel_used:
                    fv["_channel_used"] = channel_used
                if error:
                    fv["_last_error"] = str(error)[:300]
                elif status == "SENT":
                    fv.pop("_last_error", None)
                t["next_retry_at"] = (datetime.now(timezone.utc) + timedelta(seconds=max(0, int(backoff_sec)))).isoformat()
                return

    async def get_subject_contacts(self, gid: UUID, pii_cipher: Any) -> dict[str, str]:
        """Decrypt subject PII card in memory and return channel contact map."""
        pii = await self.get_subject_profile_fields(gid, pii_cipher=pii_cipher)
        out: dict[str, str] = {}
        if pii.get("email"):
            out["EMAIL"] = str(pii["email"]).strip()
        if pii.get("telegram_chat_id"):
            out["TG"] = str(pii["telegram_chat_id"]).strip()
        if pii.get("vk_user_id"):
            out["VK"] = str(pii["vk_user_id"]).strip()
        if pii.get("max_user_id"):
            out["MAX"] = str(pii["max_user_id"]).strip()
        return out

    async def find_subject_by_messenger_id(
        self, channel: str, external_chat_id: str, pii_cipher: Any
    ) -> dict[str, Any] | None:
        """Find subject record in memory matching a bound Telegram chat_id or VK user_id."""
        field = "telegram_chat_id" if channel.upper() == "TG" else "vk_user_id"
        target = str(external_chat_id).strip()
        if not target or pii_cipher is None:
            return None
        for gid, subj in self.subjects.items():
            pii = await self.get_subject_profile_fields(gid, pii_cipher=pii_cipher)
            if str(pii.get(field) or "").strip() == target:
                return {"gid": gid, "grade": subj.get("grade"), "region": subj.get("region"), "pii": pii}
        return None

    async def get_camp_permissions(self, event_id: UUID) -> dict[str, dict[str, str]]:
        """Return camp section-by-role permissions matrix in memory."""
        ev = self.events.get(event_id)
        cfg = (ev.get("config_json") if ev else {}) or {}
        return _normalize_camp_permissions(cfg.get("permissions"))

    async def update_camp_permissions(
        self, event_id: UUID, perms: dict[str, dict[str, str]]
    ) -> dict[str, dict[str, str]]:
        """Save updated camp section-by-role permissions matrix in memory."""
        norm = _normalize_camp_permissions(perms)
        ev = self.events.get(event_id)
        if ev:
            ev.setdefault("config_json", {})["permissions"] = norm
        return norm

    async def get_camp_base_token(self, event_id: UUID) -> str:
        """Return active anonymous base-view share token for camp meals & housing in memory."""
        ev = self.events.get(event_id)
        return str(((ev.get("config_json") if ev else {}) or {}).get("base_share_token") or "")

    async def rotate_camp_base_token(self, event_id: UUID, disable: bool = False) -> str:
        """Generate a new (or disable) anonymous base-view share token in memory."""
        tok = "" if disable else secrets.token_urlsafe(18)
        ev = self.events.get(event_id)
        if ev:
            ev.setdefault("config_json", {})["base_share_token"] = tok
        return tok

    async def resolve_camp_by_base_token(self, token: str) -> dict[str, Any] | None:
        """Resolve camp event metadata by anonymous base_share_token in memory."""
        t = token.strip()
        if not t:
            return None
        for eid, ev in self.events.items():
            if str((ev.get("config_json") or {}).get("base_share_token") or "") == t:
                return {"event_id": eid, "title": ev.get("title", ""), "season": ev.get("season", "")}
        return None

    async def search_staff_candidates(self, query: str = "") -> list[dict[str, Any]]:
        """Search users eligible for camp staff roles in memory, excluding users whose sole role is STUDENT."""
        all_u = await self.list_users_admin()
        q = _norm_search(query)
        out: list[dict[str, Any]] = []
        for u in all_u:
            roles = set(u.get("global_roles") or [])
            if not roles:
                roles = {str(u.get("role") or "STUDENT").upper()}
            if roles == {"STUDENT"}:
                continue
            login = str(u.get("login") or "")
            if q and q not in _norm_search(f"{login} {u.get('display_name') or ''}") and not any(q in _norm_search(r) for r in roles):
                continue
            out.append(u)
        return out[:30]

    async def get_camp_sheet(self, event_id: UUID, pii_cipher: Any = None) -> dict[str, Any]:
        """Return camp spreadsheet columns, plusnik sheet-group totals, and participant rows in memory."""
        apps = await self.list_camp_applications(event_id, pii_cipher=pii_cipher)
        ev = self.events.get(event_id)
        cfg = (ev.get("config_json") if ev else {}) or {}
        cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
        vals = cfg.get("sheet_values") if isinstance(cfg.get("sheet_values"), dict) else {}
        det_pl = _compute_plusnik_totals_detailed(cfg.get("plusnik"))
        pl_totals = det_pl["totals"]
        pl_by_grp = det_pl["by_group"]
        lid_to_gid: dict[str, UUID] = {}
        for a in apps:
            agid = a.get("gid") or await self.resolve_local_id_to_gid(event_id, a["local_id"])
            if agid:
                lid_to_gid[str(a["local_id"])] = agid
        linked_vals: dict[str, dict[UUID, Any]] = {}
        linked_keys = [c["source_metric_key"] for c in cols if c.get("source_metric_key")]
        if linked_keys:
            app_gids = list(lid_to_gid.values())
            for mk in set(linked_keys):
                if mk.startswith("camp_plusnik_group:"):
                    parts_mk = mk.split(":")
                    if len(parts_mk) == 3:
                        try:
                            src_eid = UUID(parts_mk[1])
                            src_sg = parts_mk[2]
                            src_sheet = await self.get_camp_sheet(src_eid, pii_cipher=None) if src_eid != event_id else None
                            if src_sheet:
                                linked_vals[mk] = {
                                    r["gid"]: r["plusnik_by_group"].get(src_sg, 0)
                                    for r in src_sheet["rows"]
                                    if r.get("gid")
                                }
                        except Exception:
                            pass
                elif app_gids:
                    linked_vals[mk] = await self.get_metric_scores_by_gid(mk)
        rows_out: list[dict[str, Any]] = []
        for a in apps:
            lid = str(a["local_id"])
            row_cells = vals.get(lid) if isinstance(vals.get(lid), dict) else {}
            resolved_cells: dict[str, Any] = {}
            for c in cols:
                mk = str(c.get("source_metric_key") or "").strip()
                if mk:
                    v = (linked_vals.get(mk) or {}).get(lid_to_gid.get(lid))
                    resolved_cells[c["key"]] = ("" if v is None else f"{v:g}" if isinstance(v, (int, float)) else str(v))
                else:
                    resolved_cells[c["key"]] = row_cells.get(c["key"], "")
            rows_out.append(
                {
                    "local_id": lid,
                    "gid": lid_to_gid.get(lid),
                    "full_name": a.get("full_name") or a.get("display_label") or "",
                    "login": a.get("login") or "",
                    "grade": a.get("grade"),
                    "region": a.get("region") or "",
                    "status": a.get("status") or "",
                    "plusnik_total": pl_totals.get(lid, 0.0),
                    "plusnik_by_group": pl_by_grp.get(lid, {}),
                    "cells": resolved_cells,
                }
            )
        return {"columns": cols, "plusnik_groups": det_pl["sheet_groups"], "rows": rows_out}

    async def add_camp_sheet_column(
        self,
        event_id: UUID,
        col_key: str,
        label: str,
        col_type: str,
        visible_to_student: bool,
        source_metric_key: str = "",
    ) -> dict[str, Any] | None:
        """Add a custom column to the camp spreadsheet schema."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        ctype = col_type if col_type in {"text", "number"} else "text"
        cfg = dict(ev.get("config_json") or {})
        cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
        existing_keys = {c["key"] for c in cols}
        key = col_key
        idx = 2
        while key in existing_keys:
            key = f"{col_key}_{idx}"
            idx += 1
        col = {"key": key, "label": label.strip(), "type": ctype, "visible_to_student": bool(visible_to_student), "source_metric_key": str(source_metric_key or "").strip()}
        cols.append(col)
        cfg["sheet_columns"] = cols
        ev["config_json"] = cfg
        return col

    async def remove_camp_sheet_column(self, event_id: UUID, col_key: str) -> bool:
        """Remove a custom column from the camp spreadsheet schema."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        cfg = dict(ev.get("config_json") or {})
        cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
        new_cols = [c for c in cols if c["key"] != col_key]
        if len(new_cols) == len(cols):
            return False
        cfg["sheet_columns"] = new_cols
        ev["config_json"] = cfg
        return True

    async def set_camp_sheet_cell(
        self, event_id: UUID, local_id: str, col_key: str, raw_value: str
    ) -> dict[str, Any] | None:
        """Set a cell in the camp spreadsheet and sync numeric columns to core.facts."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        gid = self.id_map.get((event_id, local_id))
        if gid is None:
            return None
        cfg = dict(ev.get("config_json") or {})
        cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
        col = next((c for c in cols if c["key"] == col_key), None)
        if col is None:
            return None
        vals = dict(cfg.get("sheet_values") or {})
        row_cells = dict(vals.get(local_id) or {})
        val_str = str(raw_value or "").strip()
        stored: Any = val_str
        if col["type"] == "number":
            num = _parse_optional_number(val_str)
            stored = num if num is not None else ""
            if num is not None:
                fkey = _sheet_fact_key(event_id, col_key)
                desc = f"{ev.get('title', 'Сборы')}: {col['label']}"
                vis = "public_to_modules" if col.get("visible_to_student") else "private_to_owner"
                self.field_registry[fkey] = FieldCatalogItem(
                    field_key=fkey,
                    namespace="mod.camp_sheet",
                    owner_module="camp",
                    data_type="decimal",
                    visibility=vis,
                    description=desc,
                )
                self.facts = [f for f in self.facts if not (f.get("gid") == gid and f.get("field_key") == fkey)]
                self.facts.append(
                    {
                        "gid": gid,
                        "event_id": event_id,
                        "field_key": fkey,
                        "value": num,
                        "grade_at_event": (self.subjects.get(gid) or {}).get("grade"),
                        "created_at": datetime.now(timezone.utc),
                        "created_by": "user:camp_sheet",
                    }
                )
        if col_key == "study_group":
            hist = dict(cfg.get("group_history") or {})
            hlist = list(hist.get(local_id) or [])
            prev_g = str(row_cells.get("study_group") or "").strip()
            if prev_g and prev_g not in hlist:
                hlist.append(prev_g)
            if str(stored).strip() and str(stored).strip() not in hlist:
                hlist.append(str(stored).strip())
            hist[local_id] = hlist
            cfg["group_history"] = hist
        row_cells[col_key] = stored
        vals[local_id] = row_cells
        cfg["sheet_values"] = vals
        ev["config_json"] = cfg
        return {"local_id": local_id, "col_key": col_key, "value": stored}

    async def bulk_import_camp_sheet(
        self, event_id: UUID, rows: list[dict[str, str]], pii_cipher: Any = None
    ) -> dict[str, Any]:
        """Bulk-import pasted TSV/CSV or table rows into the camp spreadsheet."""
        sheet = await self.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        by_lid = {r["local_id"].strip().lower(): r["local_id"] for r in sheet["rows"]}
        by_login = {r["login"].strip().lower(): r["local_id"] for r in sheet["rows"] if r["login"]}
        by_fio = {_norm_search(r["full_name"]): r["local_id"] for r in sheet["rows"] if r["full_name"]}

        id_headers = {"фио", "участник", "имя", "full_name", "fio", "name", "логин", "login", "код", "local_id", "id"}
        cols_by_label = {_norm_search(c["label"]): c["key"] for c in sheet["columns"]}
        cols_by_key = {c["key"].lower(): c["key"] for c in sheet["columns"]}

        created_columns: list[str] = []
        if rows:
            all_headers = list(rows[0].keys())
            for h in all_headers:
                hn = _norm_search(h)
                if not hn or hn in id_headers:
                    continue
                if hn not in cols_by_label and hn not in cols_by_key:
                    non_empty = [str(r.get(h, "")).strip() for r in rows if str(r.get(h, "")).strip()]
                    is_num = bool(non_empty) and all(_parse_optional_number(v) is not None for v in non_empty)
                    base_k = "".join(ch if ch.isalnum() else "_" for ch in hn).strip("_")[:28] or "col"
                    col = await self.add_camp_sheet_column(event_id, base_k, h.strip(), "number" if is_num else "text", False)
                    if col:
                        cols_by_label[hn] = col["key"]
                        cols_by_key[col["key"].lower()] = col["key"]
                        created_columns.append(col["label"])

        matched = 0
        updated_cells = 0
        unmatched: list[str] = []
        for idx, r in enumerate(rows, start=1):
            target_lid: str | None = None
            id_hint = ""
            for h, v in r.items():
                hn = _norm_search(h)
                vs = str(v or "").strip()
                if not vs:
                    continue
                if hn in {"код", "local_id", "id"} and vs.lower() in by_lid:
                    target_lid = by_lid[vs.lower()]
                    break
                if hn in {"логин", "login"} and vs.lower() in by_login:
                    target_lid = by_login[vs.lower()]
                    break
                if hn in {"фио", "участник", "имя", "full_name", "fio", "name"}:
                    id_hint = vs
                    nv = _norm_search(vs)
                    if nv in by_fio:
                        target_lid = by_fio[nv]
                        break
                    if vs.lower() in by_login:
                        target_lid = by_login[vs.lower()]
                        break
            if target_lid is None:
                unmatched.append(id_hint or f"Строка #{idx}")
                continue
            matched += 1
            for h, v in r.items():
                hn = _norm_search(h)
                if not hn or hn in id_headers:
                    continue
                ckey = cols_by_label.get(hn) or cols_by_key.get(hn)
                if not ckey:
                    continue
                vs = str(v or "").strip()
                if vs == "":
                    continue
                res = await self.set_camp_sheet_cell(event_id, target_lid, ckey, vs)
                if res is not None:
                    updated_cells += 1
        return {
            "matched": matched,
            "updated_cells": updated_cells,
            "created_columns": created_columns,
            "unmatched": unmatched,
        }

    async def get_my_camp_sheet_visible(self, event_id: UUID, gid: UUID) -> list[dict[str, Any]]:
        """Return student-visible camp spreadsheet columns and values."""
        lid = self.rev_id_map.get((event_id, gid))
        if not lid:
            return []
        ev = self.events.get(event_id) or {}
        cfg = ev.get("config_json") or {}
        cols = _normalize_sheet_columns(cfg.get("sheet_columns"))
        vals = (cfg.get("sheet_values") or {}).get(str(lid), {})
        out: list[dict[str, Any]] = []
        for c in cols:
            if not c.get("visible_to_student"):
                continue
            v = vals.get(c["key"], "")
            if v != "" and v is not None:
                out.append({"label": c["label"], "value": v})
        return out

    async def list_camp_announcements(self, event_id: UUID) -> list[dict[str, Any]]:
        """List camp announcements sorted by pinned flag and timestamp."""
        ev = self.events.get(event_id)
        if not ev:
            return []
        cfg = ev.get("config_json") or {}
        return _sort_announcements(cfg.get("announcements") or [])

    async def publish_camp_announcement(
        self,
        event_id: UUID,
        title: str,
        body: str,
        pinned: bool,
        audience: str,
        author_login: str,
        notify: bool,
        portal_url: str,
    ) -> dict[str, Any] | None:
        """Publish a camp announcement and optionally enqueue delivery tickets."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        aud = audience if audience in CAMP_ANNOUNCEMENT_AUDIENCE_STATUSES else "confirmed_and_checked_in"
        allowed = CAMP_ANNOUNCEMENT_AUDIENCE_STATUSES[aud]
        ann_id = str(uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        notified = 0
        if notify:
            for (eid, gid), app in self.camp_applications.items():
                if eid == event_id and app.get("status") in allowed:
                    self.delivery_ticket_rows.append(
                        {
                            "gid": gid,
                            "event_id": event_id,
                            "template_id": "camp_announcement",
                            "flat_vars": {
                                "event_title": ev.get("title", "Сборы"),
                                "title": title,
                                "body": body,
                                "portal_url": portal_url,
                            },
                        }
                    )
                    notified += 1
        item = {
            "id": ann_id,
            "title": title,
            "body": body,
            "pinned": bool(pinned),
            "audience": aud,
            "created_at": now_iso,
            "author_login": author_login,
            "notified_count": notified,
        }
        cfg = dict(ev.get("config_json") or {})
        anns = list(cfg.get("announcements") or [])
        anns.append(item)
        cfg["announcements"] = anns
        ev["config_json"] = cfg
        return item

    async def toggle_pin_camp_announcement(self, event_id: UUID, ann_id: str) -> bool:
        """Toggle pinned status on a camp announcement."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        cfg = dict(ev.get("config_json") or {})
        anns = list(cfg.get("announcements") or [])
        for a in anns:
            if isinstance(a, dict) and str(a.get("id")) == ann_id:
                a["pinned"] = not bool(a.get("pinned"))
                cfg["announcements"] = anns
                ev["config_json"] = cfg
                return True
        return False

    async def delete_camp_announcement(self, event_id: UUID, ann_id: str) -> bool:
        """Delete a camp announcement by ID."""
        ev = self.events.get(event_id)
        if not ev:
            return False
        cfg = dict(ev.get("config_json") or {})
        anns = list(cfg.get("announcements") or [])
        new_anns = [a for a in anns if not (isinstance(a, dict) and str(a.get("id")) == ann_id)]
        if len(new_anns) == len(anns):
            return False
        cfg["announcements"] = new_anns
        ev["config_json"] = cfg
        return True

    async def list_my_camp_announcements(self, gid: UUID, event_id: UUID | None = None) -> list[dict[str, Any]]:
        """List camp announcements visible to a student by their application status."""
        out: list[dict[str, Any]] = []
        for (eid, g), app in self.camp_applications.items():
            if g != gid:
                continue
            if event_id is not None and eid != event_id:
                continue
            ev = self.events.get(eid)
            if not ev:
                continue
            st = str(app.get("status") or "")
            cfg = ev.get("config_json") or {}
            for a in _sort_announcements(cfg.get("announcements") or []):
                aud = str(a.get("audience") or "confirmed_and_checked_in")
                allowed = CAMP_ANNOUNCEMENT_AUDIENCE_STATUSES.get(aud, {"CONFIRMED", "CHECKED_IN"})
                if st in allowed:
                    item = dict(a)
                    item["event_id"] = eid
                    item["event_title"] = ev.get("title", "Сборы")
                    out.append(item)
        return _sort_announcements(out)

    async def get_camp_form_config(self, event_id: UUID) -> dict[str, Any]:
        """Read customizable camp form_schema from event config_json, falling back to site default_camp_form."""
        ev = self.events.get(event_id) or {}
        cfg = ev.get("config_json") or {}
        if isinstance(cfg.get("form_schema"), dict) and (cfg["form_schema"].get("questions") or cfg["form_schema"].get("documents")):
            return _normalize_camp_form_config(cfg.get("form_schema"))
        def_form = self.site_settings.get("default_camp_form")
        return _normalize_camp_form_config(def_form if isinstance(def_form, dict) else None)

    async def update_camp_form_config(self, event_id: UUID, form_config: dict[str, Any]) -> dict[str, Any] | None:
        """Persist customized camp form_schema in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        clean = _normalize_camp_form_config(form_config)
        cfg = dict(ev.get("config_json") or {})
        cfg["form_schema"] = clean
        ev["config_json"] = cfg
        return clean

    async def list_event_participants(self, event_id: UUID, pii_cipher: Any = None) -> list[dict[str, Any]]:
        """List all participants enrolled in any event (in-memory) with their recorded facts/scores."""
        login_by_gid: dict[UUID, str] = {}
        for login_key, u in self.users.items():
            if u.get("subject_gid"):
                login_by_gid[u["subject_gid"]] = login_key
        facts_by_gid: dict[UUID, dict[str, Any]] = {}
        for f in self.facts:
            if f["event_id"] == event_id:
                facts_by_gid.setdefault(f["gid"], {})[str(f["field_key"])] = f["value"]
        out: list[dict[str, Any]] = []
        for (eid, gid), lid in self.rev_id_map.items():
            if eid != event_id:
                continue
            subj = self.subjects.get(gid, {})
            full_name = str(subj.get("full_name", "") or "").strip()
            login = login_by_gid.get(gid, "")
            if full_name and login:
                label = f"{full_name} ({login})"
            else:
                label = full_name or login or lid
            scores = facts_by_gid.get(gid, {})
            numeric_vals = [float(v) for v in scores.values() if isinstance(v, (int, float))]
            out.append(
                {
                    "local_id": lid,
                    "display_label": label,
                    "grade": subj.get("grade"),
                    "region": subj.get("region"),
                    "scores": scores,
                    "primary_score": numeric_vals[0] if numeric_vals else None,
                }
            )
        out.sort(key=lambda x: (-(x["primary_score"] if x["primary_score"] is not None else -1e9), x["display_label"]))
        return out

    async def record_event_score(
        self,
        event_id: UUID,
        local_id: str,
        field_key: str,
        score: float,
        actor_user_id: UUID | None = None,
        description: str = "",
    ) -> dict[str, Any] | None:
        """Record a numeric score fact for an event participant in memory."""
        ev = self.events.get(event_id)
        if not ev or ev.get("frozen"):
            return None
        gid = await self.resolve_gid(event_id, local_id)
        if gid is None:
            return None
        mod_id = str(ev["module_id"])
        clean_fk = field_key.strip()
        if not clean_fk.startswith("mod."):
            suffix = "".join(ch for ch in clean_fk.lower() if ch.isalnum() or ch == "_") or "score"
            clean_fk = f"mod.{mod_id}.{suffix}"
        ns = ".".join(clean_fk.split(".")[:2])
        desc = description.strip() or f"{ev['title']} ({clean_fk})"
        self.field_registry[clean_fk] = FieldCatalogItem(
            field_key=clean_fk,
            namespace=ns,
            owner_module=mod_id,
            data_type="decimal",
            visibility="public_to_modules",
            description=desc,
        )
        self.facts = [
            f for f in self.facts if not (f["event_id"] == event_id and f["gid"] == gid and f["field_key"] == clean_fk)
        ]
        self.facts.append(
            {
                "event_id": event_id,
                "gid": gid,
                "field_key": clean_fk,
                "value": float(score),
                "grade_at_event": self.subjects.get(gid, {}).get("grade"),
                "recorded_by": actor_user_id,
                "created_at": datetime.now(timezone.utc),
            }
        )
        return {"local_id": local_id, "field_key": clean_fk, "score": float(score)}

    async def get_rating_config(self, event_id: UUID) -> dict[str, Any]:
        """Return weighted rating configuration from in-memory event config_json['weights']."""
        ev = self.events.get(event_id, {})
        cfg = ev.get("config_json") or {}
        return _normalize_rating_config(event_id, cfg.get("weights"))

    async def update_rating_config(self, event_id: UUID, rating_cfg: dict[str, Any]) -> dict[str, Any] | None:
        """Persist weighted rating configuration in in-memory event config_json['weights']."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        clean = _normalize_rating_config(event_id, rating_cfg)
        cfg = dict(ev.get("config_json") or {})
        cfg["weights"] = clean
        ev["config_json"] = cfg
        return clean

    async def compute_weighted_rating(
        self,
        event_id: UUID,
        actor_user_id: UUID | None = None,
        pii_cipher: Any = None,
        persist: bool = True,
    ) -> dict[str, Any] | None:
        """Compute weighted rating leaderboard in memory (supporting event-scoped keys, live plusnik scores, and participant filters)."""
        ev = self.events.get(event_id)
        if not ev:
            return None
        cfg = ev.get("config_json") or {}
        rcfg = _normalize_rating_config(event_id, cfg.get("weights"))
        active = [c for c in rcfg["components"] if abs(float(c["weight"])) > 1e-12]
        if not active:
            return {"output_field_key": rcfg["output_field_key"], "components": [], "leaderboard": [], "filters": rcfg["filters"]}

        scores_by_gid: dict[UUID, dict[str, float]] = {}
        plain_keys: set[str] = set()
        scoped_keys: list[tuple[str, UUID, str]] = []
        plusnik_keys: list[tuple[str, str, str | None]] = []

        for c in active:
            fk = c["field_key"]
            if fk.startswith("ev:"):
                parts = fk.split(":", 2)
                if len(parts) == 3:
                    try:
                        scoped_keys.append((fk, UUID(parts[1]), parts[2]))
                        continue
                    except ValueError:
                        pass
            if fk.startswith("mod.camp_plusnik."):
                parts = fk.split(".")
                if len(parts) == 4 and parts[3] == "all":
                    plusnik_keys.append((fk, parts[2], None))
                    plain_keys.add(fk)
                    continue
                if len(parts) == 5 and parts[3] == "grp":
                    plusnik_keys.append((fk, parts[2], parts[4]))
                    plain_keys.add(fk)
                    continue
            plain_keys.add(fk)

        for f in self.facts:
            val = f.get("value")
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                continue
            gid = f["gid"]
            sub = self.subjects.get(gid)
            if not sub or sub.get("merged_into_gid") is not None:
                continue
            fk = str(f["field_key"])
            if fk in plain_keys:
                scores_by_gid.setdefault(gid, {})[fk] = float(val)
            for comp_key, src_eid, real_fk in scoped_keys:
                if f.get("event_id") == src_eid and fk == real_fk:
                    scores_by_gid.setdefault(gid, {})[comp_key] = float(val)

        if plusnik_keys:
            camp_by_hex = {
                str(eid).replace("-", "")[:12]: (eid, cev)
                for eid, cev in self.events.items()
                if cev.get("module_id") == "camp"
            }
            for comp_key, ev_hex, grp_id in plusnik_keys:
                pair = camp_by_hex.get(ev_hex)
                if not pair:
                    continue
                ceid, cev = pair
                pl = (cev.get("config_json") or {}).get("plusnik") or {}
                lid_to_gid = {str(lid): g for (e_k, lid), g in self.id_map.items() if e_k == ceid}
                live_sc = _compute_plusnik_scores_from_cfg(pl, lid_to_gid, grp_id)
                for g, sc_val in live_sc.items():
                    sub = self.subjects.get(g)
                    if sub and sub.get("merged_into_gid") is None:
                        scores_by_gid.setdefault(g, {})[comp_key] = float(sc_val)

        flt = rcfg["filters"]
        allowed_grades = _parse_grade_filter(flt.get("grades", ""))
        region_q = _norm_ru_py(flt.get("region", ""))
        school_q = _norm_ru_py(flt.get("school", ""))

        leaderboard: list[dict[str, Any]] = []
        for gid, comps in scores_by_gid.items():
            sub = self.subjects.get(gid)
            if not sub or sub.get("merged_into_gid") is not None:
                continue
            full_name = str(sub.get("full_name", "") or "").strip()
            school = str(sub.get("school", "") or (sub.get("pii") or {}).get("school", "") or "").strip()
            if allowed_grades and (sub.get("grade") not in allowed_grades):
                continue
            if region_q and region_q not in _norm_ru_py(str(sub.get("region") or "")):
                continue
            if school_q and school_q not in _norm_ru_py(school):
                continue

            login = next((str(lg) for lg, u in self.users.items() if u.get("subject_gid") == gid), "")
            label = f"{full_name} ({login})" if (full_name and login) else (full_name or login or str(gid)[:8])
            total = round(
                sum(float(comps.get(c["field_key"], 0.0)) * float(c["weight"]) for c in active),
                2,
            )
            lid = await self.manual_add_subject(event_id, gid) if persist else (
                self.rev_id_map.get((event_id, gid)) or str(gid)[:8]
            )
            leaderboard.append(
                {
                    "gid": gid,
                    "local_id": str(lid),
                    "display_label": label,
                    "grade": sub.get("grade"),
                    "region": sub.get("region"),
                    "school": school,
                    "components": comps,
                    "total": total,
                }
            )
        leaderboard.sort(key=lambda x: (-x["total"], x["display_label"]))
        for idx, item in enumerate(leaderboard, start=1):
            item["rank"] = idx

        if persist and ev.get("frozen_at") is None:
            out_fk = rcfg["output_field_key"]
            self.field_registry[out_fk] = FieldCatalogItem(
                field_key=out_fk,
                namespace="mod.rating",
                owner_module="rating",
                data_type="decimal",
                visibility="public_to_modules",
                description=f"{ev['title']} (сводный рейтинг)",
                visible_to_subject=False,
            )
            created_by = f"user:{actor_user_id}" if actor_user_id else "user:admin"
            for item in leaderboard:
                self.facts.append(
                    {
                        "fact_id": uuid4(),
                        "gid": item["gid"],
                        "event_id": event_id,
                        "field_key": out_fk,
                        "value": item["total"],
                        "grade_at_event": item["grade"],
                        "idempotency_key": f"rating-{event_id}-{item['gid']}-{out_fk}-{secrets.token_hex(6)}",
                        "created_by": created_by,
                        "created_at": datetime.now(timezone.utc),
                    }
                )
        for item in leaderboard:
            item.pop("gid", None)
        return {"output_field_key": rcfg["output_field_key"], "components": active, "leaderboard": leaderboard, "filters": rcfg["filters"]}


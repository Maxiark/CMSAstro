"""Shared UI portal dependencies, constants, auth helpers, and Jinja2 context builders."""

from __future__ import annotations
from html import escape as html_escape

import base64
import csv
import io
from datetime import datetime, timedelta, timezone
import html
import json
import os
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlparse
from uuid import UUID, uuid4

import yaml
from fastapi import APIRouter, Cookie, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from src.core.db import CoreStore, PROFILE_LINKED_FIELDS, _parse_plusnik_mark_value, _sheet_problem_max, HumanPrincipal
from src.core.log_port import LogPortEmitter
import re
import secrets
from src.core.crypto import hash_api_key
from src.core.importer import (
    build_credentials_csv,
    build_rejected_csv,
    match_rows_to_subjects,
    parse_student_roster_rows,
    parse_tabular_bytes,
)
from src.drivers.file_vault import FileExpiredError, FileVaultDriver

ALLOWED_SCAN_EXTS: dict[str, str] = {
    ".pdf": "application/pdf",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
}
MIME_TO_EXT: dict[str, str] = {
    "application/pdf": ".pdf",
    "image/jpeg": ".jpg",
    "image/png": ".png",
}
MAX_SCAN_BYTES = 10 * 1024 * 1024  # 10 MB

CAMP_DOC_SLOTS: list[tuple[str, str, str]] = [
    ("passport_scan", "file_passport", "Паспорт / свидетельство о рождении"),
    ("school_cert", "file_school", "Справка из школы"),
    ("medical_cert", "file_medical", "Медицинская справка (079/у)"),
    ("parent_consent", "file_consent", "Согласие родителя на участие и ПДн"),
]

EVENT_STAFF_ROLES: tuple[str, ...] = ("CAMP_CURATOR", "EVENT_ORGANIZER", "TEAM_LEADER", "TEACHER", "JURY")


def _build_default_file_vault() -> FileVaultDriver:
    """Initialize FileVaultDriver from env (FILE_VAULT_ROOT + PII_MASTER_KEY_V1) with safe fallback."""
    raw_root = os.environ.get("FILE_VAULT_ROOT", "").strip()
    vault_root: Path | None = None
    if raw_root:
        candidate = Path(raw_root)
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            vault_root = candidate
        except OSError:
            vault_root = None
    if vault_root is None:
        vault_root = Path(tempfile.mkdtemp(prefix="olympiad_vault_"))

    master_key: bytes | None = None
    raw_key = os.environ.get("PII_MASTER_KEY_V1", "").strip()
    if raw_key and not raw_key.startswith("REPLACE_"):
        try:
            decoded = base64.b64decode(raw_key)
            if len(decoded) == 32:
                master_key = decoded
        except Exception:
            master_key = None
    if master_key is None:
        master_key = secrets.token_bytes(32)
    return FileVaultDriver(vault_root=vault_root, master_key=master_key)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
REPO_ROOT = Path(__file__).resolve().parent.parent.parent

_CYR_MAP: dict[str, str] = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}


def _slugify_metric(label: str, default: str = "score") -> str:
    """Convert a human-readable Russian/English metric name into a safe snake_case slug."""
    raw = (label or "").strip().lower()
    translit = "".join(_CYR_MAP.get(ch, ch) for ch in raw)
    slug = re.sub(r"[^a-z0-9]+", "_", translit).strip("_")
    return slug[:48] or default


_MODULE_LABELS: dict[str, str] = {
    "camp": "Сборы",
    "works": "Работы",
    "probnik": "Работы",
    "rating": "Рейтинги",
}

_CAL_COLORS: list[str] = ["#2563eb", "#059669", "#d97706", "#7c3aed", "#db2777", "#0891b2"]

_RU_MONTHS: list[str] = [
    "", "Январь", "Февраль", "Март", "Апрель", "Май", "Июнь",
    "Июль", "Август", "Сентябрь", "Октябрь", "Ноябрь", "Декабрь",
]


def _module_display_name(mod_id: str, fallback: str = "", site: dict[str, Any] | None = None) -> str:
    """Return Russian module display name (respecting custom site_settings.module_names overrides)."""
    custom = (site or {}).get("module_names") if isinstance((site or {}).get("module_names"), dict) else {}
    if mod_id in custom and str(custom[mod_id]).strip():
        return str(custom[mod_id]).strip()
    if mod_id in _MODULE_LABELS:
        return _MODULE_LABELS[mod_id]
    return fallback or mod_id


def _event_manage_url(ev: dict[str, Any]) -> str:
    """Return canonical management URL for an event based on its module_id."""
    mid = str(ev.get("module_id") or "")
    eid = ev["event_id"]
    if mid == "camp":
        return f"/admin/camps/{eid}"
    if mid == "rating":
        return f"/admin/ratings/{eid}"
    return f"/admin/events/{eid}"


def _parse_iso_date(val: str) -> Any:
    """Parse YYYY-MM-DD into a datetime.date or return None."""
    from datetime import date as _date
    s = (val or "").strip()[:10]
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        try:
            return _date.fromisoformat(s)
        except ValueError:
            return None
    return None


def _build_admin_calendar(events: list[dict[str, Any]], cal_month: str = "") -> dict[str, Any]:
    """Build a monthly calendar grid with color-coded event markers and interactive legend."""
    import calendar as _cal
    from datetime import date as _date

    today = _date.today()
    year, month = today.year, today.month
    if cal_month and len(cal_month) == 7 and cal_month[4] == "-":
        try:
            year, month = int(cal_month[:4]), int(cal_month[5:7])
        except ValueError:
            pass

    prev_y, prev_m = (year - 1, 12) if month == 1 else (year, month - 1)
    next_y, next_m = (year + 1, 1) if month == 12 else (year, month + 1)

    day_events: dict[int, list[dict[str, Any]]] = {}
    legend: list[dict[str, Any]] = []
    _, days_in_month = _cal.monthrange(year, month)
    m_start = _date(year, month, 1)
    m_end = _date(year, month, days_in_month)

    for idx, ev in enumerate(events):
        sd = _parse_iso_date(str(ev.get("start_date") or ""))
        ed = _parse_iso_date(str(ev.get("end_date") or "")) or sd
        if sd is None:
            continue
        if ed < m_start or sd > m_end:
            continue
        color = _CAL_COLORS[idx % len(_CAL_COLORS)]
        item = {
            "title": ev["title"],
            "url": _event_manage_url(ev),
            "color": color,
            "dates": ev.get("event_dates") or str(sd),
        }
        legend.append(item)
        cur = max(sd, m_start)
        last = min(ed, m_end)
        while cur <= last:
            day_events.setdefault(cur.day, []).append(item)
            cur = _date.fromordinal(cur.toordinal() + 1)

    cal = _cal.Calendar(firstweekday=0)
    weeks = []
    for wk in cal.monthdayscalendar(year, month):
        row = []
        for d in wk:
            row.append({
                "day": d,
                "is_today": (d != 0 and year == today.year and month == today.month and d == today.day),
                "events": day_events.get(d, []) if d else [],
            })
        weeks.append(row)

    return {
        "title": f"{_RU_MONTHS[month]} {year}",
        "month_str": f"{year:04d}-{month:02d}",
        "prev_month": f"{prev_y:04d}-{prev_m:02d}",
        "next_month": f"{next_y:04d}-{next_m:02d}",
        "weeks": weeks,
        "legend": legend,
    }


KNOWN_GLOBAL_ROLES: list[str] = [
    "STUDENT",
    "PARENT",
    "TEACHER",
    "TEAM_LEADER",
    "JURY",
    "CAMP_CURATOR",
    "EVENT_ORGANIZER",
    "SITE_ADMIN",
    "SYSTEM_ADMIN",
]

SITE_TIMEZONES: list[tuple[str, str]] = [
    ("Europe/Kaliningrad", "UTC+2 — Калининград (Europe/Kaliningrad)"),
    ("Europe/Moscow", "UTC+3 — Москва / СПб (Europe/Moscow)"),
    ("Europe/Samara", "UTC+4 — Самара (Europe/Samara)"),
    ("Asia/Yekaterinburg", "UTC+5 — Екатеринбург (Asia/Yekaterinburg)"),
    ("Asia/Omsk", "UTC+6 — Омск (Asia/Omsk)"),
    ("Asia/Krasnoyarsk", "UTC+7 — Красноярск / Новосибирск (Asia/Krasnoyarsk)"),
    ("Asia/Irkutsk", "UTC+8 — Иркутск (Asia/Irkutsk)"),
    ("Asia/Yakutsk", "UTC+9 — Якутск (Asia/Yakutsk)"),
    ("Asia/Vladivostok", "UTC+10 — Владивосток (Asia/Vladivostok)"),
    ("UTC", "UTC+0 — Всемирное время (UTC)"),
]

DEFAULT_MEAL_CUTOFFS: dict[str, str] = {
    "breakfast": "09:00",
    "lunch": "14:00",
    "dinner": "19:00",
}


def get_site_timezone_name(site: dict[str, Any] | None = None) -> str:
    """Return configured IANA timezone name (defaults to Europe/Moscow)."""
    raw = str((site or {}).get("site_timezone") or "Europe/Moscow").strip()
    return raw or "Europe/Moscow"


def get_site_now(site: dict[str, Any] | None = None) -> datetime:
    """Return current timezone-aware datetime in the configured site timezone."""
    from zoneinfo import ZoneInfo
    tz_name = get_site_timezone_name(site)
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = ZoneInfo("Europe/Moscow")
    return datetime.now(timezone.utc).astimezone(tz)


def get_meal_cutoffs(site: dict[str, Any] | None = None) -> dict[str, str]:
    """Return normalized HH:MM meal cutoff times for headcount calculation."""
    raw = (site or {}).get("meal_cutoffs")
    out = dict(DEFAULT_MEAL_CUTOFFS)
    if isinstance(raw, dict):
        for k in ("breakfast", "lunch", "dinner"):
            v = str(raw.get(k) or "").strip()
            if len(v) == 5 and v[2] == ":" and v[:2].isdigit() and v[3:].isdigit():
                out[k] = v
    return out



def _plusnik_pct_bg(pct: int) -> str:
    """Return heatmap background color for a plusnik percentage (matching spreadsheet palette)."""
    if pct >= 85:
        return "#4ade80"
    if pct >= 65:
        return "#5eead4"
    if pct >= 45:
        return "#60a5fa"
    if pct >= 25:
        return "#818cf8"
    if pct > 0:
        return "#f87171"
    return "#fca5a5"


def _build_plusnik_matrix(
    plusnik: dict[str, Any],
    apps: list[dict[str, Any]],
    study_group_filter: str = "",
) -> dict[str, Any]:
    """Compute multi-sheet plusnik matrix: per-sheet sums & %, per-problem solve rates, sheet groups, and overall rating."""
    all_sheets = plusnik.get("sheets") or []
    sg_list = plusnik.get("sheet_groups") or [{"group_id": "sg_default", "name": "Основная", "is_default": True}]
    sg_name_by_id = {str(g.get("group_id")): str(g.get("name") or "Основная") for g in sg_list}
    def_sg_id = next((str(g["group_id"]) for g in sg_list if g.get("is_default")), str(sg_list[0]["group_id"]))
    if study_group_filter and study_group_filter != "__all__":
        sheets = [
            sh for sh in all_sheets
            if (not str(sh.get("group_name") or "").strip()) or str(sh.get("group_name") or "").strip() == study_group_filter
        ]
    else:
        sheets = list(all_sheets)
    all_marks = plusnik.get("marks") if isinstance(plusnik.get("marks"), dict) else {}
    n_students = len(apps)
    sheets_view: list[dict[str, Any]] = []
    rows_view: list[dict[str, Any]] = []
    for a in apps:
        lid = str(a["local_id"])
        cur_grp = str(a.get("study_group") or "").strip()
        transferred_to = ""
        if study_group_filter and study_group_filter != "__all__" and cur_grp and cur_grp != study_group_filter:
            transferred_to = cur_grp
        row = {
            "local_id": lid,
            "full_name": a.get("full_name") or a.get("display_label") or a.get("login") or lid,
            "grade": a.get("grade"),
            "study_group": cur_grp,
            "transferred_to": transferred_to,
            "overall_total": 0.0,
            "overall_max": 0.0,
            "overall_pct": 0,
            "overall_bg": _plusnik_pct_bg(0),
            "sheets": {},
        }
        rows_view.append(row)

    grand_max = 0.0
    for sh in sheets:
        sid = str(sh.get("sheet_id") or "")
        probs = [str(pr) for pr in (sh.get("problems") or [])]
        p_max_map = {pr: _sheet_problem_max(sh, pr) for pr in probs}
        max_total = round(sum(p_max_map.values()), 2)
        grand_max = round(grand_max + max_total, 2)
        sh_marks = all_marks.get(sid) if isinstance(all_marks.get(sid), dict) else {}
        prob_sums = {pr: 0.0 for pr in probs}
        pct_sum = 0.0
        for row in rows_view:
            lid = row["local_id"]
            st_m = sh_marks.get(lid) if isinstance(sh_marks.get(lid), dict) else {}
            cells: dict[str, str] = {}
            st_total = 0.0
            for pr in probs:
                cell_obj = st_m.get(pr)
                m_str = str(cell_obj.get("mark", "")) if isinstance(cell_obj, dict) else str(cell_obj or "")
                disp, val = _parse_plusnik_mark_value(m_str, p_max_map[pr])
                cells[pr] = disp
                st_total += val
                if p_max_map[pr] > 0:
                    prob_sums[pr] += min(1.0, val / p_max_map[pr])
            st_total = round(st_total, 2)
            st_pct = round((st_total / max_total) * 100) if max_total > 0 else 0
            pct_sum += st_pct
            row["sheets"][sid] = {
                "total": st_total,
                "pct": st_pct,
                "bg": _plusnik_pct_bg(st_pct),
                "cells": cells,
            }
            row["overall_total"] = round(row["overall_total"] + st_total, 2)
        avg_pct = round(pct_sum / n_students, 1) if n_students > 0 else 0.0
        problem_rates = {
            pr: (round(prob_sums[pr] / n_students, 1) if n_students > 0 else 0.0)
            for pr in probs
        }
        sheets_view.append(
            {
                "sheet_id": sid,
                "title": str(sh.get("title") or "Листок"),
                "date": str(sh.get("date") or ""),
                "group_name": str(sh.get("group_name") or ""),
                "sheet_group_id": str(sh.get("sheet_group_id") or def_sg_id),
                "sheet_group_name": sg_name_by_id.get(str(sh.get("sheet_group_id") or def_sg_id), sg_name_by_id.get(def_sg_id, "Основная")),
                "default_max": float(sh.get("default_max") or 1.0),
                "problems": probs,
                "problem_max": p_max_map,
                "max_total": max_total,
                "avg_pct": avg_pct,
                "problem_rates": problem_rates,
            }
        )

    for row in rows_view:
        row["overall_max"] = grand_max
        row["overall_pct"] = round((row["overall_total"] / grand_max) * 100) if grand_max > 0 else 0
        row["overall_bg"] = _plusnik_pct_bg(row["overall_pct"])

    return {"sheets": sheets_view, "sheet_groups": sg_list, "rows": rows_view, "grand_max": grand_max}


def _is_sysadmin(human: HumanPrincipal) -> bool:
    """Return True if human has SYSTEM_ADMIN privileges (fallback to legacy ADMIN only when global_roles is empty)."""
    if human.global_roles:
        return "SYSTEM_ADMIN" in human.global_roles
    return human.role == "ADMIN"


def _is_admin(human: HumanPrincipal) -> bool:
    """Return True if human has SYSTEM_ADMIN, SITE_ADMIN, or legacy ADMIN role."""
    return _is_sysadmin(human) or "SITE_ADMIN" in human.global_roles


def _is_support(human: HumanPrincipal) -> bool:
    """Return True if human has SUPPORT role (fallback to legacy SUPPORT only when global_roles is empty)."""
    if human.global_roles:
        return "SUPPORT" in human.global_roles
    return human.role == "SUPPORT"


STAFF_MANAGE_ROLES: set[str] = {
    "EVENT_ORGANIZER",
    "CAMP_CURATOR",
    "TEAM_LEADER",
    "COUNSELOR",
    "TEACHER",
    "JURY",
    "LEADER_MODERATOR",
    "JURY_CHAIR",
    "JURY_MEMBER",
    "GRADER",
    "PROCTOR",
}

ROLE_LABELS: dict[str, str] = {
    "APPLICANT": "Ученик",
    "STUDENT": "Ученик",
    "PARENT": "Родитель",
    "TEAM_LEADER": "Вожатый / Руководитель",
    "COUNSELOR": "Вожатый",
    "TEACHER": "Педагог",
    "CAMP_CURATOR": "Куратор сборов",
    "JURY": "Член жюри",
    "JURY_MEMBER": "Член жюри",
    "GRADER": "Проверяющий",
    "PROCTOR": "Наблюдатель",
    "JURY_CHAIR": "Председатель жюри",
    "EVENT_ORGANIZER": "Организатор",
    "LEADER_MODERATOR": "Модератор",
    "VENUE_ADMIN": "Администратор площадки",
    "SUPPORT": "Поддержка",
    "SITE_ADMIN": "Администратор",
    "ADMIN": "Сисадмин",
    "SYSTEM_ADMIN": "Сисадмин",
}

CAMP_STATUS_LABELS: dict[str, str] = {
    "SELECTED": "Вы в списке отобранных (ожидайте приглашения)",
    "INVITED": "Приглашены — заполните анкету и загрузите документы",
    "REMINDED": "Напоминание: заполните анкету и загрузите документы",
    "DOCS_UPLOADED": "Документы отправлены на проверку",
    "DOCS_REJECTED": "Нужно исправить документы (см. замечание)",
    "CONFIRMED": "Участие подтверждено",
    "CHECKED_IN": "Участие подтверждено",
    "DEPARTED": "Участие подтверждено",
    "DECLINED": "Вы отказались от участия",
}

CAMP_ADMIN_STATUS_LABELS: dict[str, str] = {
    "SELECTED": "Отобран",
    "INVITED": "Приглашён",
    "REMINDED": "Приглашён",
    "DOCS_UPLOADED": "Проверка документов",
    "DOCS_REJECTED": "Замечания по док.",
    "CONFIRMED": "Подтвердил",
    "CHECKED_IN": "Подтвердил",
    "DEPARTED": "Подтвердил",
    "DECLINED": "Отказался",
}

MODULE_LABELS: dict[str, str] = {
    "camp": "Учебные сборы",
    "works": "Работы",
    "probnik": "Работы",
    "rating": "Рейтинги",
}


def _human_role_label(human: HumanPrincipal | None) -> str:
    """Return primary Russian role label for a human principal."""
    if not human:
        return ""
    for rc in (
        "SYSTEM_ADMIN",
        "SITE_ADMIN",
        "ADMIN",
        "SUPPORT",
        "EVENT_ORGANIZER",
        "CAMP_CURATOR",
        "TEAM_LEADER",
        "JURY_CHAIR",
        "JURY",
        "LEADER_MODERATOR",
        "VENUE_ADMIN",
        "PARENT",
        "STUDENT",
    ):
        if rc in human.global_roles or human.role == rc:
            return ROLE_LABELS.get(rc, rc)
    return ROLE_LABELS.get(human.role, human.role)


def _flash_redirect(path: str, msg: str, *, param: str = "msg") -> RedirectResponse:
    """Return 303 redirect with URL-encoded flash query parameter, preserving existing query string and fragment."""
    base, sep_hash, frag = path.partition("#")
    joiner = "&" if "?" in base else "?"
    url = f"{base}{joiner}{param}={quote_plus(msg)}"
    if sep_hash:
        url = f"{url}#{frag}"
    return RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)


_TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh",
    "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
    "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "h", "ц": "ts",
    "ч": "ch", "ш": "sh", "щ": "sch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}


def _slugify_key(label: str, fallback: str = "field") -> str:
    out: list[str] = []
    for ch in label.strip().lower():
        if ch in _TRANSLIT:
            out.append(_TRANSLIT[ch])
        elif ch.isalnum():
            out.append(ch)
        else:
            out.append("_")
    slug = "_".join(part for part in "".join(out).split("_") if part)[:32]
    return slug or fallback


def _is_safe_app_url(url: str) -> bool:
    """Allow only relative paths (/...) or http(s) URLs for external nav_apps."""
    raw = url.strip()
    if raw.startswith("/") and not raw.startswith("//"):
        return True
    parsed = urlparse(raw)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _visible_nav_apps(site: dict[str, Any], human: HumanPrincipal | None) -> list[dict[str, Any]]:
    """Filter configured external nav_apps by the current user's roles."""
    apps = site.get("nav_apps") or []
    if not human:
        return []
    if _is_admin(human):
        return list(apps)
    user_roles = set(human.global_roles) | {human.role}
    visible: list[dict[str, Any]] = []
    for app in apps:
        req = app.get("required_roles") or []
        if not req or user_roles.intersection(req):
            visible.append(app)
    return visible



class UiPortalDeps:
    """Shared dependency container passed from Core UI router to modular feature routers."""

    def __init__(
        self,
        store: CoreStore,
        log_port: LogPortEmitter,
        templates: Jinja2Templates,
        vault: FileVaultDriver,
        cookie_secure: bool = True,
        cookie_domain: str | None = None,
        pii_cipher: Any = None,
    ) -> None:
        """Bind core store, log port, templates, file vault, and cookie settings."""
        self.store = store
        self.log_port = log_port
        self.templates = templates
        self.vault = vault
        self.cookie_secure = cookie_secure
        self.cookie_domain = cookie_domain
        self.pii_cipher = pii_cipher

    async def current_human_optional(
        self,
        olympiad_session: str | None = Cookie(default=None),
    ) -> HumanPrincipal | None:
        """Resolve optional human principal from HttpOnly session cookie."""
        if not olympiad_session:
            return None
        try:
            sid = UUID(olympiad_session)
        except ValueError:
            return None
        return await self.store.resolve_session(sid)

    async def require_ui_human(
        self,
        olympiad_session: str | None = Cookie(default=None),
    ) -> HumanPrincipal:
        """Require authenticated human session for portal routes."""
        human = await self.current_human_optional(olympiad_session=olympiad_session)
        if human is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Login required")
        return human

    def render(
        self,
        template_name: str,
        context: dict[str, Any],
        status_code: int = 200,
    ) -> HTMLResponse:
        """Render Jinja2 template directly to HTMLResponse."""
        rendered = self.templates.get_template(template_name).render(context)
        return HTMLResponse(content=rendered, status_code=status_code)

    async def can_manage_event(self, human: HumanPrincipal, event_id: UUID) -> bool:
        """Return True if human is global admin or assigned event staff with management rights."""
        if _is_admin(human):
            return True
        return await self.store.has_event_role(human.user_id, event_id, STAFF_MANAGE_ROLES)

    async def ctx(
        self,
        request: Request,
        human: HumanPrincipal | None,
        active_nav: str = "",
        **extra: Any,
    ) -> dict[str, Any]:
        """Build common Jinja2 template context shared across Core and all module UI pages."""
        site = await self.store.get_site_settings()
        has_staff = bool(await self.store.list_staff_events(human.user_id)) if human else False
        human_display_name = human.login if human else ""
        if human and human.subject_gid:
            try:
                _dos = await self.store.get_student_dossier(human.subject_gid, pii_cipher=self.pii_cipher)
                if _dos and isinstance(_dos.get("pii"), dict) and _dos["pii"].get("full_name"):
                    human_display_name = str(_dos["pii"]["full_name"])
            except Exception:
                pass
        dyn_mod_labels = dict(MODULE_LABELS)
        if isinstance(site.get("module_names"), dict):
            for _mk, _mv in site["module_names"].items():
                if str(_mv).strip():
                    dyn_mod_labels[str(_mk)] = str(_mv).strip()
        return {
            "request": request,
            "human": human,
            "human_display_name": human_display_name,
            "human_role_label": _human_role_label(human),
            "role_labels": ROLE_LABELS,
            "camp_status_labels": CAMP_STATUS_LABELS,
            "module_labels": dyn_mod_labels,
            "site": site,
            "visible_nav_apps": _visible_nav_apps(site, human),
            "is_admin": _is_admin(human) if human else False,
            "is_sysadmin": _is_sysadmin(human) if human else False,
            "is_support": _is_support(human) if human else False,
            "has_staff_events": has_staff,
            "active_nav": active_nav,
            **extra,
        }


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
_PHONE_ALLOWED_RE = re.compile(r"^[+\d][\d\s\-()]{8,24}$")
_TG_RE = re.compile(r"^(@?[a-zA-Z0-9_]{5,32}|https?://t\.me/[a-zA-Z0-9_]{5,32})$")


def validate_profile_fields(updates: dict[str, Any], grade_raw: str = "") -> list[str]:
    """Validate format of student profile fields (email, phone, birth_date, telegram, grade); return Russian error list."""
    errors: list[str] = []

    email = str(updates.get("email") or "").strip()
    if email and not _EMAIL_RE.match(email):
        errors.append("Некорректный формат Email (пример: student@example.ru)")

    for key, label in (("phone", "Телефон"), ("parent_phone", "Телефон родителя")):
        raw = str(updates.get(key) or "").strip()
        if raw:
            digits = re.sub(r"\D", "", raw)
            if not _PHONE_ALLOWED_RE.match(raw) or not (10 <= len(digits) <= 15):
                errors.append(f"Некорректный формат поля «{label}» (укажите 10–15 цифр, напр. +7 999 123-45-67)")

    bdate = str(updates.get("birth_date") or "").strip()
    if bdate:
        parsed_ok = False
        cur_year = datetime.now(timezone.utc).year
        for fmt in ("%d.%m.%Y", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(bdate, fmt)
                if 1920 <= dt.year <= cur_year:
                    parsed_ok = True
                    break
            except ValueError:
                pass
        if not parsed_ok:
            errors.append("Некорректная дата рождения (используйте формат ДД.ММ.ГГГГ, напр. 14.05.2010)")

    tg = str(updates.get("telegram") or "").strip()
    if tg and not _TG_RE.match(tg):
        errors.append("Некорректный Telegram (укажите @username от 5 символов латиницей/цифрами/подчёркиванием)")

    g_s = str(grade_raw or "").strip()
    if g_s:
        if not g_s.isdigit() or not (1 <= int(g_s) <= 12):
            errors.append("Класс должен быть числом от 1 до 12")

    return errors


def validate_question_value(value: str, validator: str, label: str = "Поле") -> str | None:
    """Validate a custom camp questionnaire answer against an optional format filter (email, phone, date)."""
    val = (value or "").strip()
    kind = (validator or "").strip().lower()
    if not val or not kind or kind == "none":
        return None
    if kind == "email":
        if not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$", val):
            return f"Поле «{label}»: некорректный Email (например name@example.com)"
    elif kind == "phone":
        digits = re.sub(r"\D", "", val)
        if not (10 <= len(digits) <= 15):
            return f"Поле «{label}»: укажите корректный телефон (10–15 цифр)"
    elif kind == "date":
        if not re.match(r"^(\d{2}\.\d{2}\.\d{4}|\d{4}-\d{2}-\d{2})$", val):
            return f"Поле «{label}»: укажите дату в формате ДД.ММ.ГГГГ"
    return None

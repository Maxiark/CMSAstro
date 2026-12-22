"""Thin Unified Web Portal router (Jinja2 SSR + HTMX) over Minimal Core."""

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
from src.modules import camp_schedule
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

EVENT_STAFF_ROLES: tuple[str, ...] = ("EVENT_ORGANIZER", "CAMP_CURATOR", "TEAM_LEADER", "JURY_CHAIR", "JURY_MEMBER", "PROCTOR", "GRADER")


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
    "TEAM_LEADER",
    "JURY",
    "JURY_CHAIR",
    "EVENT_ORGANIZER",
    "LEADER_MODERATOR",
    "VENUE_ADMIN",
    "DOSSIER_VIEWER",
    "FULL_DOSSIER_ACCESS",
    "SUPPORT",
    "SYSTEM_ADMIN",
]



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


def _is_admin(human: HumanPrincipal) -> bool:
    return "SYSTEM_ADMIN" in human.global_roles or human.role == "ADMIN"


def _is_support(human: HumanPrincipal) -> bool:
    return "SUPPORT" in human.global_roles or human.role == "SUPPORT"


STAFF_MANAGE_ROLES: set[str] = {
    "EVENT_ORGANIZER",
    "CAMP_CURATOR",
    "TEAM_LEADER",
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
    "TEAM_LEADER": "Руководитель / Тренер",
    "CAMP_CURATOR": "Куратор сборов",
    "JURY": "Член жюри",
    "JURY_CHAIR": "Председатель жюри",
    "EVENT_ORGANIZER": "Организатор",
    "LEADER_MODERATOR": "Модератор",
    "VENUE_ADMIN": "Администратор площадки",
    "SUPPORT": "Поддержка",
    "ADMIN": "Администратор",
    "SYSTEM_ADMIN": "Администратор",
}

CAMP_STATUS_LABELS: dict[str, str] = {
    "SELECTED": "Вы в списке отобранных (ожидайте приглашения)",
    "INVITED": "Приглашены — заполните анкету и загрузите документы",
    "REMINDED": "Напоминание: заполните анкету и загрузите документы",
    "DOCS_UPLOADED": "Документы отправлены на проверку",
    "DOCS_REJECTED": "Нужно исправить документы (см. замечание)",
    "CONFIRMED": "Участие подтверждено",
    "CHECKED_IN": "На сборах",
    "DEPARTED": "Уехал со сборов",
    "DECLINED": "Вы отказались от участия",
}

MODULE_LABELS: dict[str, str] = {
    "camp": "Учебные сборы",
    "probnik": "Пробный тур",
}


def _human_role_label(human: HumanPrincipal | None) -> str:
    if not human:
        return ""
    for rc in (
        "SYSTEM_ADMIN",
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


def _flash_redirect(path: str, msg: str) -> RedirectResponse:
    return RedirectResponse(f"{path}?msg={quote_plus(msg)}", status_code=status.HTTP_303_SEE_OTHER)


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


def build_ui_router(
    store: CoreStore,
    log_port: LogPortEmitter,
    cookie_secure: bool = True,
    cookie_domain: str | None = None,
    pii_cipher: Any = None,
    file_vault: FileVaultDriver | None = None,
) -> APIRouter:
    """Create SSR/HTMX portal router bound to CoreStore and LogPortEmitter."""
    router = APIRouter(include_in_schema=False)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    vault = file_vault or _build_default_file_vault()
    rejected_batches: dict[str, bytes] = {}
    credentials_batches: dict[str, bytes] = {}

    async def current_human_optional(
        olympiad_session: str | None = Cookie(default=None),
    ) -> HumanPrincipal | None:
        """Resolve optional human principal from HttpOnly cookie."""
        if not olympiad_session:
            return None
        try:
            sid = UUID(olympiad_session)
        except ValueError:
            return None
        return await store.resolve_session(sid)

    async def require_ui_human(
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> HumanPrincipal:
        """Require authenticated human session for portal routes."""
        if human is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Login required")
        return human

    def _render(
        template_name: str,
        context: dict[str, Any],
        status_code: int = 200,
    ) -> HTMLResponse:
        """Render Jinja2 template directly to HTMLResponse (immune to Starlette TemplateResponse signature changes)."""
        rendered = templates.get_template(template_name).render(context)
        return HTMLResponse(content=rendered, status_code=status_code)

    async def _can_manage_event(human: HumanPrincipal, event_id: UUID) -> bool:
        if _is_admin(human):
            return True
        return await store.has_event_role(human.user_id, event_id, STAFF_MANAGE_ROLES)

    async def _ctx(
        request: Request,
        human: HumanPrincipal | None,
        active_nav: str = "",
        **extra: Any,
    ) -> dict[str, Any]:
        site = await store.get_site_settings()
        has_staff = bool(await store.list_staff_events(human.user_id)) if human else False
        human_display_name = human.login if human else ""
        if human and human.subject_gid:
            try:
                _dos = await store.get_student_dossier(human.subject_gid, pii_cipher=pii_cipher)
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
            "is_support": _is_support(human) if human else False,
            "has_staff_events": has_staff,
            "active_nav": active_nav,
            **extra,
        }

    @router.get("/")
    async def index(human: HumanPrincipal | None = Depends(current_human_optional)) -> RedirectResponse:
        """Redirect visitors to /admin, /staff/events, /me, or /login based on session and role."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if _is_admin(human) or _is_support(human):
            return RedirectResponse("/admin", status_code=status.HTTP_303_SEE_OTHER)
        if await store.list_staff_events(human.user_id):
            return RedirectResponse("/staff/events", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse("/me", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> HTMLResponse:
        """Render portal login page."""
        return _render("login.html", await _ctx(request, None, active_nav="login", error=None))

    @router.post("/login")
    async def login_submit(
        request: Request,
        login: str = Form(...),
        password: str = Form(...),
    ) -> Any:
        """Authenticate via CoreStore and set HttpOnly session cookie."""
        res = await store.authenticate_human(login, password)
        if res is None:
            log_port.emit(f"login:{login}", "auth.login_ui", "core.users", "DENY")
            return _render(
                "login.html",
                await _ctx(request, None, active_nav="login", error="Неверный логин, пароль или учётная запись не активна."),
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        principal, session_id, _exp = res
        log_port.emit(f"user:{principal.user_id}", "auth.login_ui", "core.sessions", "ALLOW")
        if _is_admin(principal) or _is_support(principal):
            target = "/admin"
        elif await store.list_staff_events(principal.user_id):
            target = "/staff/events"
        else:
            target = "/me"
        resp = RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)
        resp.set_cookie(
            key="olympiad_session",
            value=str(session_id),
            httponly=True,
            samesite="lax",
            secure=cookie_secure,
            domain=cookie_domain,
        )
        return resp

    @router.post("/logout")
    async def logout() -> RedirectResponse:
        """Clear session cookie and redirect to /login."""
        resp = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        resp.delete_cookie("olympiad_session", domain=cookie_domain)
        return resp

    @router.get("/register", response_class=HTMLResponse)
    async def register_page(request: Request, invite: str = "") -> HTMLResponse:
        """Render self-registration / invite-registration page."""
        return _render(
            "register.html",
            await _ctx(request, None, active_nav="register", invite_code=invite.strip(), error=None, success=None),
        )

    @router.post("/register", response_class=HTMLResponse)
    async def register_submit(
        request: Request,
        login: str = Form(...),
        password: str = Form(...),
        grade: str = Form(default=""),
        region: str = Form(default=""),
        invite_code: str = Form(default=""),
    ) -> HTMLResponse:
        """Process registration form obeying site registration_mode and invite constraints."""
        parsed_grade: int | None = None
        if grade.strip():
            try:
                parsed_grade = int(grade.strip())
            except ValueError:
                return _render(
                    "register.html",
                    await _ctx(
                        request,
                        None,
                        active_nav="register",
                        invite_code=invite_code.strip(),
                        error="Класс должен быть целым числом (например, 10).",
                        success=None,
                    ),
                    status_code=status.HTTP_400_BAD_REQUEST,
                )
        res = await store.register_user(
            login=login,
            password=password,
            grade=parsed_grade,
            region=region.strip() or None,
            invite_code=invite_code.strip() or None,
        )
        if not res["ok"]:
            log_port.emit(f"login:{login}", "auth.register", "core.users", "DENY", {"reason": res["error"]})
            return _render(
                "register.html",
                await _ctx(
                    request,
                    None,
                    active_nav="register",
                    invite_code=invite_code.strip(),
                    error=res["error"],
                    success=None,
                ),
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        log_port.emit(
            f"user:{res['user_id']}",
            "auth.register",
            "core.users",
            "ALLOW",
            {"status": res["status"], "role": res["role"]},
        )
        msg = (
            "Заявка на регистрацию отправлена. Учётная запись заработает после одобрения администратором."
            if res["status"] == "PENDING"
            else "Учётная запись создана! Теперь можно войти на портал."
        )
        return _render(
            "register.html",
            await _ctx(request, None, active_nav="register", invite_code="", error=None, success=msg),
            status_code=status.HTTP_201_CREATED,
        )

    @router.get("/me", response_class=HTMLResponse)
    async def me_page(
        request: Request,
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Student Personal Cabinet (editable profile, invited events, humanized results, parent invite)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        profile_data = (
            await store.get_my_profile(human.subject_gid)
            if human.subject_gid
            else {"grade": None, "region": None, "visible_facts": {}}
        )
        my_pii: dict[str, Any] = {}
        if human.subject_gid:
            dos = await store.get_student_dossier(human.subject_gid, pii_cipher=pii_cipher)
            if dos and isinstance(dos.get("pii"), dict):
                my_pii = dict(dos["pii"])
        profile = {"role": _human_role_label(human), **profile_data}
        my_events = await store.list_my_events(human.subject_gid) if human.subject_gid else []
        my_announcements = await store.list_my_camp_announcements(human.subject_gid) if human.subject_gid else []
        field_descriptions = await store.get_field_descriptions()
        return _render(
            "me.html",
            await _ctx(
                request,
                human,
                active_nav="me",
                profile=profile,
                my_pii=my_pii,
                msg=msg,
                my_events=my_events,
                my_announcements=my_announcements,
                field_descriptions=field_descriptions,
            ),
        )

    @router.post("/me/profile")
    async def me_update_profile(
        full_name: str = Form(default=""),
        birth_date: str = Form(default=""),
        grade: str = Form(default=""),
        region: str = Form(default=""),
        school: str = Form(default=""),
        phone: str = Form(default=""),
        email: str = Form(default=""),
        telegram: str = Form(default=""),
        parent_name: str = Form(default=""),
        parent_phone: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Allow a logged-in student to update their own encrypted PII card and record last-modified timestamp."""
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No subject profile bound")
        grade_int = int(grade.strip()) if grade.strip().isdigit() else None
        now_stamp = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M")
        updates = {
            "full_name": full_name,
            "birth_date": birth_date,
            "school": school,
            "phone": phone,
            "email": email,
            "telegram": telegram,
            "parent_name": parent_name,
            "parent_phone": parent_phone,
            "_updated_at": now_stamp,
        }
        await store.update_student_pii_card(
            human.subject_gid, updates=updates, grade=grade_int, region=region.strip() or None, pii_cipher=pii_cipher
        )
        log_port.emit(f"user:{human.user_id}", "profile.self_edit", str(human.subject_gid), "ALLOW")
        return RedirectResponse("/me?msg=Личные+данные+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/me/parent-invite", response_class=HTMLResponse)
    async def me_create_parent_invite(human: HumanPrincipal = Depends(require_ui_human)) -> HTMLResponse:
        """HTMX endpoint: generate a 24h single-use invite link to bind a parent account automatically."""
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No subject profile bound")
        inv = await store.create_invite(
            label="Приглашение родителя",
            preset_global_role="PARENT",
            preset_event_id=None,
            preset_event_role=None,
            max_uses=1,
            requires_approval=False,
            expires_hours=24,
            created_by=human.user_id,
            link_to_subject_gid=human.subject_gid,
            link_relation_type="PARENT_OF",
        )
        log_port.emit(f"user:{human.user_id}", "invites.parent_create", inv["code"], "ALLOW")
        inv_path = f"/register?invite={inv['code']}"
        return HTMLResponse(
            f'<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px;">'
            f'<span>Одноразовая ссылка для родителя (24ч): <code>{inv_path}</code></span>'
            f'<button type="button" class="btn btn--sm" onclick="copyInviteUrl(this, \'{inv_path}\')">Копировать</button>'
            f"</div>"
        )

    @router.get("/staff/events", response_class=HTMLResponse)
    async def staff_events_page(
        request: Request, human: HumanPrincipal | None = Depends(current_human_optional)
    ) -> Any:
        """Render assigned events dashboard for coaches, curators, organizers, and jury."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        staff_events = await store.list_staff_events(human.user_id)
        return _render(
            "staff_events.html",
            await _ctx(request, human, active_nav="staff_events", staff_events=staff_events),
        )

    @router.get("/admin", response_class=HTMLResponse)
    async def admin_page(
        request: Request,
        module: str = "",
        show: str = "active",
        cal_month: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Admin Console with module sidebar, upcoming/past split, and interactive calendar."""
        from datetime import date as _date

        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not (_is_admin(human) or _is_support(human)):
            log_port.emit(f"user:{human.user_id}", "ui.admin", "/admin", "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN or SUPPORT required")
        _site_cur = await store.get_site_settings()
        all_events = await store.list_events()
        for e in all_events:
            e["manage_url"] = _event_manage_url(e)
            e["module_label"] = _module_display_name(str(e.get("module_id") or ""), site=_site_cur)
        active_events = [e for e in all_events if not e.get("archived")]
        archived_events = [e for e in all_events if e.get("archived")]
        modules = await store.list_modules()
        for m in modules:
            m["ui_name"] = _module_display_name(str(m["module_id"]), str(m.get("display_name") or ""), site=_site_cur)

        # Build collapsible left sidebar grouped by module type
        mod_order: list[str] = ["camp", "probnik", "rating"]
        for m in modules:
            if m["module_id"] not in mod_order:
                mod_order.append(m["module_id"])
        for e in active_events:
            if e["module_id"] not in mod_order:
                mod_order.append(e["module_id"])
        sidebar_modules = []
        for mid in mod_order:
            evs_m = [e for e in active_events if e["module_id"] == mid]
            m_info = next((m for m in modules if m["module_id"] == mid), None)
            if m_info or evs_m:
                sidebar_modules.append({
                    "module_id": mid,
                    "label": _module_display_name(mid, (m_info or {}).get("display_name", ""), site=_site_cur),
                    "active_events": evs_m,
                })

        selected_module = module.strip()
        show_tab = show if show in {"active", "archived", "all"} else "active"
        base_list = archived_events if show_tab == "archived" else (all_events if show_tab == "all" else active_events)
        if selected_module:
            base_list = [e for e in base_list if e["module_id"] == selected_module]

        today = _date.today()
        upcoming_events = []
        past_events = []
        for e in base_list:
            sd = _parse_iso_date(str(e.get("start_date") or ""))
            ed = _parse_iso_date(str(e.get("end_date") or "")) or sd
            if ed is not None and ed < today:
                past_events.append(e)
            else:
                upcoming_events.append(e)
        upcoming_events.sort(key=lambda e: (str(e.get("start_date") or "9999-12-31"), str(e.get("title") or "")))
        past_events.sort(key=lambda e: str(e.get("end_date") or e.get("start_date") or ""), reverse=True)

        calendar_data = _build_admin_calendar(active_events, cal_month=cal_month)
        return _render(
            "admin.html",
            await _ctx(
                request,
                human,
                active_nav="admin",
                events=base_list,
                upcoming_events=upcoming_events,
                past_events=past_events,
                active_count=len(active_events),
                archived_count=len(archived_events),
                show_tab=show_tab,
                selected_module=selected_module,
                selected_module_label=_module_display_name(selected_module, site=_site_cur) if selected_module else "Мероприятия",
                sidebar_modules=sidebar_modules,
                calendar_data=calendar_data,
                modules=modules,
            ),
        )

    @router.get("/admin/settings", response_class=HTMLResponse)
    async def admin_settings_page(
        request: Request,
        saved: str = "",
        tab: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Site Settings & External Layer-3 Services console (ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        _site_s = await store.get_site_settings()
        modules = await store.list_modules()
        for _m in modules:
            _m["ui_name"] = _module_display_name(str(_m["module_id"]), str(_m.get("display_name") or ""), site=_site_s)
        catalog = await store.list_field_catalog()
        active_tab = tab.strip() or ("modules" if request.query_params.get("modules") else "portal")
        return _render(
            "admin_settings.html",
            await _ctx(
                request,
                human,
                active_nav="admin_settings",
                active_tab=active_tab,
                saved=bool(saved),
                msg=request.query_params.get("msg", ""),
                error=request.query_params.get("error", ""),
                issued_module_key=None,
                open_modules=bool(request.query_params.get("modules")),
                modules=modules,
                catalog=catalog,
                known_roles=KNOWN_GLOBAL_ROLES,
            ),
        )

    @router.post("/admin/settings/modules/rename")
    async def admin_rename_module(
        module_id: str = Form(...),
        display_name: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Rename the UI display label of a registered module in site_settings."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        mid = module_id.strip()
        dname = display_name.strip()
        if mid and dname:
            site = await store.get_site_settings()
            mnames = dict(site.get("module_names") or {})
            mnames[mid] = dname
            await store.update_site_settings({"module_names": mnames})
            log_port.emit(f"user:{human.user_id}", "settings.module_rename", mid, "ALLOW", {"display_name": dname})
        return RedirectResponse("/admin/settings?tab=modules&msg=Название+модуля+обновлено", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/settings/sync-builtin-modules")
    async def admin_sync_builtin_modules(
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Register all built-in module manifests from src/modules/*/manifest.yaml (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        existing = {(m["module_id"], m["version"]) for m in await store.list_modules()}
        registered = 0
        modules_dir = REPO_ROOT / "src" / "modules"
        if modules_dir.exists():
            for mf in sorted(modules_dir.glob("*/manifest.yaml")):
                manifest = yaml.safe_load(mf.read_text(encoding="utf-8"))
                if not isinstance(manifest, dict) or not manifest.get("module_id"):
                    continue
                key = (str(manifest["module_id"]), str(manifest.get("version", "1.0.0")))
                if key in existing:
                    continue
                raw_key = "mod_" + secrets.token_urlsafe(24)
                await store.register_module(manifest, hash_api_key(raw_key))
                registered += 1
        log_port.emit(f"user:{human.user_id}", "modules.sync_builtin", "module_registry", "ALLOW", {"registered": registered})
        return RedirectResponse("/admin/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/settings/modules/register", response_class=HTMLResponse)
    async def admin_register_module_yaml(
        request: Request,
        manifest_yaml: str = Form(default=""),
        manifest_file: UploadFile | None = File(default=None),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """Validate and register a custom module manifest.yaml from Settings (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        raw_yaml = manifest_yaml.strip()
        if manifest_file is not None and manifest_file.filename:
            file_bytes = await manifest_file.read()
            if file_bytes:
                raw_yaml = file_bytes.decode("utf-8", errors="replace").strip()

        async def _err(msg_text: str) -> HTMLResponse:
            return _render(
                "admin_settings.html",
                await _ctx(
                    request,
                    human,
                    active_nav="admin_settings",
                    saved=False,
                    msg="",
                    error=msg_text,
                    issued_module_key=None,
                    open_modules=True,
                    modules=await store.list_modules(),
                    catalog=await store.list_field_catalog(),
                    known_roles=KNOWN_GLOBAL_ROLES,
                ),
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        if not raw_yaml:
            return await _err("Укажите текст manifest.yaml или прикрепите YAML-файл.")
        try:
            manifest = yaml.safe_load(raw_yaml)
        except Exception as exc:
            return await _err(f"Ошибка разбора YAML: {exc}")
        if not isinstance(manifest, dict):
            return await _err("manifest.yaml должен содержать YAML-объект (словарь).")

        mod_id = str(manifest.get("module_id") or "").strip()
        version = str(manifest.get("version") or "1.0.0").strip()
        display_name = str(manifest.get("display_name") or mod_id).strip()
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,40}", mod_id):
            return await _err("module_id должен быть в формате snake_case (латиница, цифры, _).")

        # Fail-closed PII & namespace validation
        forbidden_tokens = ("pii.", "full_name", "passport", "phone", "email", "address")
        reads_list = manifest.get("reads") or (manifest.get("cohort_query") or {}).get("fields") or []
        for rf in reads_list:
            rfs = str(rf).lower()
            if any(tok in rfs for tok in forbidden_tokens):
                log_port.emit(f"user:{human.user_id}", "modules.register", mod_id, "DENY", {"reason": "pii_read_forbidden"})
                return await _err(f"Запрещённое поле ПДн в reads/cohort_query: {rf}")

        expected_prefix = f"mod.{mod_id}."
        writes_raw = manifest.get("writes") or []
        for wf in writes_raw:
            if not str(wf).startswith(expected_prefix):
                return await _err(f"Поле записи '{wf}' должно начинаться с '{expected_prefix}'.")
        fw = manifest.get("facts_write")
        if isinstance(fw, dict):
            for metric in fw.get("metrics") or []:
                mkey = str(metric.get("key") or "")
                if not mkey.startswith(expected_prefix):
                    return await _err(f"Метрика '{mkey}' должна начинаться с '{expected_prefix}'.")

        manifest["module_id"] = mod_id
        manifest["version"] = version
        manifest["display_name"] = display_name
        raw_key = "mod_" + secrets.token_urlsafe(24)
        await store.register_module(manifest, hash_api_key(raw_key))
        log_port.emit(
            f"user:{human.user_id}",
            "modules.register",
            mod_id,
            "ALLOW",
            {"version": version, "display_name": display_name},
        )
        return _render(
            "admin_settings.html",
            await _ctx(
                request,
                human,
                active_nav="admin_settings",
                saved=False,
                msg=f"Модуль «{display_name}» ({mod_id} v{version}) зарегистрирован.",
                error="",
                issued_module_key=raw_key,
                open_modules=True,
                modules=await store.list_modules(),
                catalog=await store.list_field_catalog(),
                known_roles=KNOWN_GLOBAL_ROLES,
            ),
        )

    @router.post("/admin/settings")
    async def admin_settings_save(
        site_title: str = Form(...),
        site_subtitle: str = Form(default=""),
        support_contact: str = Form(default=""),
        registration_mode: str = Form(default="closed"),
        announcement_banner: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Persist core portal settings (title, subtitle, registration mode, banner, support contact)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if registration_mode not in {"closed", "invite_only", "open"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid registration_mode")
        await store.update_site_settings(
            {
                "site_title": site_title.strip() or "Олимпиадная система",
                "site_subtitle": site_subtitle.strip(),
                "support_contact": support_contact.strip(),
                "registration_mode": registration_mode,
                "announcement_banner": announcement_banner.strip(),
            }
        )
        log_port.emit(
            f"user:{human.user_id}",
            "settings.update",
            "core.site_settings",
            "ALLOW",
            {"registration_mode": registration_mode},
        )
        return RedirectResponse("/admin/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/settings/apps/add")
    async def admin_add_external_app(
        app_id: str = Form(...),
        title: str = Form(...),
        url: str = Form(...),
        required_roles: str = Form(default=""),
        open_in_new_tab: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add or update an external Layer-3 service link in the portal navbar."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        clean_id = app_id.strip()
        clean_url = url.strip()
        if not clean_id or not _is_safe_app_url(clean_url):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid app_id or URL")
        roles = [r.strip().upper() for r in required_roles.split(",") if r.strip()]
        site = await store.get_site_settings()
        apps = [a for a in (site.get("nav_apps") or []) if a.get("app_id") != clean_id]
        apps.append(
            {
                "app_id": clean_id,
                "title": title.strip() or clean_id,
                "url": clean_url,
                "required_roles": roles,
                "open_in_new_tab": bool(open_in_new_tab),
            }
        )
        await store.update_site_settings({"nav_apps": apps})
        log_port.emit(f"user:{human.user_id}", "settings.nav_app_add", clean_id, "ALLOW", {"url": clean_url})
        return RedirectResponse("/admin/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/settings/apps/{app_id}/delete")
    async def admin_delete_external_app(
        app_id: str,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Remove an external service link from the portal navbar."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        site = await store.get_site_settings()
        apps = [a for a in (site.get("nav_apps") or []) if a.get("app_id") != app_id]
        await store.update_site_settings({"nav_apps": apps})
        log_port.emit(f"user:{human.user_id}", "settings.nav_app_delete", app_id, "ALLOW")
        return RedirectResponse("/admin/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/admin/users", response_class=HTMLResponse)
    async def admin_users_page(
        request: Request,
        msg: str = "",
        tab: str = "",
        q: str = "",
        role_filter: str = "",
        status_filter: str = "",
        school_filter: str = "",
        grade_filter: str = "",
        region_filter: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Contingent, Staff & Invites Management page with left sidebar (ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        invites = await store.list_invites()
        all_users = await store.list_users_admin()
        pending_users = await store.search_users_admin(status_filter="PENDING", limit=50, pii_cipher=pii_cipher)
        staff_users = await store.search_users_admin(role_filter="STAFF", limit=100, pii_cipher=pii_cipher)
        blocked_count = sum(1 for u in all_users if u.get("status") == "BLOCKED")
        events = [e for e in await store.list_events() if not e.get("archived")]
        active_tab = tab.strip() or "search"
        has_filters = any(x.strip() for x in (q, role_filter, status_filter, school_filter, grade_filter, region_filter))
        initial_search_users = (
            await store.search_users_admin(
                query=q,
                status_filter=status_filter,
                role_filter=role_filter,
                school_filter=school_filter,
                grade_filter=grade_filter,
                region_filter=region_filter,
                limit=80,
                pii_cipher=pii_cipher,
            )
            if has_filters
            else None
        )
        return _render(
            "admin_users.html",
            await _ctx(
                request,
                human,
                active_nav="admin_users",
                active_tab=active_tab,
                invites=invites,
                pending_users=pending_users,
                staff_users=staff_users,
                initial_search_users=initial_search_users,
                blocked_count=blocked_count,
                total_users_count=len(all_users),
                events=events,
                known_roles=KNOWN_GLOBAL_ROLES,
                q=q.strip(),
                role_filter=role_filter.strip().upper(),
                status_filter=status_filter.strip().upper(),
                school_filter=school_filter.strip(),
                grade_filter=grade_filter.strip(),
                region_filter=region_filter.strip(),
                msg=msg,
            ),
        )

    @router.get("/admin/users/search", response_class=HTMLResponse)
    async def admin_users_search_partial(
        request: Request,
        q: str = "",
        status_filter: str = "",
        role_filter: str = "",
        school_filter: str = "",
        grade_filter: str = "",
        region_filter: str = "",
        show_all: str = "",
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX partial: search user accounts by FIO, login, role, school, grade, region, or status."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        has_any = any(x.strip() for x in (q, status_filter, role_filter, school_filter, grade_filter, region_filter))
        if not has_any and show_all != "1":
            return HTMLResponse(
                '<p style="margin:8px 0 0;color:var(--muted);font-size:13px;">'
                'Введите фамилию, логин, школу или выберите фильтр роли/класса/статуса.'
                '</p>'
            )
        users = await store.search_users_admin(
            query=q,
            status_filter=status_filter,
            role_filter=role_filter,
            school_filter=school_filter,
            grade_filter=grade_filter,
            region_filter=region_filter,
            limit=80,
            pii_cipher=pii_cipher,
        )
        return _render(
            "partials/user_search_results.html",
            await _ctx(
                request,
                human,
                users=users,
                known_roles=KNOWN_GLOBAL_ROLES,
                search_q=q.strip(),
                status_filter=status_filter.strip().upper(),
                role_filter=role_filter.strip().upper(),
            ),
        )

    @router.post("/admin/invites/create")
    async def admin_create_invite(
        label: str = Form(default=""),
        preset_global_role: str = Form(default="STUDENT"),
        preset_event_id: str = Form(default=""),
        max_uses: str = Form(default=""),
        expires_hours: str = Form(default="72"),
        requires_approval: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create a single-use or multi-use invite link (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        ev_uuid = UUID(preset_event_id) if preset_event_id.strip() else None
        max_u = int(max_uses.strip()) if max_uses.strip() else None
        exp_h = int(expires_hours.strip()) if expires_hours.strip() else None
        inv = await store.create_invite(
            label=label,
            preset_global_role=preset_global_role.strip() or "STUDENT",
            preset_event_id=ev_uuid,
            preset_event_role=None,
            max_uses=max_u,
            requires_approval=bool(requires_approval),
            expires_hours=exp_h,
            created_by=human.user_id,
        )
        log_port.emit(
            f"user:{human.user_id}",
            "invites.create",
            inv["code"],
            "ALLOW",
            {"role": preset_global_role, "max_uses": max_u},
        )
        return _flash_redirect("/admin/users", "Инвайт создан")

    @router.post("/admin/invites/{code}/revoke")
    async def admin_revoke_invite(code: str, human: HumanPrincipal = Depends(require_ui_human)) -> RedirectResponse:
        """Revoke an active invite code immediately."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.revoke_invite(code)
        log_port.emit(f"user:{human.user_id}", "invites.revoke", code, "ALLOW")
        return _flash_redirect("/admin/users", "Инвайт отозван")

    @router.post("/admin/users/{user_id}/status")
    async def admin_set_user_status(
        user_id: UUID,
        status_val: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Approve (ACTIVE) or block (BLOCKED) a user account."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if status_val not in {"ACTIVE", "PENDING", "BLOCKED"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status")
        if user_id == human.user_id and status_val != "ACTIVE":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot block yourself")
        await store.set_user_status(user_id, status_val)
        log_port.emit(f"user:{human.user_id}", "users.status", str(user_id), "ALLOW", {"status": status_val})
        return _flash_redirect("/admin/users", "Статус обновлён")

    @router.post("/admin/users/{user_id}/role")
    async def admin_update_user_role(
        user_id: UUID,
        role_code: str = Form(...),
        action: str = Form(default="add"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add or remove a global role for a user."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        clean_role = role_code.strip().upper()
        if action == "remove" and user_id == human.user_id and clean_role == "SYSTEM_ADMIN":
            return _flash_redirect("/admin/users", "Нельзя снять с себя роль SYSTEM_ADMIN")
        await store.set_user_global_role(user_id, clean_role, action)
        log_port.emit(
            f"user:{human.user_id}",
            "users.role",
            str(user_id),
            "ALLOW",
            {"role_code": role_code, "action": action},
        )
        return _flash_redirect("/admin/users", "Роли обновлены")

    @router.post("/admin/users/{user_id}/delete")
    async def admin_delete_user(
        user_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Delete a clean user account with zero facts/files (otherwise instruct to BLOCK)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if user_id == human.user_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot delete yourself")
        ok, info = await store.delete_user_if_clean(user_id)
        log_port.emit(f"user:{human.user_id}", "users.delete", str(user_id), "ALLOW" if ok else "DENY")
        return _flash_redirect("/admin/users", info)

    @router.post("/admin/events/create")
    async def admin_create_event(
        module_ref: str = Form(...),
        title: str = Form(...),
        dates: str = Form(default=""),
        start_date: str = Form(default=""),
        end_date: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create a new event instance with start/end dates and auto-generated default metric key (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        mod_id, mod_ver = module_ref.split("|", 1)
        cfg: dict[str, Any] = {}
        info: dict[str, str] = {}
        sd, ed = start_date.strip(), end_date.strip()
        if sd:
            info["start_date"] = sd
            info["end_date"] = ed or sd
        if dates.strip():
            info["dates"] = dates.strip()
        elif sd:
            info["dates"] = f"{sd} — {ed}" if (ed and ed != sd) else sd
        if info:
            cfg["info"] = info
        slug = _slugify_metric(title, default="score")
        cfg["default_metric_key"] = f"mod.{mod_id}.{slug}"
        ev = await store.create_event(mod_id, mod_ver, title.strip(), cfg)
        log_port.emit(f"user:{human.user_id}", "events.create", str(ev["event_id"]), "ALLOW", {"module_id": mod_id})
        return RedirectResponse(f"/admin?module={mod_id}" if mod_id else "/admin", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/events/{event_id}/archive", response_class=HTMLResponse)
    async def admin_archive_event(
        request: Request,
        event_id: UUID,
        archived: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: move an event to or from the archive (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        flag = archived.strip().lower() in {"1", "true", "yes", "on"}
        row_ev = await store.toggle_event_archived(event_id, flag)
        if row_ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(
            f"user:{human.user_id}", "events.archive", str(event_id), "ALLOW", {"archived": flag}
        )
        return _render("partials/event_row.html", await _ctx(request, human, ev=row_ev))

    @router.get("/admin/events/{event_id}", response_class=HTMLResponse)
    async def admin_event_detail_page(
        request: Request,
        event_id: UUID,
        tab: str = "scores",
        msg: str = "",
        error: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Works (Работы) management workbench with task-based grading, Excel export/import, and left tab rotation."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "events.view", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        active_tab = tab if tab in {"scores", "participants", "staff", "settings"} else "scores"
        participants = await store.list_event_participants(event_id, pii_cipher=pii_cipher)
        staff = await store.list_event_staff(event_id)
        all_users = await store.list_users_admin() if _is_admin(human) else []
        work_data = await store.get_work_tasks_and_scores(event_id)
        slug = _slugify_metric(str(ev.get("title", "")), "score")
        default_fk = work_data["metric_key"] or f"mod.{ev['module_id']}.{slug}"
        tasks = work_data["tasks"]
        task_scores = work_data["scores"]
        max_total = round(sum(float(t.get("max_score") or 0) for t in tasks), 2)
        work_totals: dict[str, float] = {}
        for p_row in participants:
            lid = p_row["local_id"]
            st_sc = task_scores.get(lid, {})
            if tasks and st_sc:
                work_totals[lid] = round(sum(float(v) for v in st_sc.values()), 2)
            elif p_row.get("primary_score") is not None:
                work_totals[lid] = round(float(p_row["primary_score"]), 2)
            else:
                work_totals[lid] = 0.0
        return _render(
            "admin_event.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                active_tab=active_tab,
                ev=ev,
                participants=participants,
                staff=staff,
                all_users=all_users,
                tasks=tasks,
                task_scores=task_scores,
                work_totals=work_totals,
                max_total=max_total,
                default_field_key=default_fk,
                event_staff_roles=EVENT_STAFF_ROLES,
                msg=msg,
                error=error,
            ),
        )

    @router.post("/admin/events/{event_id}/tasks")
    async def admin_event_save_tasks(
        request: Request,
        event_id: UUID,
        tasks_count: int = Form(default=0),
        default_max: float = Form(default=10.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Configure tasks (labels & max scores) for a Work event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        form = await request.form()
        labels = [str(v).strip() for v in form.getlist("task_label")]
        maxes = [str(v).strip() for v in form.getlist("task_max")]
        tasks: list[dict[str, Any]] = []
        if labels:
            for idx, lbl in enumerate(labels):
                if not lbl:
                    continue
                try:
                    ms = float(maxes[idx].replace(",", ".")) if idx < len(maxes) and maxes[idx] else default_max
                except ValueError:
                    ms = default_max
                tasks.append({"task_id": f"t{idx + 1}", "label": lbl, "max_score": ms})
        elif tasks_count > 0:
            n = max(1, min(25, int(tasks_count)))
            for i in range(1, n + 1):
                tasks.append({"task_id": f"t{i}", "label": f"Задача {i}", "max_score": float(default_max)})
        await store.save_work_tasks(event_id, tasks)
        log_port.emit(f"user:{human.user_id}", "events.tasks.save", str(event_id), "ALLOW", {"count": len(tasks)})
        return RedirectResponse(f"/admin/events/{event_id}?tab=scores&msg=Задания+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/events/{event_id}/tasks/add")
    async def admin_event_add_task(
        event_id: UUID,
        label: str = Form(default=""),
        max_score: float = Form(default=10.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Append a single new task column to a Work event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        task = await store.add_work_task(event_id, label=label, max_score=max_score)
        log_port.emit(f"user:{human.user_id}", "events.tasks.add", str(event_id), "ALLOW", {"label": task["label"]})
        return RedirectResponse(f"/admin/events/{event_id}?tab=scores&msg=Задача+добавлена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/events/{event_id}/task-score", response_class=HTMLResponse)
    async def admin_event_set_task_score(
        event_id: UUID,
        local_id: str = Form(...),
        task_id: str = Form(...),
        score: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: save one task score, auto-sum total, sync to core.facts, and update total cell."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        val: float | None = None
        if score.strip():
            try:
                val = float(score.strip().replace(",", "."))
            except ValueError:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Некорректный балл") from None
        res = await store.set_work_task_score(
            event_id, local_id=local_id, task_id=task_id, score=val, actor=f"user:{human.user_id}"
        )
        return HTMLResponse(
            f'<span id="work-total-{local_id}" hx-swap-oob="true" style="font-weight:700;">{res["total"]}</span>'
            f'<span style="color:var(--green);font-size:11px;">✓</span>'
        )

    @router.get("/admin/events/{event_id}/template.xlsx")
    async def admin_event_download_template_xlsx(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Download a pre-filled Excel (.xlsx) grading sheet for this Work with task columns."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        import io as _io
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill

        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        participants = await store.list_event_participants(event_id, pii_cipher=pii_cipher)
        work_data = await store.get_work_tasks_and_scores(event_id)
        tasks = work_data["tasks"]
        task_scores = work_data["scores"]

        wb = Workbook()
        ws = wb.active
        ws.title = "Ведомость"
        headers = ["ФИО", "Логин", "Класс"]
        if tasks:
            headers.extend([f"{t['label']} (макс. {t['max_score']})" for t in tasks])
            headers.append("Сумма")
        else:
            headers.append("Балл")
        ws.append(headers)
        fill = PatternFill(start_color="E0E7FF", end_color="E0E7FF", fill_type="solid")
        bold = Font(bold=True)
        for ci in range(1, len(headers) + 1):
            c = ws.cell(row=1, column=ci)
            c.font = bold
            c.fill = fill

        for p_row in participants:
            lid = p_row["local_id"]
            label = str(p_row.get("display_label") or "")
            fio = label.split(" (")[0] if " (" in label else label
            login_val = label.split(" (")[1].rstrip(")") if " (" in label else ""
            row_vals: list[Any] = [fio, login_val, p_row.get("grade") or ""]
            if tasks:
                st = task_scores.get(lid, {})
                for t in tasks:
                    row_vals.append(st.get(t["task_id"], ""))
                row_vals.append(round(sum(float(v) for v in st.values()), 2) if st else "")
            else:
                row_vals.append(p_row.get("primary_score") if p_row.get("primary_score") is not None else "")
            ws.append(row_vals)

        ws.column_dimensions["A"].width = 30
        ws.column_dimensions["B"].width = 18
        ws.column_dimensions["C"].width = 10
        for ci in range(4, len(headers) + 1):
            ws.column_dimensions[chr(64 + ci)].width = 16

        buf = _io.BytesIO()
        wb.save(buf)
        return Response(
            content=buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="work_{str(event_id)[:8]}.xlsx"'},
        )

    @router.post("/admin/events/{event_id}/settings")
    async def admin_event_save_settings(
        event_id: UUID,
        start_date: str = Form(default=""),
        end_date: str = Form(default=""),
        dates: str = Form(default=""),
        metric_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save Work settings: dates and optional custom metric_key override."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.update_event_settings(
            event_id, start_date=start_date, end_date=end_date, dates_label=dates, metric_key=metric_key
        )
        log_port.emit(f"user:{human.user_id}", "events.settings.save", str(event_id), "ALLOW")
        return RedirectResponse(f"/admin/events/{event_id}?tab=settings&msg=Настройки+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/events/{event_id}/record-score")
    async def admin_event_record_score(
        event_id: UUID,
        local_id: str = Form(...),
        field_key: str = Form(default="score"),
        score: float = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Record or update a participant's numeric score on a non-camp event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        res = await store.record_event_score(
            event_id,
            local_id.strip(),
            field_key.strip() or "score",
            score,
            actor_user_id=human.user_id,
            description=f"{ev['title']} (балл)",
        )
        if res is None:
            return _flash_redirect(f"/admin/events/{event_id}", "Не удалось сохранить балл (мероприятие заморожено или участник не найден)")
        log_port.emit(
            f"user:{human.user_id}",
            "events.record_score",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "field_key": res["field_key"], "score": score},
        )
        return _flash_redirect(f"/admin/events/{event_id}", f"Балл сохранён: {score}")

    @router.post("/admin/events/{event_id}/import-scores")
    async def admin_event_import_scores(
        event_id: UUID,
        metric_suffix: str = Form(default="score"),
        file: UploadFile = File(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Directly upload CSV/XLSX scores pre-bound to this event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        if ev.get("frozen"):
            return _flash_redirect(f"/admin/events/{event_id}", "Мероприятие заморожено — импорт невозможен")
        raw = await file.read()
        if not raw:
            return _flash_redirect(f"/admin/events/{event_id}", "Загруженный файл пуст")
        filename = (file.filename or "scores.csv").strip()
        try:
            _headers, rows = parse_tabular_bytes(filename, raw)
        except Exception as exc:
            return _flash_redirect(f"/admin/events/{event_id}", f"Ошибка чтения файла: {exc}")

        clean_suffix = _slugify_key(metric_suffix, "score")
        ev_slug = _slugify_key(str(ev["title"]), "event")
        fk = metric_suffix.strip() if metric_suffix.strip().startswith("mod.") else f"mod.{ev['module_id']}.{ev_slug}_{clean_suffix}"

        candidates = await store.list_subjects_for_import()
        match_res = match_rows_to_subjects(rows, candidates)
        saved_cnt = 0
        for item in match_res.matched:
            lid = await store.manual_add_subject(event_id, item["gid"])
            val = item["value"]
            try:
                num_val = float(val)
            except (TypeError, ValueError):
                continue
            await store.record_event_score(
                event_id,
                lid,
                fk,
                num_val,
                actor_user_id=human.user_id,
                description=f"{ev['title']} ({clean_suffix})",
            )
            saved_cnt += 1
        await store.record_import_batch(
            event_id=event_id,
            field_key=fk,
            filename=filename,
            total_rows=match_res.total_rows,
            matched_rows=saved_cnt,
            rejected_rows=len(match_res.rejected),
            created_by=human.user_id,
        )
        log_port.emit(
            f"user:{human.user_id}",
            "events.import_scores",
            str(event_id),
            "ALLOW",
            {"field_key": fk, "matched": saved_cnt, "rejected": len(match_res.rejected)},
        )
        return _flash_redirect(
            f"/admin/events/{event_id}",
            f"Импортировано баллов: {saved_cnt} (отклонено строк: {len(match_res.rejected)})",
        )

    @router.post("/admin/events/{event_id}/staff/add")
    async def admin_event_staff_add(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Assign staff member to any event (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if role_code not in EVENT_STAFF_ROLES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid event staff role")
        await store.assign_event_role(event_id, user_id, role_code.strip(), {}, human.user_id)
        log_port.emit(f"user:{human.user_id}", "events.staff_add", str(event_id), "ALLOW", {"target_user": str(user_id), "role": role_code})
        return _flash_redirect(f"/admin/events/{event_id}", "Сотрудник назначен на мероприятие")

    @router.post("/admin/events/{event_id}/staff/remove")
    async def admin_event_staff_remove(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Revoke staff role on any event (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.revoke_event_role(event_id, user_id, role_code)
        log_port.emit(f"user:{human.user_id}", "events.staff_remove", str(event_id), "ALLOW", {"target_user": str(user_id), "role": role_code})
        return _flash_redirect(f"/admin/events/{event_id}", "Назначение снято")

    @router.post("/admin/events/{event_id}/freeze", response_class=HTMLResponse)
    async def admin_freeze_event(
        request: Request, event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> HTMLResponse:
        """HTMX endpoint: freeze event and return updated table row (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        ev = await store.freeze_event(event_id)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(f"user:{human.user_id}", "events.freeze", str(event_id), "ALLOW", {"via": "ui"})
        full_events = [e for e in await store.list_events() if e["event_id"] == event_id]
        row_ev = full_events[0] if full_events else ev
        return _render("partials/event_row.html", await _ctx(request, human, ev=row_ev))

    @router.post("/admin/events/{event_id}/audit-level", response_class=HTMLResponse)
    async def admin_audit_level(
        request: Request,
        event_id: UUID,
        audit_level: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: toggle STANDARD/PROTOCOL audit level and return updated row (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if audit_level not in {"STANDARD", "PROTOCOL"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid audit_level")
        ev = await store.set_event_audit_level(event_id, audit_level)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(
            f"user:{human.user_id}", "events.audit_level", str(event_id), "ALLOW", {"audit_level": audit_level}
        )
        full_events = [e for e in await store.list_events() if e["event_id"] == event_id]
        row_ev = full_events[0] if full_events else ev
        return _render("partials/event_row.html", await _ctx(request, human, ev=row_ev))

    @router.get("/admin/search", response_class=HTMLResponse)
    async def admin_search_partial(
        request: Request,
        q: str = "",
        fixed_event_id: str = "",
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX partial: search subjects by ФИО/login/region returning stable session-scoped pick_uid."""
        if human.session_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session required")
        fixed_uuid: UUID | None = None
        if fixed_event_id.strip():
            try:
                fixed_uuid = UUID(fixed_event_id.strip())
            except ValueError:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid event_id") from None
        can_manage_fixed = bool(fixed_uuid and await _can_manage_event(human, fixed_uuid))
        if not (_is_admin(human) or _is_support(human) or can_manage_fixed):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN, SUPPORT, or event staff required")
        if not q.strip():
            return HTMLResponse(
                '<p style="margin:6px 0 0;color:var(--muted);font-size:13px;">'
                'Начните вводить фамилию, логин или регион для поиска.'
                '</p>'
            )
        masked = not (_is_admin(human) or can_manage_fixed)
        hits = await store.search_subjects_pick(
            human.session_id, q, masked=masked, limit=15, pii_cipher=pii_cipher
        )
        events = [] if fixed_uuid else await store.list_events()
        can_add = _is_admin(human) or can_manage_fixed
        return _render(
            "partials/search_results.html",
            await _ctx(
                request,
                human,
                hits=hits,
                events=events,
                fixed_event_id=str(fixed_uuid) if fixed_uuid else "",
                can_add=can_add and (bool(fixed_uuid) or bool(events)),
            ),
        )

    @router.post("/admin/manual-add", response_class=HTMLResponse)
    async def admin_manual_add_partial(
        pick_uid: str = Form(...),
        event_id: UUID = Form(...),
        reason: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX partial: add picked subject to event outside rating with audited reason."""
        if human.session_id is None or not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN or event staff required")
        gid = await store.resolve_pick_uid(human.session_id, pick_uid)
        if gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Expired pick_uid")
        lid = await store.manual_add_subject(event_id, gid)
        ev_match = next((e for e in await store.list_events() if e["event_id"] == event_id), None)
        if ev_match and ev_match.get("module_id") == "camp":
            await store.add_camp_application(event_id, gid, source="manual")
        log_port.emit(
            f"user:{human.user_id}", "cohort.manual_add", str(event_id), "ALLOW", {"local_id": lid, "reason": reason}
        )
        return HTMLResponse(f"Добавлен в мероприятие (local_id: <code>{lid}</code>, причина записана в аудит).")

    @router.post("/admin/manifest-preview", response_class=HTMLResponse)
    async def admin_manifest_preview(
        request: Request,
        module_id: str = Form(...),
        display_name: str = Form(...),
        selected_fields: list[str] = Form(default=[]),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX partial: generate a valid manifest.yaml snippet from checked catalog fields."""
        if not (_is_admin(human) or _is_support(human)):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        safe_fields = [f for f in selected_fields if not f.startswith("pii.")]
        manifest = {
            "module_id": module_id.strip(),
            "version": "1.0.0",
            "display_name": display_name.strip(),
            "event_roles": [
                {
                    "role_code": "EVENT_ORGANIZER",
                    "title": "Организатор мероприятия",
                    "inherits_from_global": ["SYSTEM_ADMIN"],
                    "can_write_facts": True,
                    "can_view_pii_files": False,
                }
            ],
            "cohort_read": {
                "allowed_filters": list(safe_fields) if safe_fields else ["core.grade"],
                "returned_fields": list(safe_fields) if safe_fields else ["core.grade"],
            },
            "facts_write": {
                "metrics": [
                    {
                        "key": f"mod.{module_id.strip()}.status",
                        "data_type": "enum",
                        "visibility": "public_to_modules",
                        "visible_to_subject": True,
                        "description": f"Статус участия в {display_name.strip()}",
                    }
                ]
            },
        }
        yaml_text = yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False)
        return _render(
            "partials/manifest_preview.html", await _ctx(request, human, yaml_text=yaml_text)
        )


    # --- Wave 7: Tabular Results Import (/admin/import) ---

    @router.get("/admin/import", response_class=HTMLResponse)
    async def admin_import_page(
        request: Request, human: HumanPrincipal | None = Depends(current_human_optional)
    ) -> Any:
        """Render tabular results import console (CSV/XLSX) with batch history (ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        events = await store.list_events()
        batches = await store.list_import_batches()
        return _render(
            "admin_import.html",
            await _ctx(
                request,
                human,
                active_nav="admin_import",
                events=events,
                batches=batches,
                summary=None,
                rejected_preview=[],
                error=None,
            ),
        )

    @router.post("/admin/import", response_class=HTMLResponse)
    async def admin_import_upload(
        request: Request,
        event_id: UUID = Form(...),
        field_key: str = Form(default=""),
        metric_name: str = Form(default=""),
        file: UploadFile = File(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """Parse uploaded CSV/XLSX, match subjects, write valid facts, and store rejected rows CSV."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        filename = file.filename or "upload.csv"
        raw_bytes = await file.read()
        events = await store.list_events()
        try:
            headers, rows = parse_tabular_bytes(filename, raw_bytes)
        except Exception as exc:
            batches = await store.list_import_batches()
            return _render(
                "admin_import.html",
                await _ctx(
                    request,
                    human,
                    active_nav="admin_import",
                    events=events,
                    batches=batches,
                    summary=None,
                    rejected_preview=[],
                    error=f"Не удалось прочитать файл: {exc}",
                ),
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        candidates = await store.list_subjects_for_import()
        match_res = match_rows_to_subjects(rows, candidates)
        clean_key = field_key.strip()
        if not clean_key:
            ev_obj = next((e for e in events if e["event_id"] == event_id), None)
            ev_mod = (ev_obj or {}).get("module_id", "probnik")
            slug = _slugify_metric(metric_name, default="score")
            clean_key = f"mod.{ev_mod}.{slug}" 
        for item in match_res.matched:
            await store.manual_add_subject(event_id, item["gid"])
            await store.write_fact(
                gid=item["gid"],
                event_id=event_id,
                field_key=clean_key,
                value=item["value"],
                idempotency_key=f"import-{event_id}-{clean_key}-{item['gid']}-{item['value']}",
                created_by=f"admin:{human.user_id}",
            )

        batch_id = await store.record_import_batch(
            event_id=event_id,
            field_key=clean_key,
            filename=filename,
            total_rows=match_res.total_rows,
            matched_rows=len(match_res.matched),
            rejected_rows=len(match_res.rejected),
            created_by=human.user_id,
        )
        if match_res.rejected:
            rejected_batches[str(batch_id)] = build_rejected_csv(headers, match_res.rejected)

        log_port.emit(
            f"user:{human.user_id}",
            "import.results",
            str(event_id),
            "ALLOW",
            {"field_key": clean_key, "matched": len(match_res.matched), "rejected": len(match_res.rejected)},
        )
        batches = await store.list_import_batches()
        preview = [
            {
                "label": " | ".join(f"{k}={v}" for k, v in r.items() if k != "error_reason" and v),
                "error_reason": r["error_reason"],
            }
            for r in match_res.rejected[:25]
        ]
        summary = {
            "batch_id": str(batch_id),
            "filename": filename,
            "total_rows": match_res.total_rows,
            "matched_rows": len(match_res.matched),
            "rejected_rows": len(match_res.rejected),
        }
        return _render(
            "admin_import.html",
            await _ctx(
                request,
                human,
                active_nav="admin_import",
                events=events,
                batches=batches,
                summary=summary,
                roster_summary=None,
                rejected_preview=preview,
                error=None,
            ),
        )

    @router.get("/admin/import/rejected/{batch_id}")
    async def admin_import_download_rejected(
        batch_id: str, human: HumanPrincipal = Depends(require_ui_human)
    ) -> Response:
        """Download rejected rows CSV with error_reason column for a completed import batch."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        csv_bytes = rejected_batches.get(batch_id)
        if csv_bytes is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rejected CSV batch not found")
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="rejected_{batch_id[:8]}.csv"'},
        )

    @router.get("/admin/import/sample-students.csv")
    async def admin_import_sample_students(human: HumanPrincipal = Depends(require_ui_human)) -> Response:
        """Download ready-to-use sample CSV of 20 fictional students."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        sample_path = REPO_ROOT / "examples" / "sample_students_roster.csv"
        content = sample_path.read_bytes() if sample_path.exists() else (
            "full_name,grade,region,school,email,telegram\n"
            "Иванов Иван Иванович,10,Москва,Школа 179,ivanov@example.org,@ivanov\n"
        ).encode("utf-8-sig")
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="sample_students_roster.csv"'},
        )

    @router.get("/admin/import/sample-students.xlsx")
    async def admin_import_sample_students_xlsx(human: HumanPrincipal = Depends(require_ui_human)) -> Response:
        """Download ready-to-use Excel (.xlsx) template of 20 fictional students (no Cyrillic encoding issues)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        import csv as _csv
        import io as _io
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill

        wb = Workbook()
        ws = wb.active
        ws.title = "Ученики"
        headers_ru = ["ФИО", "Класс", "Регион", "Школа", "Email", "Telegram"]
        ws.append(headers_ru)
        header_fill = PatternFill(start_color="E0E7FF", end_color="E0E7FF", fill_type="solid")
        header_font = Font(bold=True)
        for col_idx in range(1, len(headers_ru) + 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.font = header_font
            cell.fill = header_fill

        sample_path = REPO_ROOT / "examples" / "sample_students_roster.csv"
        if sample_path.exists():
            raw_text = sample_path.read_text(encoding="utf-8-sig")
            reader = _csv.DictReader(_io.StringIO(raw_text))
            for row in reader:
                ws.append([
                    row.get("full_name", ""),
                    int(row["grade"]) if str(row.get("grade", "")).isdigit() else row.get("grade", ""),
                    row.get("region", ""),
                    row.get("school", ""),
                    row.get("email", ""),
                    row.get("telegram", ""),
                ])
        else:
            ws.append(["Иванов Иван Иванович", 10, "Москва", "Школа 179", "ivanov@example.org", "@ivanov"])

        widths = [32, 10, 22, 26, 26, 18]
        for idx, w in enumerate(widths, start=1):
            ws.column_dimensions[chr(64 + idx)].width = w

        buf = _io.BytesIO()
        wb.save(buf)
        return Response(
            content=buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="sample_students_roster.xlsx"'},
        )

    @router.post("/admin/import/students", response_class=HTMLResponse)
    async def admin_import_students_submit(
        request: Request,
        file: UploadFile = File(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """Bulk import student roster (CSV/XLSX) creating subjects, accounts, and encrypted PII."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        events = await store.list_events()
        batches = await store.list_import_batches()
        filename = (file.filename or "students.csv").strip()
        raw = await file.read()
        if not raw:
            return _render(
                "admin_import.html",
                await _ctx(
                    request,
                    human,
                    active_nav="admin_import",
                    events=events,
                    batches=batches,
                    summary=None,
                    roster_summary=None,
                    rejected_preview=[],
                    error="Загруженный файл пуст.",
                ),
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        headers, rows = parse_tabular_bytes(filename, raw)
        valid_specs, rejected_rows = parse_student_roster_rows(rows)
        imported = await store.bulk_import_students(valid_specs, default_role="STUDENT", pii_cipher=pii_cipher)
        cred_batch_id = secrets.token_hex(8)
        credentials_batches[cred_batch_id] = build_credentials_csv(imported)
        rej_batch_id: str | None = None
        if rejected_rows:
            rej_batch_id = secrets.token_hex(8)
            rejected_batches[rej_batch_id] = build_rejected_csv(headers, rejected_rows)
        created_cnt = sum(1 for r in imported if r["status"] == "CREATED")
        updated_cnt = sum(1 for r in imported if r["status"] == "UPDATED")
        log_port.emit(
            f"user:{human.user_id}",
            "import.students",
            filename,
            "ALLOW",
            {"created": created_cnt, "updated": updated_cnt, "rejected": len(rejected_rows)},
        )
        return _render(
            "admin_import.html",
            await _ctx(
                request,
                human,
                active_nav="admin_import",
                events=events,
                batches=batches,
                summary=None,
                roster_summary={
                    "filename": filename,
                    "total_rows": len(rows),
                    "created": created_cnt,
                    "updated": updated_cnt,
                    "rejected": len(rejected_rows),
                    "cred_batch_id": cred_batch_id,
                    "rej_batch_id": rej_batch_id,
                    "preview": imported[:10],
                },
                rejected_preview=[],
                error=None,
            ),
        )

    @router.get("/admin/import/credentials/{batch_id}")
    async def admin_import_credentials_csv(
        batch_id: str, human: HumanPrincipal = Depends(require_ui_human)
    ) -> Response:
        """Download generated student logins & temporary passwords CSV."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        csv_bytes = credentials_batches.get(batch_id)
        if csv_bytes is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credentials CSV not found")
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="student_credentials_{batch_id[:8]}.csv"'},
        )

    # --- Wave 7: Training Camp Lifecycle (/admin/camps/{event_id} & /me/camps/{event_id}) ---

    async def _camp_user_perms(human: HumanPrincipal, event_id: UUID) -> dict[str, str]:
        """Resolve effective section -> level ('none'|'view'|'edit') for human on a camp event."""
        matrix = await store.get_camp_permissions(event_id)
        if _is_admin(human):
            return {sec: "edit" for sec in matrix}
        staff_list = await store.list_event_staff(event_id)
        raw_roles = {str(s.get("role_code") or "").upper() for s in staff_list if str(s.get("user_id")) == str(human.user_id)}
        mapped_roles: set[str] = set()
        for r in raw_roles | set(human.global_roles):
            if r in {"ADMIN", "SYSTEM_ADMIN", "EVENT_ORGANIZER", "VENUE_ADMIN"}:
                mapped_roles.add("ADMIN")
            elif r in {"CURATOR", "CAMP_CURATOR"}:
                mapped_roles.add("CURATOR")
            elif r in {"COUNSELOR", "VOZHATY", "TEAM_LEADER"}:
                mapped_roles.add("COUNSELOR")
            elif r in {"JURY", "JURY_CHAIR"}:
                mapped_roles.add("JURY")
            elif r in {"TEACHER", "STAFF"}:
                mapped_roles.add("TEACHER")
        if not mapped_roles:
            mapped_roles.add("TEACHER")
        rank = {"none": 0, "view": 1, "edit": 2}
        eff: dict[str, str] = {}
        for sec, role_map in matrix.items():
            best = "none"
            for mr in mapped_roles:
                lvl = role_map.get(mr, "none")
                if rank.get(lvl, 0) > rank.get(best, 0):
                    best = lvl
            eff[sec] = best
        return eff

    @router.get("/admin/camps/{event_id}", response_class=HTMLResponse)
    async def admin_camp_page(
        request: Request,
        event_id: UUID,
        tab: str = "docs",
        sheet_id: str = "",
        group_filter: str = "",
        grade_filter: str = "",
        sort_by: str = "name",
        score_metric: str = "",
        score_min: str = "",
        score_max: str = "",
        day_filter: str = "",
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Training Camp unified left-sidebar control console."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "camp.view", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        active_tab = tab if tab in {"participants", "docs", "schedule", "groups", "grades", "housing", "headcount", "summary", "selection", "announcements", "form", "settings"} else "docs"
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        scores_map = await store.list_camp_scores(event_id)
        camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
        for a in apps:
            sc = scores_map.get(a["local_id"], {"tours": {}, "total": 0.0})
            a["scores"] = sc["tours"]
            a["total_score"] = sc["total"]
            cells = sheet_by_lid.get(a["local_id"], {})
            a["study_group"] = str(cells.get("study_group") or "").strip()
            a["room"] = str(cells.get("room") or "").strip()
        counts = {
            st: sum(1 for a in apps if a["status"] == st)
            for st in (
                "SELECTED",
                "INVITED",
                "REMINDED",
                "DOCS_UPLOADED",
                "DOCS_REJECTED",
                "CONFIRMED",
                "CHECKED_IN",
                "DEPARTED",
                "DECLINED",
            )
        }
        staff = await store.list_event_staff(event_id)
        all_users = await store.list_users_admin() if _is_admin(human) else []
        event_info = await store.get_event_info(event_id)
        rating_metrics = await store.list_available_rating_metrics()
        form_config = await store.get_camp_form_config(event_id)
        announcements = await store.list_camp_announcements(event_id)
        hc_report = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        headcount_now = hc_report["now"]
        schedule_slots = await store.get_camp_schedule(event_id)
        event_cfg = await store.get_event_config(event_id)
        timetable = dict(event_cfg.get("timetable") or {"days": {}})
        tt_days = timetable.get("days") or {}
        tt_day_keys = sorted(tt_days.keys())
        tt_meta = camp_schedule.build_camp_days_timeline(event_cfg, timetable)
        active_day_key = day_filter if (day_filter and day_filter in tt_days) else (tt_meta["default_open_key"] or (tt_day_keys[0] if tt_day_keys else ""))
        active_day = tt_days.get(active_day_key) if active_day_key else None
        study_groups = await store.list_camp_groups(event_id)
        plusnik = await store.get_camp_plusnik(event_id)

        group_names = [g["name"] for g in study_groups]
        for a in apps:
            if a["study_group"] and a["study_group"] not in group_names:
                group_names.append(a["study_group"])
        metric_scores_map: dict[UUID, float] = {}
        if score_metric.strip():
            metric_scores_map = await store.get_metric_scores_by_gid(score_metric.strip())
            for a in apps:
                agid = await store.resolve_local_id_to_gid(event_id, a["local_id"])
                a["metric_score"] = metric_scores_map.get(agid) if agid is not None else None
        else:
            for a in apps:
                a["metric_score"] = None

        def _parse_opt_f(v: str) -> float | None:
            s = v.strip().replace(",", ".")
            if not s:
                return None
            try:
                return float(s)
            except ValueError:
                return None

        s_min_val = _parse_opt_f(score_min)
        s_max_val = _parse_opt_f(score_max)

        def _filter_sort_apps(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
            out = list(items)
            if grade_filter.strip():
                out = [x for x in out if str(x.get("grade") or "") == grade_filter.strip()]
            if score_metric.strip():
                if s_min_val is not None:
                    out = [x for x in out if x.get("metric_score") is not None and float(x["metric_score"]) >= s_min_val]
                if s_max_val is not None:
                    out = [x for x in out if x.get("metric_score") is not None and float(x["metric_score"]) <= s_max_val]
            if sort_by == "name_desc":
                out.sort(key=lambda x: str(x.get("full_name") or x.get("display_label") or ""), reverse=True)
            elif sort_by == "grade":
                out.sort(key=lambda x: (int(x.get("grade") or 99), str(x.get("full_name") or x.get("display_label") or "")))
            elif sort_by == "grade_desc":
                out.sort(key=lambda x: (-int(x.get("grade") or 0), str(x.get("full_name") or x.get("display_label") or "")))
            elif sort_by == "region":
                out.sort(key=lambda x: (str(x.get("region") or ""), str(x.get("full_name") or "")))
            elif sort_by == "region_desc":
                out.sort(key=lambda x: (str(x.get("region") or ""), str(x.get("full_name") or "")), reverse=True)
            elif sort_by == "group":
                out.sort(key=lambda x: (str(x.get("study_group") or "яяя"), str(x.get("full_name") or "")))
            elif sort_by == "score_desc":
                out.sort(key=lambda x: (-(float(x["metric_score"]) if x.get("metric_score") is not None else -1e9), str(x.get("full_name") or "")))
            elif sort_by == "score_asc":
                out.sort(key=lambda x: ((float(x["metric_score"]) if x.get("metric_score") is not None else 1e9), str(x.get("full_name") or "")))
            else:
                out.sort(key=lambda x: str(x.get("full_name") or x.get("display_label") or ""))
            return out

        available_grades = sorted({int(a["grade"]) for a in apps if a.get("grade") is not None})
        filtered_apps_for_groups = _filter_sort_apps(apps)
        groups_roster: dict[str, list[dict[str, Any]]] = {gn: [] for gn in group_names}
        unassigned_group: list[dict[str, Any]] = []
        for a in filtered_apps_for_groups:
            if a["study_group"]:
                groups_roster.setdefault(a["study_group"], []).append(a)
            else:
                unassigned_group.append(a)

        rooms_map: dict[str, list[dict[str, Any]]] = {}
        unassigned_rooms: list[dict[str, Any]] = []
        for a in apps:
            if a["room"]:
                rooms_map.setdefault(a["room"], []).append(a)
            else:
                unassigned_rooms.append(a)
        sorted_rooms = sorted(rooms_map.items(), key=lambda kv: kv[0])

        schedule_days = sorted({str(s.get("day") or "") for s in schedule_slots if s.get("day")})
        filtered_slots = (
            [s for s in schedule_slots if s.get("day") == day_filter]
            if day_filter
            else schedule_slots
        )

        plusnik_sheets = plusnik.get("sheets") or []
        eff_pgroup = group_filter.strip()
        if eff_pgroup == "__all__":
            eff_pgroup = ""
        if not eff_pgroup and group_names:
            eff_pgroup = group_names[0]
        plusnik_needs_groups = (len(study_groups) == 0 and len(plusnik_sheets) == 0)
        # Include students currently in eff_pgroup OR transferred students who actually have >=1 non-empty mark in its sheets
        if eff_pgroup:
            group_history = await store.get_camp_group_history(event_id)
            grp_sheet_ids = {
                sh["sheet_id"] for sh in plusnik_sheets
                if str(sh.get("group_name") or "").strip() == eff_pgroup
            }
            shared_sheet_ids = {
                sh["sheet_id"] for sh in plusnik_sheets
                if not str(sh.get("group_name") or "").strip()
            }
            marks_all = plusnik.get("marks") or {}
            lids_with_grp_marks: set[str] = set()
            for gsid in grp_sheet_ids:
                for lid, pmap in (marks_all.get(gsid) or {}).items():
                    if any(str(v or "").strip() != "" for v in (pmap or {}).values()):
                        lids_with_grp_marks.add(lid)
            lids_with_shared_marks: set[str] = set()
            for ssid in shared_sheet_ids:
                for lid, pmap in (marks_all.get(ssid) or {}).items():
                    if any(str(v or "").strip() != "" for v in (pmap or {}).values()):
                        lids_with_shared_marks.add(lid)
            plusnik_apps = [
                a for a in apps
                if (a["study_group"] == eff_pgroup)
                or (a["local_id"] in lids_with_grp_marks)
                or (eff_pgroup in (group_history.get(a["local_id"]) or []) and a["local_id"] in lids_with_shared_marks)
            ]
        else:
            plusnik_apps = list(apps)
        plusnik_matrix = _build_plusnik_matrix(plusnik, plusnik_apps, study_group_filter=eff_pgroup)
        active_sheet = None
        if plusnik_matrix["sheets"]:
            active_sheet = next((s for s in plusnik_matrix["sheets"] if s["sheet_id"] == sheet_id), plusnik_matrix["sheets"][0])
        plusnik_marks = (plusnik.get("marks") or {}).get(active_sheet["sheet_id"], {}) if active_sheet else {}
        camp_perms = await _camp_user_perms(human, event_id)
        camp_perms_matrix = await store.get_camp_permissions(event_id)
        base_share_token = await store.get_camp_base_token(event_id)
        camp_surveys = await store.list_camp_surveys(event_id)
        doc_originals = await store.get_camp_doc_originals(event_id)
        staff_candidates = await store.search_staff_candidates("") if _is_admin(human) else []
        plusnik_totals: dict[str, float] = {}
        if active_sheet:
            asid = active_sheet["sheet_id"]
            for r in plusnik_matrix["rows"]:
                plusnik_totals[r["local_id"]] = r["sheets"].get(asid, {}).get("total", 0.0)

        staff_roles = ["TEAM_LEADER", "CAMP_CURATOR", "JURY", "JURY_CHAIR", "VENUE_ADMIN", "EVENT_ORGANIZER"]
        return _render(
            "admin_camp.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                active_tab=active_tab,
                event=ev,
                event_info=event_info,
                rating_metrics=rating_metrics,
                form_config=form_config,
                announcements=announcements,
                headcount_now=headcount_now,
                apps=apps,
                counts=counts,
                staff=staff,
                all_users=all_users,
                staff_roles=staff_roles,
                schedule_slots=filtered_slots,
                all_schedule_slots_count=len(schedule_slots) + len(tt_days),
                schedule_days=schedule_days,
                day_filter=day_filter,
                tt_days=tt_days,
                tt_day_keys=tt_day_keys,
                tt_timeline=tt_meta["timeline"],
                tt_created_days=tt_meta["created_days"],
                tt_has_template=tt_meta["has_template"],
                active_day_key=active_day_key,
                active_day=active_day,
                tt_groups=group_names or ["Группа 1", "Группа 2", "Группа 3"],
                study_groups=study_groups,
                group_names=group_names,
                groups_roster=groups_roster,
                unassigned_group=unassigned_group,
                sorted_rooms=sorted_rooms,
                unassigned_rooms=unassigned_rooms,
                plusnik_sheets=plusnik_sheets,
                active_sheet=active_sheet,
                plusnik_marks=plusnik_marks,
                plusnik_apps=plusnik_apps,
                plusnik_totals=plusnik_totals,
                plusnik_matrix=plusnik_matrix,
                plusnik_needs_groups=plusnik_needs_groups,
                profile_linked_fields=PROFILE_LINKED_FIELDS,
                hc=hc_report,
                camp_sheet=camp_sheet,
                available_grades=available_grades,
                grade_filter=grade_filter,
                sort_by=sort_by,
                group_filter=eff_pgroup,
                score_metric=score_metric,
                score_min=score_min,
                score_max=score_max,
                filtered_apps_for_groups=filtered_apps_for_groups,
                camp_perms=camp_perms,
                camp_perms_matrix=camp_perms_matrix,
                base_share_token=base_share_token,
                camp_surveys=camp_surveys,
                doc_originals=doc_originals,
                staff_candidates=staff_candidates,
                msg=msg,
            ),
        )

    # --- Wave 13B: Camp Workspaces (Schedule, Groups, Plusnik, Housing) ---

    @router.post("/admin/camps/{event_id}/schedule/save")
    async def admin_camp_schedule_save(
        event_id: UUID,
        day: str = Form(...),
        time_range: str = Form(...),
        group_name: str = Form(default="Все группы"),
        subject: str = Form(...),
        teacher: str = Form(default=""),
        room: str = Form(default=""),
        note: str = Form(default=""),
        slot_id: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create or update a camp schedule slot."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.upsert_camp_schedule_slot(
            event_id, day=day, time_range=time_range, group_name=group_name,
            subject=subject, teacher=teacher, room=room, note=note, slot_id=slot_id,
        )
        log_port.emit(f"user:{human.user_id}", "camp.schedule.save", str(event_id), "ALLOW", {"day": day, "group": group_name})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&msg=Занятие+сохранено", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/schedule/delete")
    async def admin_camp_schedule_delete(
        event_id: UUID,
        slot_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Delete a camp schedule slot."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.delete_camp_schedule_slot(event_id, slot_id)
        log_port.emit(f"user:{human.user_id}", "camp.schedule.delete", str(event_id), "ALLOW", {"slot_id": slot_id})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&msg=Занятие+удалено", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/init-day")
    async def admin_camp_timetable_init_day(
        request: Request,
        event_id: UUID,
        day_key: str = Form(...),
        day_label: str = Form(default=""),
        pairs_count: int = Form(default=5),
        source_day_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create a camp day timetable from a copied day, saved camp template, or built-in template."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        if source_day_key.strip():
            await camp_schedule.init_day_from_template_or_copy(
                store, event_id, day_key=day_key, day_label=day_label, source_day_key=source_day_key
            )
        else:
            form = await request.form()
            pair_times = [str(form.get(f"pair_time_{i}") or "").strip() for i in range(1, 7)]
            if any(pair_times) or pairs_count != 5:
                await store.init_camp_timetable_day(
                    event_id, day_key=day_key, day_label=day_label, pairs_count=pairs_count, pair_times=pair_times
                )
            else:
                await camp_schedule.init_day_from_template_or_copy(
                    store, event_id, day_key=day_key, day_label=day_label
                )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Расписание+дня+создано#day-{day_key}", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/save-day")
    async def admin_camp_timetable_save_day(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> JSONResponse:
        """Bulk-save all rows and cells (including edited common rows and colspan) of a camp day."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        payload = await request.json()
        day_key = str(payload.get("day_key") or "").strip()
        rows_payload = payload.get("rows") if isinstance(payload.get("rows"), list) else []
        if not day_key:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="day_key required")
        await camp_schedule.save_day_bulk(store, event_id, day_key=day_key, rows_payload=rows_payload)
        log_port.emit(f"user:{human.user_id}", "camp.timetable.save_day", str(event_id), "ALLOW", {"day_key": day_key})
        return JSONResponse({"ok": True, "day_key": day_key})

    @router.post("/admin/camps/{event_id}/timetable/save-template")
    async def admin_camp_timetable_save_template(
        event_id: UUID,
        day_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save a day's row structure (with empty subjects/teachers) as the reusable camp schedule template."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await camp_schedule.save_day_as_template(store, event_id, day_key=day_key)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Шаблон+дня+сохранён+для+всех+дней#day-{day_key}", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/swap")
    async def admin_camp_timetable_swap(
        event_id: UUID,
        day_key: str = Form(...),
        row_id: str = Form(...),
        group_idx: int = Form(...),
        direction: str = Form(default=""),
        target_row_id: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> JSONResponse:
        """Swap a pair cell (or merged colspan block) with adjacent/target pair row, skipping common events."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        study_groups = await store.list_camp_groups(event_id)
        group_names = [g["name"] for g in study_groups] or ["Группа 1", "Группа 2", "Группа 3"]
        ok = await camp_schedule.swap_pair_cells(
            store,
            event_id,
            day_key=day_key,
            row_id=row_id,
            group_idx=group_idx,
            group_names=group_names,
            direction=direction.strip(),
            target_row_id=target_row_id.strip(),
        )
        return JSONResponse({"ok": ok})

    @router.post("/admin/camps/{event_id}/timetable/cell")
    async def admin_camp_timetable_cell(
        event_id: UUID,
        day_key: str = Form(...),
        row_id: str = Form(...),
        group_name: str = Form(...),
        subject: str = Form(default=""),
        teacher: str = Form(default=""),
        room: str = Form(default=""),
        span: int = Form(default=1),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save one 3-line cell (subject, teacher, room, optional colspan) in the camp timetable matrix."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.update_camp_timetable_cell(
            event_id, day_key=day_key, row_id=row_id, group_name=group_name,
            subject=subject, teacher=teacher, room=room, span=span,
        )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Ячейка+сохранена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/row")
    async def admin_camp_timetable_row(
        event_id: UUID,
        day_key: str = Form(...),
        row_id: str = Form(default=""),
        kind: str = Form(default="pair"),
        label: str = Form(default=""),
        time_str: str = Form(default=""),
        title: str = Form(default=""),
        delete: str = Form(default=""),
        action: str = Form(default=""),
        insert_at: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add, reorder, insert at position, update, or delete a row in the camp timetable."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        ins_idx = int(insert_at) if insert_at.strip().isdigit() else None
        await store.update_camp_timetable_row(
            event_id, day_key=day_key, row_id=row_id, kind=kind,
            label=label, time_str=time_str, title=title, delete=bool(delete),
            action=action.strip(), insert_at=ins_idx,
        )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Расписание+обновлено", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/save")
    async def admin_camp_group_save(
        event_id: UUID,
        name: str = Form(...),
        curator: str = Form(default=""),
        room: str = Form(default=""),
        note: str = Form(default=""),
        group_id: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create or update a study group for a camp."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.save_camp_group(event_id, name=name, curator=curator, room=room, note=note, group_id=group_id)
        log_port.emit(f"user:{human.user_id}", "camp.group.save", str(event_id), "ALLOW", {"name": name})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=groups&msg=Группа+сохранена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/delete")
    async def admin_camp_group_delete(
        event_id: UUID,
        group_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Delete a study group definition."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.delete_camp_group(event_id, group_id)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=groups&msg=Группа+удалена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/assign")
    async def admin_camp_group_assign(
        request: Request,
        event_id: UUID,
        local_id: str = Form(...),
        group_name: str = Form(default=""),
        grade_filter: str = Form(default=""),
        sort_by: str = Form(default="name"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Assign or move a camp participant to a study group (HTMX zero-jump or redirect)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.set_camp_sheet_cell(event_id, local_id, "study_group", group_name.strip())
        log_port.emit(f"user:{human.user_id}", "camp.group.assign", str(event_id), "ALLOW", {"local_id": local_id, "group": group_name})
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), {"event_id": event_id})
            apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
            camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
            sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
            for a in apps:
                a["study_group"] = str(sheet_by_lid.get(a["local_id"], {}).get("study_group") or "").strip()
            study_groups = await store.list_camp_groups(event_id)
            group_names = [g["name"] for g in study_groups]
            for a in apps:
                if a["study_group"] and a["study_group"] not in group_names:
                    group_names.append(a["study_group"])
            available_grades = sorted({int(a["grade"]) for a in apps if a.get("grade") is not None})
            filtered = list(apps)
            if grade_filter.strip():
                filtered = [x for x in filtered if str(x.get("grade") or "") == grade_filter.strip()]
            if sort_by == "grade":
                filtered.sort(key=lambda x: (int(x.get("grade") or 99), str(x.get("full_name") or "")))
            elif sort_by == "grade_desc":
                filtered.sort(key=lambda x: (-int(x.get("grade") or 0), str(x.get("full_name") or "")))
            else:
                filtered.sort(key=lambda x: str(x.get("full_name") or ""))
            groups_roster: dict[str, list[dict[str, Any]]] = {gn: [] for gn in group_names}
            unassigned_group: list[dict[str, Any]] = []
            for a in filtered:
                if a["study_group"]:
                    groups_roster.setdefault(a["study_group"], []).append(a)
                else:
                    unassigned_group.append(a)
            camp_perms = await _camp_user_perms(human, event_id)
            rating_metrics = await store.list_available_rating_metrics()
            return _render(
                "partials/camp_tab_groups.html",
                {
                    "request": request,
                    "event": ev,
                    "study_groups": study_groups,
                    "group_names": group_names,
                    "groups_roster": groups_roster,
                    "unassigned_group": unassigned_group,
                    "filtered_apps_for_groups": filtered,
                    "available_grades": available_grades,
                    "grade_filter": grade_filter,
                    "sort_by": sort_by,
                    "score_metric": "",
                    "score_min": "",
                    "score_max": "",
                    "rating_metrics": rating_metrics,
                    "camp_perms": camp_perms,
                },
            )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=groups&msg=Участник+переведён", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/create-sheet")
    async def admin_camp_plusnik_create_sheet(
        event_id: UUID,
        title: str = Form(...),
        problems_count: int = Form(default=6),
        group_name: str = Form(default=""),
        sheet_group_id: str = Form(default=""),
        date_str: str = Form(default=""),
        default_max: float = Form(default=1.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create a new problem sheet in the camp olympiad plusnik."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        sh = await store.create_camp_plusnik_sheet(
            event_id,
            title=title,
            problems_count=problems_count,
            group_name=group_name,
            sheet_group_id=sheet_group_id,
            date_str=date_str,
            default_max=default_max,
        )
        log_port.emit(f"user:{human.user_id}", "camp.plusnik.create", str(event_id), "ALLOW", {"sheet_id": sh["sheet_id"]})
        gf = f"&group_filter={group_name}" if group_name else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades&sheet_id={sh['sheet_id']}{gf}&msg=Листик+создан", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/add-problem")
    async def admin_camp_plusnik_add_problem(
        event_id: UUID,
        sheet_id: str = Form(...),
        label: str = Form(default=""),
        max_score: float = Form(default=1.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Append a new problem column to an existing plusnik sheet."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.add_camp_plusnik_problem(event_id, sheet_id=sheet_id, label=label, max_score=max_score)
        log_port.emit(f"user:{human.user_id}", "camp.plusnik.add_problem", str(event_id), "ALLOW", {"sheet_id": sheet_id, "label": label})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades&sheet_id={sheet_id}&msg=Задача+добавлена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/mark", response_class=HTMLResponse)
    async def admin_camp_plusnik_mark(
        event_id: UUID,
        sheet_id: str = Form(...),
        local_id: str = Form(...),
        problem: str = Form(...),
        mark: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: record a plusnik mark (symbol or numeric) and OOB-update sheet sum, %, and overall rating."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        res = await store.set_camp_plusnik_mark(
            event_id, sheet_id=sheet_id, local_id=local_id, problem=problem, mark=mark, graded_by=str(human.user_id)
        )
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        plusnik = await store.get_camp_plusnik(event_id)
        mat = _build_plusnik_matrix(plusnik, apps, study_group_filter=group_filter.strip())
        row_info = next((r for r in mat["rows"] if r["local_id"] == local_id), None)
        sh_info = row_info["sheets"].get(sheet_id, {"total": res["total"], "pct": res["pct"], "bg": _plusnik_pct_bg(res["pct"])}) if row_info else {"total": res["total"], "pct": res["pct"], "bg": _plusnik_pct_bg(res["pct"])}
        ov_total = row_info["overall_total"] if row_info else res["total"]
        ov_pct = row_info["overall_pct"] if row_info else res["pct"]
        ov_bg = row_info["overall_bg"] if row_info else _plusnik_pct_bg(ov_pct)
        sh_view = next((s for s in mat["sheets"] if s["sheet_id"] == sheet_id), None)
        sh_avg = sh_view["avg_pct"] if sh_view else 0.0
        return HTMLResponse(
            f'<span id="pl-pct-{sheet_id}-{local_id}" hx-swap-oob="true" style="display:block;padding:4px 6px;border-radius:4px;font-weight:700;background:{sh_info["bg"]};color:#0f172a;">{sh_info["pct"]}%</span>'
            f'<span id="pl-sum-{sheet_id}-{local_id}" hx-swap-oob="true" style="font-weight:700;">{sh_info["total"]:g}</span>'
            f'<span id="pl-shavg-{sheet_id}" hx-swap-oob="true">{sh_avg}%</span>'
            f'<span id="pl-total-{local_id}" hx-swap-oob="true" style="font-weight:700;">{sh_info["total"]:g}</span>'
            f'<span id="pl-ov-pct-{local_id}" hx-swap-oob="true" style="display:block;padding:4px 6px;border-radius:4px;font-weight:700;background:{ov_bg};color:#0f172a;">{ov_pct}%</span>'
            f'<span id="pl-ov-sum-{local_id}" hx-swap-oob="true" style="font-weight:700;">{ov_total:g}</span>'
        )

    @router.post("/admin/camps/{event_id}/plusnik/sheet-group")
    async def admin_camp_plusnik_sheet_group(
        event_id: UUID,
        name: str = Form(default=""),
        group_id: str = Form(default=""),
        is_default: str = Form(default=""),
        delete: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create, rename, mark default, or delete a configurable plusnik sheet group."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.save_camp_plusnik_sheet_group(
            event_id, name=name, group_id=group_id, is_default=bool(is_default), delete=bool(delete)
        )
        qs = f"&group_filter={group_filter}" if group_filter else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades{qs}&msg=Группы+листиков+обновлены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/edit-sheet")
    async def admin_camp_plusnik_edit_sheet(
        event_id: UUID,
        sheet_id: str = Form(...),
        title: str = Form(default=""),
        sheet_group_id: str = Form(default=""),
        group_name: str = Form(default=""),
        date_str: str = Form(default=""),
        default_max: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Edit an existing plusnik sheet's title, sheet group, study group, date, or default max."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        dmax = float(default_max.replace(",", ".")) if default_max.strip() else None
        await store.update_camp_plusnik_sheet(
            event_id,
            sheet_id=sheet_id,
            title=title or None,
            sheet_group_id=sheet_group_id or None,
            study_group=group_name,
            date_str=date_str or None,
            default_max=dmax,
        )
        qs = f"&group_filter={group_filter}" if group_filter else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades{qs}&msg=Листик+обновлён", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/edit-problem")
    async def admin_camp_plusnik_edit_problem(
        event_id: UUID,
        sheet_id: str = Form(...),
        problem_id: str = Form(...),
        new_label: str = Form(default=""),
        max_score: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Rename a problem column or update its max score inside a plusnik sheet."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        mx = float(max_score.replace(",", ".")) if max_score.strip() else None
        await store.update_camp_plusnik_problem(
            event_id, sheet_id=sheet_id, problem_id=problem_id, new_label=new_label, max_score=mx
        )
        qs = f"&group_filter={group_filter}" if group_filter else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades{qs}&msg=Задача+обновлена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/bulk-assign")
    async def admin_camp_groups_bulk_assign(
        request: Request,
        event_id: UUID,
        group_name: str = Form(default=""),
        local_ids: str = Form(default=""),
        grade_filter: str = Form(default=""),
        sort_by: str = Form(default="name"),
        score_metric: str = Form(default=""),
        score_min: str = Form(default=""),
        score_max: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Assign all filtered camp participants to a single study group in one click."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        lids = [x.strip() for x in local_ids.split(",") if x.strip()]
        cnt = await store.bulk_assign_camp_group(event_id, lids, group_name)
        log_port.emit(f"user:{human.user_id}", "camp.groups.bulk_assign", str(event_id), "ALLOW", {"count": cnt, "group": group_name})
        return RedirectResponse(
            f"/admin/camps/{event_id}?tab=groups&grade_filter={grade_filter}&sort_by={sort_by}&score_metric={score_metric}&score_min={score_min}&score_max={score_max}&msg=Назначено+в+группу:+{cnt}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @router.post("/admin/camps/{event_id}/docs/toggle-original", response_class=HTMLResponse)
    async def admin_camp_docs_toggle_original(
        event_id: UUID,
        local_id: str = Form(...),
        doc_key: str = Form(...),
        received: str = Form(default="1"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: toggle physical original document receipt checkbox without page reload."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        rec = received in {"1", "true", "True", "on"}
        await store.toggle_camp_doc_original(event_id, local_id=local_id, doc_key=doc_key, received=rec)
        next_v = "0" if rec else "1"
        bg = "#16a34a" if rec else "#f1f5f9"
        fg = "#fff" if rec else "#64748b"
        lbl = "✓ Ориг." if rec else "○ Ориг."
        vals_j = json.dumps({"local_id": local_id, "doc_key": doc_key, "received": next_v})
        return HTMLResponse(
            f'<button type="button" hx-post="/admin/camps/{event_id}/docs/toggle-original" '
            f"hx-vals='{vals_j}' hx-swap='outerHTML' "
            f'title="Нажмите, чтобы отметить/снять очную сдачу оригинала" '
            f'style="padding:2px 6px;font-size:11px;border:1px solid #cbd5e1;border-radius:6px;background:{bg};color:{fg};font-weight:700;cursor:pointer;">{lbl}</button>'
        )

    @router.post("/admin/camps/{event_id}/surveys/create")
    async def admin_camp_survey_create(
        event_id: UUID,
        title: str = Form(...),
        audience: str = Form(default="all"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create an additional camp survey/questionnaire."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.create_camp_survey(event_id, title=title, audience=audience)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=form&msg=Опрос+создан", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/surveys/{survey_id}/add-question")
    async def admin_camp_survey_add_question(
        event_id: UUID,
        survey_id: str,
        label: str = Form(...),
        field_type: str = Form(default="text"),
        options_csv: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Append a question to an additional camp survey."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        surveys = await store.list_camp_surveys(event_id)
        target = next((s for s in surveys if s.get("survey_id") == survey_id), None)
        if target is not None and label.strip():
            qs = list(target.get("questions") or [])
            qs.append({
                "key": f"q_{len(qs)+1}_{secrets.token_hex(2)}",
                "label": label.strip(),
                "type": field_type if field_type in {"text", "textarea", "select"} else "text",
                "options": [o.strip() for o in options_csv.split(",") if o.strip()],
            })
            await store.update_camp_survey_questions(event_id, survey_id, qs)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=form&msg=Вопрос+добавлен+в+опрос", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/surveys/{survey_id}/send")
    async def admin_camp_survey_send(
        event_id: UUID,
        survey_id: str,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Publish an additional camp survey to target participants."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        cnt = await store.send_camp_survey(event_id, survey_id)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=form&msg=Опрос+разослан+({cnt}+чел.)", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/permissions")
    async def admin_camp_permissions_save(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save camp section-by-role permissions matrix."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        form_data = await request.form()
        current = await store.get_camp_permissions(event_id)
        updated: dict[str, dict[str, str]] = {}
        for sec, role_map in current.items():
            updated[sec] = {}
            for role in role_map:
                if role == "ADMIN":
                    updated[sec][role] = "edit"
                else:
                    updated[sec][role] = str(form_data.get(f"perm_{sec}_{role}") or role_map[role])
        await store.update_camp_permissions(event_id, updated)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=settings&msg=Права+доступа+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/base-token")
    async def admin_camp_base_token_rotate(
        event_id: UUID,
        disable: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Generate, rotate, or disable anonymous base-view share link for meals & housing."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.rotate_camp_base_token(event_id, disable=bool(disable))
        msg_txt = "Анонимная+ссылка+отключена" if disable else "Анонимная+ссылка+для+базы+создана"
        return RedirectResponse(f"/admin/camps/{event_id}?tab=settings&msg={msg_txt}", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/public/camp/{token}/base-view", response_class=HTMLResponse)
    async def public_camp_base_view(request: Request, token: str) -> HTMLResponse:
        """Read-only anonymous view of camp meal forecast and room housing counts for the venue/base."""
        ev = await store.resolve_camp_by_base_token(token)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Link expired or invalid")
        eid = ev["event_id"]
        hc = await store.get_camp_headcount(eid, pii_cipher=pii_cipher)
        sheet = await store.get_camp_sheet(eid, pii_cipher=pii_cipher)
        rooms_counts: dict[str, int] = {}
        for r in sheet["rows"]:
            rm = str((r.get("cells") or {}).get("room") or "").strip()
            if rm:
                rooms_counts[rm] = rooms_counts.get(rm, 0) + 1
        return _render(
            "public_camp_base.html",
            {
                "request": request,
                "event": ev,
                "hc": hc,
                "rooms_sorted": sorted(rooms_counts.items(), key=lambda kv: kv[0]),
            },
        )

    @router.get("/admin/camps/{event_id}/staff/search", response_class=HTMLResponse)
    async def admin_camp_staff_search(
        event_id: UUID,
        q: str = "",
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX live search for camp staff candidates (excludes pure STUDENT users)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        cands = await store.search_staff_candidates(q)
        if not cands:
            return HTMLResponse('<div class="muted" style="font-size:12px;padding:6px;">Подходящие сотрудники не найдены (чистые ученики скрыты).</div>')
        rows_html = []
        for u in cands:
            roles_str = ", ".join(sorted(u.get("global_roles") or [u.get("role") or ""]))
            rows_html.append(
                f'<label style="display:flex;align-items:center;gap:8px;padding:5px 8px;border-bottom:1px solid #f1f5f9;cursor:pointer;font-size:13px;">'
                f'<input type="radio" name="user_id" value="{u["user_id"]}" required> '
                f'<strong>{html_escape(str(u["login"]))}</strong> '
                f'<span class="muted" style="font-size:11.5px;">({html_escape(roles_str)})</span>'
                f'</label>'
            )
        return HTMLResponse("".join(rows_html))

    @router.post("/admin/camps/{event_id}/headcount/event")
    async def admin_camp_headcount_event(
        event_id: UUID,
        kind: str = Form(default="student"),
        person_key: str = Form(...),
        event_type: str = Form(...),
        day_iso: str = Form(...),
        meal_pos: str = Form(default="before_breakfast"),
        reason: str = Form(default=""),
        return_date: str = Form(default=""),
        return_meal_pos: str = Form(default="before_breakfast"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Record a logged departure/arrival/planned event with 4 meal positions and cascade daily presence."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.record_camp_presence_event(
            event_id,
            kind=kind,
            person_key=person_key,
            event_type=event_type,
            day_iso=day_iso,
            meal_pos=meal_pos,
            reason=reason,
            return_date=return_date,
            return_meal_pos=return_meal_pos,
            actor=str(human.user_id),
        )
        log_port.emit(f"user:{human.user_id}", "camp.headcount.event", str(event_id), "ALLOW", {"kind": kind, "event_type": event_type, "day": day_iso, "meal_pos": meal_pos})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=headcount&msg=Событие+явки+зафиксировано", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/headcount/quick-checkin")
    async def admin_camp_headcount_quick_checkin(
        event_id: UUID,
        local_id: str = Form(...),
        present: str = Form(default="1"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> JSONResponse:
        """Instant Day-1 bus arrival toggle without comments/modals; returns updated presence and meal forecast."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        is_pres = present.strip().lower() in {"1", "true", "yes", "on"}
        hc_cur = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        days = hc_cur.get("days") or []
        first_day = days[0] if days else datetime.now(timezone.utc).date().isoformat()
        await store.record_camp_presence_event(
            event_id,
            kind="student",
            person_key=local_id,
            event_type="arrive" if is_pres else "depart",
            day_iso=first_day,
            meal_pos="before_breakfast",
            reason="Заезд в 1-й день (автобус)" if is_pres else "Не заехал в 1-й день",
            actor=str(human.user_id),
        )
        log_port.emit(
            f"user:{human.user_id}",
            "camp.headcount.quick_checkin",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "present": is_pres, "day": first_day},
        )
        hc_new = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        st_row = next((s for s in (hc_new.get("students") or []) if s.get("local_id") == local_id), None)
        return JSONResponse(
            {
                "ok": True,
                "local_id": local_id,
                "present": is_pres,
                "day_presence": st_row.get("day_presence", {}) if st_row else {},
                "forecast": hc_new.get("forecast") or [],
            }
        )

    @router.get("/help", response_class=HTMLResponse)
    async def help_portal_page(
        request: Request,
        role_tab: str = "admin",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Interactive HTML Help Portal for Administrator, Curator, Teacher, and Counselor."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        rt = role_tab if role_tab in {"admin", "curator", "teacher", "counselor"} else "admin"
        return _render(
            "help_portal.html",
            await _ctx(request, human, active_nav="help", role_tab=rt, is_sysadmin=_is_admin(human)),
        )

    @router.get("/help/sysadmin", response_class=HTMLResponse)
    async def help_sysadmin_page(
        request: Request,
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Hidden technical security & sysadmin documentation (SYSTEM_ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        return _render(
            "help_sysadmin.html",
            await _ctx(request, human, active_nav="help"),
        )

    @router.post("/admin/camps/{event_id}/housing/assign")
    async def admin_camp_housing_assign(
        request: Request,
        event_id: UUID,
        local_id: str = Form(...),
        room: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Assign or move a camp participant to a room (HTMX zero-jump or redirect)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.set_camp_sheet_cell(event_id, local_id, "room", room.strip())
        log_port.emit(f"user:{human.user_id}", "camp.housing.assign", str(event_id), "ALLOW", {"local_id": local_id, "room": room})
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), {"event_id": event_id})
            apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
            camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
            sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
            rooms_map: dict[str, list[dict[str, Any]]] = {}
            unassigned_rooms: list[dict[str, Any]] = []
            for a in apps:
                cells = sheet_by_lid.get(a["local_id"], {})
                a["study_group"] = str(cells.get("study_group") or "").strip()
                a["room"] = str(cells.get("room") or "").strip()
                if a["room"]:
                    rooms_map.setdefault(a["room"], []).append(a)
                else:
                    unassigned_rooms.append(a)
            sorted_rooms = sorted(rooms_map.items(), key=lambda kv: kv[0])
            camp_perms = await _camp_user_perms(human, event_id)
            return _render(
                "partials/camp_tab_housing.html",
                {
                    "request": request,
                    "event": ev,
                    "apps": apps,
                    "sorted_rooms": sorted_rooms,
                    "unassigned_rooms": unassigned_rooms,
                    "camp_perms": camp_perms,
                },
            )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=housing&msg=Расселение+обновлено", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/admin/camps/{event_id}/housing/template.xlsx")
    async def admin_camp_housing_template_xlsx(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Download an Excel (.xlsx) template pre-filled with camp participants for bulk room assignment."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        import openpyxl

        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Расселение"
        ws.append(["local_id", "ФИО", "Класс", "Учебная группа", "Комната"])
        for a in apps:
            cells = sheet_by_lid.get(a["local_id"], {})
            ws.append([
                a["local_id"],
                a.get("full_name") or a.get("display_label") or "",
                a.get("grade") or "",
                str(cells.get("study_group") or ""),
                str(cells.get("room") or ""),
            ])
        for col_idx, width in enumerate((16, 30, 10, 18, 16), start=1):
            ws.column_dimensions[openpyxl.utils.get_column_letter(col_idx)].width = width
        buf = io.BytesIO()
        wb.save(buf)
        return Response(
            content=buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="housing_{str(event_id)[:8]}.xlsx"'},
        )

    @router.post("/admin/camps/{event_id}/housing/import")
    async def admin_camp_housing_import(
        event_id: UUID,
        file: UploadFile = File(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Import room assignments from an uploaded Excel (.xlsx) or CSV file."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        raw = await file.read()
        fname = (file.filename or "").lower()
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        by_lid = {str(a["local_id"]): str(a["local_id"]) for a in apps}
        by_name = {str(a.get("full_name") or "").strip().lower(): str(a["local_id"]) for a in apps if a.get("full_name")}
        rows_data: list[dict[str, str]] = []
        if fname.endswith(".xlsx"):
            import openpyxl

            wb = openpyxl.load_workbook(io.BytesIO(raw), data_only=True)
            ws = wb.active
            it = ws.iter_rows(values_only=True)
            headers = [str(c or "").strip().lower() for c in next(it, ())]
            for r in it:
                if not any(r):
                    continue
                rows_data.append({headers[i]: str(r[i] if i < len(r) and r[i] is not None else "").strip() for i in range(len(headers))})
        else:
            text = raw.decode("utf-8-sig", errors="replace")
            lines = text.splitlines()
            delim = ";" if lines and ";" in lines[0] else ","
            for r in csv.DictReader(io.StringIO(text), delimiter=delim):
                rows_data.append({str(k or "").strip().lower(): str(v or "").strip() for k, v in r.items()})
        updated_cnt = 0
        for rd in rows_data:
            lid = rd.get("local_id") or ""
            if lid not in by_lid:
                nm = (rd.get("фио") or rd.get("full_name") or "").lower()
                lid = by_name.get(nm, "")
            if not lid:
                continue
            room_val = rd.get("комната") if "комната" in rd else rd.get("room", "")
            await store.set_camp_sheet_cell(event_id, lid, "room", room_val.strip())
            updated_cnt += 1
        log_port.emit(f"user:{human.user_id}", "camp.housing.import", str(event_id), "ALLOW", {"updated": updated_cnt})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=housing&msg=Импортировано+комнат:+{updated_cnt}", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/info")
    async def admin_camp_update_info(
        event_id: UUID,
        start_date: str = Form(default=""),
        end_date: str = Form(default=""),
        dates: str = Form(default=""),
        location: str = Form(default=""),
        packing_list: str = Form(default=""),
        contacts: str = Form(default=""),
        notes: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save camp calendar dates & participant memo into event config_json (synced with calendar and headcount)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        sd = start_date.strip()[:10]
        ed = end_date.strip()[:10]
        dates_label = dates.strip() or (f"{sd} — {ed}" if sd and ed else sd)
        updated = await store.update_event_info(
            event_id,
            {
                "start_date": sd,
                "end_date": ed,
                "dates": dates_label,
                "location": location,
                "packing_list": packing_list,
                "contacts": contacts,
                "notes": notes,
            },
        )
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        if sd or ed:
            await store.update_event_settings(event_id, start_date=sd or None, end_date=ed or None)
        if sd and ed:
            await store.update_camp_headcount_dates(event_id, sd, ed)
        log_port.emit(f"user:{human.user_id}", "camp.info_update", str(event_id), "ALLOW", {"start_date": sd, "end_date": ed})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=settings", "Настройки и памятка сборов сохранены")

    async def _form_builder_response(
        request: Request, event_id: UUID, form_msg: str
    ) -> Response:
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), None)
            form_config = await store.get_camp_form_config(event_id)
            return _render(
                "partials/camp_form_builder.html",
                {
                    "request": request,
                    "event": ev or {"event_id": event_id},
                    "form_config": form_config,
                    "profile_linked_fields": PROFILE_LINKED_FIELDS,
                    "form_builder_open": True,
                    "form_msg": form_msg,
                },
            )
        return _flash_redirect(f"/admin/camps/{event_id}", form_msg)

    @router.post("/admin/camps/{event_id}/form-config/add-question")
    async def admin_camp_add_question(
        request: Request,
        event_id: UUID,
        label: str = Form(default=""),
        field_type: str = Form(default="text"),
        options_csv: str = Form(default=""),
        required: str = Form(default=""),
        profile_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Add a custom or profile-linked question field to this camp's questionnaire (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        pk = profile_key.strip()
        pk_spec = next((f for f in PROFILE_LINKED_FIELDS if f["profile_key"] == pk), None) if pk else None
        clean_label = label.strip() or (pk_spec["label"] if pk_spec else "")
        if not clean_label:
            return await _form_builder_response(request, event_id, "Укажите название поля анкеты")
        cfg = await store.get_camp_form_config(event_id)
        existing_keys = {q["key"] for q in cfg["questions"]}
        base_key = pk_spec["profile_key"] if pk_spec else _slugify_key(clean_label, "question")
        key = base_key
        idx = 2
        while key in existing_keys:
            key = f"{base_key}_{idx}"
            idx += 1
        ftype = field_type if field_type in {"text", "textarea", "select"} else "text"
        opts = [o.strip() for o in options_csv.split(",") if o.strip()] if ftype == "select" else []
        q_item: dict[str, Any] = {
            "key": key,
            "label": clean_label,
            "type": ftype,
            "options": opts,
            "required": bool(required),
        }
        if pk_spec:
            q_item["profile_key"] = pk_spec["profile_key"]
        cfg["questions"].append(q_item)
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_add_question", str(event_id), "ALLOW", {"key": key})
        return await _form_builder_response(request, event_id, f"Добавлен вопрос: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/update-question")
    async def admin_camp_update_question(
        request: Request,
        event_id: UUID,
        field_key: str = Form(...),
        label: str = Form(...),
        field_type: str = Form(default="text"),
        options_csv: str = Form(default=""),
        required: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Update an existing question field in place (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_label = label.strip()
        if not clean_label:
            return await _form_builder_response(request, event_id, "Название вопроса не может быть пустым")
        cfg = await store.get_camp_form_config(event_id)
        ftype = field_type if field_type in {"text", "textarea", "select"} else "text"
        opts = [o.strip() for o in options_csv.split(",") if o.strip()] if ftype == "select" else []
        for q in cfg["questions"]:
            if q["key"] == field_key:
                q["label"] = clean_label
                q["type"] = ftype
                q["options"] = opts
                q["required"] = bool(required)
                break
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_update_question", str(event_id), "ALLOW", {"key": field_key})
        return await _form_builder_response(request, event_id, f"Вопрос обновлён: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/move-question")
    async def admin_camp_move_question(
        request: Request,
        event_id: UUID,
        field_key: str = Form(...),
        direction: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Reorder a question up or down (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        qs = cfg["questions"]
        idx = next((i for i, q in enumerate(qs) if q["key"] == field_key), None)
        if idx is not None:
            if direction == "up" and idx > 0:
                qs[idx - 1], qs[idx] = qs[idx], qs[idx - 1]
            elif direction == "down" and idx < len(qs) - 1:
                qs[idx + 1], qs[idx] = qs[idx], qs[idx + 1]
            await store.update_camp_form_config(event_id, cfg)
        return await _form_builder_response(request, event_id, "Порядок вопросов обновлён")

    @router.post("/admin/camps/{event_id}/form-config/remove-question")
    async def admin_camp_remove_question(
        request: Request,
        event_id: UUID,
        field_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Remove a question field from this camp's registration questionnaire (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        cfg["questions"] = [q for q in cfg["questions"] if q["key"] != field_key]
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_remove_question", str(event_id), "ALLOW", {"key": field_key})
        return await _form_builder_response(request, event_id, "Вопрос удалён из анкеты")

    @router.post("/admin/camps/{event_id}/form-config/add-document")
    async def admin_camp_add_document(
        request: Request,
        event_id: UUID,
        label: str = Form(...),
        storage_class: str = Form(default="pii_vault"),
        ttl_days: int = Form(default=90),
        required: str = Form(default=""),
        require_original: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Add a required/optional document upload slot with storage class (pii_vault or event_ttl)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_label = label.strip()
        if not clean_label:
            return await _form_builder_response(request, event_id, "Укажите название документа")
        sc = storage_class if storage_class in {"pii_vault", "event_ttl"} else "pii_vault"
        ttl = max(1, min(3650, int(ttl_days or 90))) if sc == "event_ttl" else 0
        cfg = await store.get_camp_form_config(event_id)
        existing_keys = {d["key"] for d in cfg["documents"]}
        base_key = _slugify_key(clean_label, "doc")
        key = base_key
        idx = 2
        while key in existing_keys:
            key = f"{base_key}_{idx}"
            idx += 1
        cfg["documents"].append(
            {"key": key, "label": clean_label, "required": bool(required), "require_original": bool(require_original), "storage_class": sc, "ttl_days": ttl}
        )
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.form_add_document",
            str(event_id),
            "ALLOW",
            {"key": key, "storage_class": sc, "ttl_days": ttl},
        )
        return await _form_builder_response(request, event_id, f"Добавлен документ: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/update-document")
    async def admin_camp_update_document(
        request: Request,
        event_id: UUID,
        doc_key: str = Form(...),
        label: str = Form(...),
        storage_class: str = Form(default="pii_vault"),
        ttl_days: int = Form(default=90),
        required: str = Form(default=""),
        require_original: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Update an existing document slot including its storage class and TTL (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_label = label.strip()
        if not clean_label:
            return await _form_builder_response(request, event_id, "Название документа не может быть пустым")
        sc = storage_class if storage_class in {"pii_vault", "event_ttl"} else "pii_vault"
        ttl = max(1, min(3650, int(ttl_days or 90))) if sc == "event_ttl" else 0
        cfg = await store.get_camp_form_config(event_id)
        for d in cfg["documents"]:
            if d["key"] == doc_key:
                d["label"] = clean_label
                d["required"] = bool(required)
                d["require_original"] = bool(require_original)
                d["storage_class"] = sc
                d["ttl_days"] = ttl
                break
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.form_update_document",
            str(event_id),
            "ALLOW",
            {"key": doc_key, "storage_class": sc, "ttl_days": ttl},
        )
        return await _form_builder_response(request, event_id, f"Документ обновлён: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/move-document")
    async def admin_camp_move_document(
        request: Request,
        event_id: UUID,
        doc_key: str = Form(...),
        direction: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Reorder a document slot up or down (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        ds = cfg["documents"]
        idx = next((i for i, d in enumerate(ds) if d["key"] == doc_key), None)
        if idx is not None:
            if direction == "up" and idx > 0:
                ds[idx - 1], ds[idx] = ds[idx], ds[idx - 1]
            elif direction == "down" and idx < len(ds) - 1:
                ds[idx + 1], ds[idx] = ds[idx], ds[idx + 1]
            await store.update_camp_form_config(event_id, cfg)
        return await _form_builder_response(request, event_id, "Порядок документов обновлён")

    @router.post("/admin/camps/{event_id}/form-config/remove-document")
    async def admin_camp_remove_document(
        request: Request,
        event_id: UUID,
        doc_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Remove a document slot from this camp's registration form (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        cfg["documents"] = [d for d in cfg["documents"] if d["key"] != doc_key]
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_remove_document", str(event_id), "ALLOW", {"key": doc_key})
        return await _form_builder_response(request, event_id, "Слот документа удалён")

    async def _announcements_response(request: Request, event_id: UUID, ann_msg: str) -> Response:
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), None)
            anns = await store.list_camp_announcements(event_id)
            return _render(
                "partials/camp_announcements.html",
                {"request": request, "event": ev or {"event_id": event_id}, "announcements": anns, "ann_msg": ann_msg},
            )
        return _flash_redirect(f"/admin/camps/{event_id}", ann_msg)

    @router.post("/admin/camps/{event_id}/announcements/create")
    async def admin_camp_announcement_create(
        request: Request,
        event_id: UUID,
        title: str = Form(...),
        body: str = Form(...),
        audience: str = Form(default="confirmed_and_checked_in"),
        pinned: str = Form(default=""),
        notify: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Publish an announcement for a camp and optionally enqueue notifications."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_title, clean_body = title.strip(), body.strip()
        if not clean_title or not clean_body:
            return await _announcements_response(request, event_id, "Укажите заголовок и текст объявления")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        all_users = await store.list_users_admin()
        author = next((u["login"] for u in all_users if u["user_id"] == human.user_id), "staff")
        item = await store.publish_camp_announcement(
            event_id=event_id,
            title=clean_title,
            body=clean_body,
            pinned=bool(pinned),
            audience=audience,
            author_login=author,
            notify=bool(notify),
            portal_url=portal_url,
        )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.announcement_publish",
            str(event_id),
            "ALLOW",
            {"notified_count": item["notified_count"], "audience": item["audience"]},
        )
        msg_txt = f"Объявление опубликовано (уведомлений в очереди: {item['notified_count']})" if notify else "Объявление опубликовано на сайте"
        return await _announcements_response(request, event_id, msg_txt)

    @router.post("/admin/camps/{event_id}/announcements/toggle-pin")
    async def admin_camp_announcement_toggle_pin(
        request: Request,
        event_id: UUID,
        ann_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.toggle_pin_camp_announcement(event_id, ann_id)
        return await _announcements_response(request, event_id, "Статус закрепления обновлён")

    @router.post("/admin/camps/{event_id}/announcements/delete")
    async def admin_camp_announcement_delete(
        request: Request,
        event_id: UUID,
        ann_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.delete_camp_announcement(event_id, ann_id)
        log_port.emit(f"user:{human.user_id}", "camp.announcement_delete", str(event_id), "ALLOW")
        return await _announcements_response(request, event_id, "Объявление удалено")

    @router.get("/admin/camps/{event_id}/sheet", response_class=HTMLResponse)
    async def admin_camp_sheet_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render interactive spreadsheet-style camp roster & scores table."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        return _render(
            "admin_camp_sheet.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                event=ev,
                sheet=sheet,
                msg=msg,
            ),
        )

    @router.post("/admin/camps/{event_id}/sheet/add-column")
    async def admin_camp_sheet_add_column(
        event_id: UUID,
        label: str = Form(...),
        col_type: str = Form(default="text"),
        visible_to_student: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_label = label.strip()
        if not clean_label:
            return _flash_redirect(f"/admin/camps/{event_id}/sheet", "Укажите название столбца")
        col_key = _slugify_key(clean_label, "col")
        await store.add_camp_sheet_column(event_id, col_key, clean_label, col_type, bool(visible_to_student))
        log_port.emit(f"user:{human.user_id}", "camp.sheet_add_col", str(event_id), "ALLOW", {"col_key": col_key})
        return _flash_redirect(f"/admin/camps/{event_id}/sheet", f"Столбец добавлен: {clean_label}")

    @router.post("/admin/camps/{event_id}/sheet/remove-column")
    async def admin_camp_sheet_remove_column(
        event_id: UUID,
        col_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.remove_camp_sheet_column(event_id, col_key)
        return _flash_redirect(f"/admin/camps/{event_id}/sheet", "Столбец удалён")

    @router.post("/admin/camps/{event_id}/sheet/cell")
    async def admin_camp_sheet_set_cell(
        event_id: UUID,
        local_id: str = Form(...),
        col_key: str = Form(...),
        value: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """HTMX inline cell update (no page reload)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        res = await store.set_camp_sheet_cell(event_id, local_id.strip(), col_key.strip(), value)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Participant or column not found")
        log_port.emit(f"user:{human.user_id}", "camp.sheet_cell", str(event_id), "ALLOW", {"col_key": col_key})
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.post("/admin/camps/{event_id}/sheet/import")
    async def admin_camp_sheet_import(
        event_id: UUID,
        pasted_text: str = Form(default=""),
        file: UploadFile | None = File(default=None),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Import pasted TSV/CSV from Google Sheets / Excel or uploaded CSV/XLSX into camp sheet."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        rows: list[dict[str, str]] = []
        if file is not None and (file.filename or "").strip():
            raw = await file.read()
            if raw:
                _hdrs, parsed = parse_tabular_bytes(file.filename or "sheet.csv", raw)
                rows = [{str(k): str(v) for k, v in r.items()} for r in parsed]
        elif pasted_text.strip():
            clean_text = pasted_text.strip("\r\n")
            first_line = clean_text.splitlines()[0] if clean_text.splitlines() else ""
            delim = "\t" if "\t" in first_line else (";" if ";" in first_line else ",")
            reader = csv.DictReader(io.StringIO(clean_text), delimiter=delim)
            for row in reader:
                cleaned = {str(k or "").strip(): str(v or "").strip() for k, v in row.items() if k is not None}
                if any(cleaned.values()):
                    rows.append(cleaned)
        if not rows:
            return _flash_redirect(f"/admin/camps/{event_id}/sheet", "Не найдено строк для импорта (вставьте таблицу с заголовками или выберите файл)")
        res = await store.bulk_import_camp_sheet(event_id, rows, pii_cipher=pii_cipher)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.sheet_import",
            str(event_id),
            "ALLOW",
            {"matched": res["matched"], "updated_cells": res["updated_cells"]},
        )
        parts = [f"Сопоставлено участников: {res['matched']}", f"обновлено ячеек: {res['updated_cells']}"]
        if res["created_columns"]:
            parts.append("созданы столбцы: " + ", ".join(res["created_columns"]))
        if res["unmatched"]:
            parts.append("не найдены: " + ", ".join(res["unmatched"][:5]))
        return _flash_redirect(f"/admin/camps/{event_id}/sheet", " · ".join(parts))

    @router.get("/admin/camps/{event_id}/sheet/export.csv")
    async def admin_camp_sheet_export(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        buf = io.StringIO()
        writer = csv.writer(buf)
        headers = ["ФИО", "Логин", "Класс", "Регион", "Статус"] + [c["label"] for c in sheet["columns"]]
        writer.writerow(headers)
        for r in sheet["rows"]:
            row_vals = [
                r["full_name"],
                r["login"],
                r["grade"] or "",
                r["region"],
                CAMP_STATUS_LABELS.get(r["status"], r["status"]),
            ] + [r["cells"].get(c["key"], "") for c in sheet["columns"]]
            safe_row = [f"'{v}" if isinstance(v, str) and v.startswith(("=", "+", "-", "@")) else v for v in row_vals]
            writer.writerow(safe_row)
        data = ("﻿" + buf.getvalue()).encode("utf-8")
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="camp_sheet_{str(event_id)[:8]}.csv"'},
        )

    @router.get("/admin/camps/{event_id}/headcount", response_class=HTMLResponse)
    async def admin_camp_headcount_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render on-site headcount & meal forecast page for students and staff."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        hc = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        return _render(
            "admin_camp_headcount.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                event=ev,
                hc=hc,
                msg=msg,
            ),
        )

    @router.post("/admin/camps/{event_id}/headcount/dates")
    async def admin_camp_headcount_dates(
        event_id: UUID,
        start_date: str = Form(...),
        end_date: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.update_camp_headcount_dates(event_id, start_date, end_date)
        return _flash_redirect(f"/admin/camps/{event_id}/headcount", "Период прогноза питания обновлён")

    @router.post("/admin/camps/{event_id}/headcount/person")
    async def admin_camp_headcount_person(
        event_id: UUID,
        kind: str = Form(...),
        person_key: str = Form(...),
        status_val: str = Form(default="", alias="status"),
        on_site: str = Form(default=""),
        arrival_date: str = Form(default=""),
        arrival_slot: str = Form(default="morning"),
        departure_date: str = Form(default=""),
        departure_slot: str = Form(default="evening"),
        dietary: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        payload: dict[str, Any] = {
            "arrival_date": arrival_date,
            "arrival_slot": arrival_slot,
            "departure_date": departure_date,
            "departure_slot": departure_slot,
            "dietary": dietary,
        }
        if kind == "student" and status_val:
            payload["status"] = status_val
        if kind == "staff":
            payload["on_site"] = bool(on_site)
        await store.update_camp_headcount_person(event_id, kind, person_key, payload)
        log_port.emit(f"user:{human.user_id}", "camp.headcount_update", str(event_id), "ALLOW", {"kind": kind})
        return _flash_redirect(f"/admin/camps/{event_id}/headcount", "График и статус сохранены")

    @router.post("/admin/camps/{event_id}/headcount/toggle-day", response_class=HTMLResponse)
    async def admin_camp_headcount_toggle_day(
        event_id: UUID,
        kind: str = Form(...),
        person_key: str = Form(...),
        day_iso: str = Form(...),
        next_present: str = Form(default=""),
        event_type: str = Form(default=""),
        meal_pos: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: instant click auto-save for daily presence timeline (with optional meal position) + OOB meal totals."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        pres_arg: bool | None = None
        if next_present in {"1", "true", "True"}:
            pres_arg = True
        elif next_present in {"0", "false", "False"}:
            pres_arg = False
        res = await store.toggle_camp_presence_day(
            event_id,
            kind=kind,
            person_key=person_key,
            day_iso=day_iso,
            present=pres_arg,
            event_type=event_type.strip(),
            meal_pos=meal_pos.strip(),
        )
        hc = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        fc = next((f for f in hc["forecast"] if f["date"] == res["day"]), None)
        is_pres = bool(res["present"])
        next_val = "0" if is_pres else "1"
        bg = "#22c55e" if is_pres else "#fca5a5"
        fg = "#fff" if is_pres else "#7f1d1d"
        sym = "✓" if is_pres else "×"
        oob = ""
        if fc:
            oob = (
                f'<span id="hc-meal-b-{fc["date"]}" hx-swap-oob="true">{fc["total_breakfast"]}</span>'
                f'<span id="hc-meal-l-{fc["date"]}" hx-swap-oob="true">{fc["total_lunch"]}</span>'
                f'<span id="hc-meal-d-{fc["date"]}" hx-swap-oob="true">{fc["total_dinner"]}</span>'
            )
        vals_json = json.dumps({"kind": kind, "person_key": person_key, "day_iso": res["day"], "next_present": next_val})
        return HTMLResponse(
            f'<button type="button" '
            f'hx-post="/admin/camps/{event_id}/headcount/toggle-day" '
            f"hx-vals='{vals_json}' "
            f'hx-swap="outerHTML" '
            f'title="{res["day"]}: {"на базе" if is_pres else "отсутствует"} (нажмите для переключения)" '
            f'style="width:30px;height:28px;border:none;border-radius:6px;background:{bg};color:{fg};font-weight:800;cursor:pointer;">{sym}</button>'
            + oob
        )

    @router.get("/admin/camps/{event_id}/headcount/export.csv")
    async def admin_camp_headcount_export(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        hc = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Дата",
            "Завтрак (дети)", "Завтрак (штаб)", "Завтрак (ИТОГО)",
            "Обед (дети)", "Обед (штаб)", "Обед (ИТОГО)",
            "Ужин (дети)", "Ужин (штаб)", "Ужин (ИТОГО)",
        ])
        for d in hc["forecast"]:
            writer.writerow([
                d["date"],
                d["students_breakfast"], d["staff_breakfast"], d["total_breakfast"],
                d["students_lunch"], d["staff_lunch"], d["total_lunch"],
                d["students_dinner"], d["staff_dinner"], d["total_dinner"],
            ])
        data = ("﻿" + buf.getvalue()).encode("utf-8")
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="camp_meals_{str(event_id)[:8]}.csv"'},
        )

    @router.post("/admin/camps/{event_id}/operational-status")
    async def admin_camp_operational_status(
        event_id: UUID,
        local_id: str = Form(...),
        status_val: str = Form(...),
        comment: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Update on-camp operational status (CHECKED_IN, DEPARTED, CONFIRMED, DECLINED)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        res = await store.set_camp_operational_status(event_id, local_id, status_val, comment)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.operational_status",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "status": res["status"]},
        )
        return _flash_redirect(f"/admin/camps/{event_id}", f"Статус участника: {res['status']}")

    @router.post("/admin/camps/{event_id}/record-score")
    async def admin_camp_record_score(
        event_id: UUID,
        local_id: str = Form(...),
        tour_key: str = Form(...),
        score: float = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Record an internal camp test score into core.facts."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        res = await store.record_camp_score(event_id, local_id, tour_key, score, actor_user_id=human.user_id)
        if res is None:
            return _flash_redirect(f"/admin/camps/{event_id}", "Не удалось записать балл (возможно, мероприятие заморожено)")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.record_score",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "field_key": res["field_key"], "score": score},
        )
        return _flash_redirect(f"/admin/camps/{event_id}", f"Записан балл {score} в {res['field_key']}")

    @router.post("/admin/camps/{event_id}/staff/add")
    async def admin_camp_staff_add(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Assign a teacher, curator, or jury member to an event."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        all_u = await store.list_users_admin()
        target_u = next((u for u in all_u if str(u.get("user_id")) == str(user_id)), None)
        if target_u is not None:
            u_roles = set(target_u.get("global_roles") or []) or {str(target_u.get("role") or "STUDENT").upper()}
            if u_roles == {"STUDENT"}:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Нельзя назначить пользователя с единственной ролью STUDENT в штаб сборов")
        await store.assign_event_role(event_id, user_id, role_code.strip(), {}, human.user_id)
        log_port.emit(f"user:{human.user_id}", "event.staff_add", str(event_id), "ALLOW", {"role_code": role_code})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=settings", f"Сотрудник назначен ({role_code})")

    @router.post("/admin/camps/{event_id}/staff/remove")
    async def admin_camp_staff_remove(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Remove a teacher/jury event role assignment."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.remove_event_role(event_id, user_id, role_code.strip())
        log_port.emit(f"user:{human.user_id}", "event.staff_remove", str(event_id), "ALLOW", {"role_code": role_code})
        return _flash_redirect(f"/admin/camps/{event_id}", "Роль сотрудника снята")

    @router.post("/admin/camps/{event_id}/select-rating")
    async def admin_camp_select_rating(
        event_id: UUID,
        metric_key: str = Form(...),
        min_score: float = Form(...),
        grade_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Auto-select subjects meeting rating threshold into camp (SELECTED)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        grade_int = int(grade_filter.strip()) if grade_filter.strip() else None
        added = await store.select_camp_by_rating(event_id, metric_key.strip(), min_score, grade_int)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.select_rating",
            str(event_id),
            "ALLOW",
            {"metric_key": metric_key, "min_score": min_score, "added": added},
        )
        return _flash_redirect(f"/admin/camps/{event_id}", f"Отобрано участников: {added}")

    @router.post("/admin/camps/{event_id}/select-rating/preview", response_class=HTMLResponse)
    async def admin_camp_select_rating_preview(
        request: Request,
        event_id: UUID,
        metric_key: str = Form(...),
        min_score: float = Form(...),
        grade_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX step 1: preview candidates meeting threshold before committing selection."""
        if human.session_id is None or not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        grade_int = int(grade_filter.strip()) if grade_filter.strip() else None
        candidates = await store.preview_camp_by_rating(
            human.session_id, event_id, metric_key.strip(), min_score, grade_int, pii_cipher=pii_cipher
        )
        return _render(
            "partials/camp_selection_preview.html",
            await _ctx(
                request,
                human,
                event_id=event_id,
                metric_key=metric_key.strip(),
                min_score=min_score,
                candidates=candidates,
            ),
        )

    @router.post("/admin/camps/{event_id}/select-rating/confirm")
    async def admin_camp_select_rating_confirm(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Step 2: add checked candidates to SELECTED and log admin-only exclusion reasons for unchecked ones."""
        if human.session_id is None or not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        form = await request.form()
        metric_key = str(form.get("metric_key", "") or "").strip()
        all_picks = [str(v) for v in form.getlist("candidate_pick_uids") if str(v)]
        selected_set = {str(v) for v in form.getlist("selected_pick_uids") if str(v)}
        added = 0
        excluded = 0
        for puid in all_picks:
            gid = await store.resolve_pick_uid(human.session_id, puid)
            if gid is None:
                continue
            if puid in selected_set:
                await store.add_camp_application(event_id, gid, source="rating")
                added += 1
            else:
                reason = str(form.get(f"exclude_reason_{puid}", "") or "").strip() or "Исключён администратором при предпросмотре"
                log_port.emit(
                    f"user:{human.user_id}",
                    "camp.selection_excluded",
                    str(event_id),
                    "ALLOW",
                    {"metric_key": metric_key, "pick_uid": puid, "reason": reason},
                )
                excluded += 1
        log_port.emit(
            f"user:{human.user_id}",
            "camp.select_rating_confirm",
            str(event_id),
            "ALLOW",
            {"metric_key": metric_key, "added": added, "excluded": excluded},
        )
        msg = f"Подтверждён набор: добавлено {added}" + (f", исключено {excluded} (причины в аудите)" if excluded else "")
        return _flash_redirect(f"/admin/camps/{event_id}", msg)

    @router.post("/admin/camps/{event_id}/invite")
    async def admin_camp_send_invites(
        request: Request,
        event_id: UUID,
        deadline_text: str = Form(default="в течение 72 часов"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Transition SELECTED -> INVITED and enqueue delivery tickets."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        count = await store.send_camp_invitations(event_id, portal_url, deadline_text.strip())
        log_port.emit(f"user:{human.user_id}", "camp.invite", str(event_id), "ALLOW", {"count": count})
        return _flash_redirect(f"/admin/camps/{event_id}", f"Приглашений поставлено в очередь: {count}")

    @router.post("/admin/camps/{event_id}/remind")
    async def admin_camp_send_reminders(
        request: Request,
        event_id: UUID,
        stale_hours: int = Form(default=48),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Remind invited participants who did not respond within stale_hours."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        count = await store.send_camp_reminders(event_id, stale_hours, portal_url)
        log_port.emit(f"user:{human.user_id}", "camp.remind", str(event_id), "ALLOW", {"count": count, "stale_hours": stale_hours})
        return _flash_redirect(f"/admin/camps/{event_id}", f"Напоминаний поставлено в очередь: {count}")

    @router.post("/admin/camps/{event_id}/moderate")
    async def admin_camp_moderate(
        request: Request,
        event_id: UUID,
        local_id: str = Form(...),
        decision: str = Form(...),
        comment: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Approve (CONFIRMED) or reject (DOCS_REJECTED) camp documents by local_id."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        res = await store.moderate_camp_application(event_id, local_id, decision, comment, portal_url)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.moderate",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "status": res["status"]},
        )
        return _flash_redirect(f"/admin/camps/{event_id}", f"Статус обновлён: {res['status']}")

    @router.get("/admin/camps/{event_id}/export.csv")
    async def admin_camp_export_csv(
        event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> Response:
        """Export camp roster CSV with anti-formula-injection protection."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        rows = [
            {
                "local_id": a["local_id"],
                "participant": a["display_label"],
                "grade": a["grade"] or "",
                "region": a["region"] or "",
                "status": a["status"],
                "source": a["selection_source"],
                "tshirt": a["questionnaire"].get("tshirt_size", ""),
                "dietary": a["questionnaire"].get("dietary_notes", ""),
                "docs_count": sum(1 for v in a["docs"].values() if v),
            }
            for a in apps
        ]
        cols = ["local_id", "participant", "grade", "region", "status", "source", "tshirt", "dietary", "docs_count"]
        csv_bytes = build_rejected_csv(cols[:-1], [{**row, "error_reason": row["docs_count"]} for row in rows]).replace(
            b";error_reason", b";docs_count", 1
        )
        log_port.emit(f"user:{human.user_id}", "camp.export_csv", str(event_id), "ALLOW", {"rows": len(rows)})
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="camp_{str(event_id)[:8]}.csv"'},
        )

    @router.get("/me/camps/{event_id}", response_class=HTMLResponse)
    async def me_camp_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render student's personal camp status, questionnaire, and documents checklist."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No subject profile")
        app_data = await store.get_my_camp_application(event_id, human.subject_gid)
        if app_data is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Вы не числитесь в списке этих сборов")
        announcements = await store.list_my_camp_announcements(human.subject_gid, event_id=event_id)
        my_sheet_items = await store.get_my_camp_sheet_visible(event_id, human.subject_gid)
        all_sched = await store.get_camp_schedule(event_id)
        my_group = next(
            (
                str(it.get("value") or "").strip()
                for it in my_sheet_items
                if it.get("key") == "study_group"
                or it.get("col_key") == "study_group"
                or "групп" in str(it.get("label") or "").lower()
            ),
            "",
        )
        my_schedule = [
            s for s in all_sched
            if (not s.get("group_name"))
            or s.get("group_name") in {"Все группы", "Все"}
            or (my_group and s.get("group_name") == my_group)
        ]
        tt = await store.get_camp_timetable(event_id)
        for dk, d_obj in sorted((tt.get("days") or {}).items()):
            d_lbl = d_obj.get("label") or dk
            for r in d_obj.get("rows") or []:
                if r.get("kind") == "common":
                    my_schedule.append({
                        "day": d_lbl, "time_range": r.get("time", ""),
                        "subject": r.get("title", ""), "teacher": "", "room": "",
                    })
                else:
                    cells = r.get("cells") or {}
                    cell = cells.get(my_group) if my_group else None
                    if cell and cell.get("subject"):
                        my_schedule.append({
                            "day": d_lbl, "time_range": f"{r.get('label', '')} ({r.get('time', '')})".strip(),
                            "subject": cell.get("subject", ""), "teacher": cell.get("teacher", ""), "room": cell.get("room", ""),
                        })
        profile_fields = await store.get_subject_profile_fields(human.subject_gid, pii_cipher=pii_cipher)
        return _render(
            "me_camp.html",
            await _ctx(
                request,
                human,
                active_nav="me",
                app=app_data,
                profile_fields=profile_fields,
                announcements=announcements,
                my_sheet_items=my_sheet_items,
                my_schedule=my_schedule,
                my_group=my_group,
                msg=msg,
            ),
        )

    @router.get("/admin/camps/{event_id}/files/{file_id}")
    async def admin_camp_view_file(
        event_id: UUID,
        file_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Decrypt and stream a student's Class 1 scan from FileVaultDriver for authorized camp staff."""
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "camp.file_view", str(file_id), "DENY", {"event_id": str(event_id)})
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        rec = await store.get_file_record(file_id)
        if rec is None or rec.get("event_id") != event_id:
            log_port.emit(f"user:{human.user_id}", "camp.file_view", str(file_id), "DENY", {"reason": "not_found_or_wrong_event"})
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found for this event")
        try:
            raw_bytes = vault.read_file(str(file_id), rec["file_class"])
        except FileNotFoundError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File missing from vault") from None
        except FileExpiredError:
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="Срок хранения временного файла (TTL) истёк") from None
        log_port.emit(f"user:{human.user_id}", "camp.file_view", str(file_id), "ALLOW", {"event_id": str(event_id)})
        mime = str(rec.get("mime_type") or "application/octet-stream")
        ext = MIME_TO_EXT.get(mime, "")
        return Response(
            content=raw_bytes,
            media_type=mime,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'inline; filename="doc_{str(file_id)[:8]}{ext}"',
            },
        )

    @router.post("/me/camps/{event_id}/submit")
    async def me_camp_submit(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Submit student's dynamic camp questionnaire & encrypted scans (DOCS_UPLOADED) or decline (DECLINED)."""
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No subject profile")
        existing = await store.get_my_camp_application(event_id, human.subject_gid)
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")

        form = await request.form()
        action = str(form.get("action", "submit") or "submit").strip()
        form_cfg = existing.get("form_config") or await store.get_camp_form_config(event_id)

        questionnaire: dict[str, Any] = dict(existing.get("questionnaire") or {})
        pii_sync_updates: dict[str, str] = {}
        for q in form_cfg.get("questions", []):
            qkey = q["key"]
            raw_val = form.get(f"q_{qkey}")
            if raw_val is None:
                raw_val = form.get(qkey)
            if raw_val is not None:
                clean_val = str(raw_val).strip()
                questionnaire[qkey] = clean_val
                pk = str(q.get("profile_key") or "").strip()
                if pk and clean_val and action != "decline":
                    pii_sync_updates[pk] = clean_val
        if pii_sync_updates:
            await store.update_student_pii_card(human.subject_gid, pii_sync_updates, pii_cipher=pii_cipher)

        legacy_file_aliases = {
            "passport_scan": "file_passport",
            "school_cert": "file_school",
            "medical_cert": "file_medical",
            "parent_consent": "file_consent",
        }
        docs: dict[str, Any] = dict(existing.get("docs") or {})
        uploaded_count = 0
        if action != "decline":
            for dspec in form_cfg.get("documents", []):
                slot_key = dspec["key"]
                upload = form.get(f"file_{slot_key}")
                if (upload is None or not hasattr(upload, "read")) and slot_key in legacy_file_aliases:
                    upload = form.get(legacy_file_aliases[slot_key])
                if upload is None or not hasattr(upload, "read") or not (getattr(upload, "filename", "") or "").strip():
                    continue
                orig_name = Path(str(upload.filename)).name
                ext = Path(orig_name).suffix.lower()
                if ext not in ALLOWED_SCAN_EXTS:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Неподдерживаемый формат файла '{orig_name}'. Разрешены: PDF, JPG, PNG.",
                    )
                content = await upload.read()
                if not content:
                    continue
                if len(content) > MAX_SCAN_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Файл '{orig_name}' превышает лимит 10 МБ.",
                    )
                fid = uuid4()
                mime = ALLOWED_SCAN_EXTS[ext]
                storage_cls = dspec.get("storage_class", "pii_vault")
                if storage_cls not in {"pii_vault", "event_ttl"}:
                    storage_cls = "pii_vault"
                if storage_cls == "event_ttl":
                    ttl_days = max(1, min(3650, int(dspec.get("ttl_days") or 90)))
                    expires_at = datetime.now(timezone.utc) + timedelta(days=ttl_days)
                    vault.store_file(str(fid), "event_ttl", content, expires_at=expires_at)
                    storage_key = f"ttl/{fid}.bin"
                    is_enc = False
                else:
                    vault.store_file(str(fid), "pii_vault", content)
                    storage_key = f"pii/{fid}.enc"
                    is_enc = True
                await store.register_file_record(
                    file_id=fid,
                    file_class=storage_cls,
                    owner_gid=human.subject_gid,
                    event_id=event_id,
                    storage_key=storage_key,
                    mime_type=mime,
                    size_bytes=len(content),
                    is_encrypted=is_enc,
                    key_version=1,
                )
                docs[slot_key] = {
                    "file_id": str(fid),
                    "filename": orig_name,
                    "mime": mime,
                    "size_bytes": len(content),
                }
                uploaded_count += 1

        res = await store.submit_camp_student_data(event_id, human.subject_gid, action, questionnaire, docs)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.student_submit",
            str(event_id),
            "ALLOW",
            {"status": res["status"], "uploaded_files": uploaded_count},
        )
        note = "Вы отказались от участия." if res["status"] == "DECLINED" else "Анкета и документы отправлены на проверку."
        return _flash_redirect(f"/me/camps/{event_id}", note)


    # --- Wave 8: Academic Year Promotion, Deadlines Calendar, Printable Attendance Sheet ---

    @router.post("/admin/settings/deadlines/add")
    async def admin_add_deadline(
        due_date: str = Form(...),
        title: str = Form(...),
        url: str = Form(default=""),
        next_url: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add an upcoming deadline card shown to all students in /me."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        clean_url = url.strip()
        if clean_url and not _is_safe_app_url(clean_url):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid deadline URL")
        site = await store.get_site_settings()
        deadlines = list(site.get("deadlines") or [])
        deadlines.append({"due_date": due_date.strip(), "title": title.strip(), "url": clean_url})
        await store.update_site_settings({"deadlines": deadlines})
        log_port.emit(f"user:{human.user_id}", "settings.deadline_add", due_date.strip(), "ALLOW")
        dest = next_url.strip() if (next_url.strip().startswith("/") and not next_url.strip().startswith("//")) else "/admin/settings?saved=1"
        return RedirectResponse(dest, status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/settings/deadlines/{idx}/delete")
    async def admin_delete_deadline(
        idx: int,
        next_url: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Delete a deadline entry by index."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        site = await store.get_site_settings()
        deadlines = list(site.get("deadlines") or [])
        if 0 <= idx < len(deadlines):
            deadlines.pop(idx)
            await store.update_site_settings({"deadlines": deadlines})
        dest = next_url.strip() if (next_url.strip().startswith("/") and not next_url.strip().startswith("//")) else "/admin/settings?saved=1"
        return RedirectResponse(dest, status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/settings/promote-year")
    async def admin_promote_academic_year(
        confirm_text: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Advance active student grades (+1) and graduate 11th graders (requires confirmation word)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if confirm_text.strip().upper() != "PROMOTE":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Type PROMOTE to confirm")
        res = await store.promote_academic_year()
        log_port.emit(f"user:{human.user_id}", "subjects.promote_year", "core.subjects", "ALLOW", res)
        return RedirectResponse(
            f"/admin/settings?saved=1&promoted={res['promoted']}&graduated={res['graduated']}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @router.get("/admin/camps/{event_id}/attendance.html", response_class=HTMLResponse)
    async def admin_camp_attendance_sheet(
        event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> HTMLResponse:
        """Render printable HTML attendance & accommodation sheet (escaped, zero raw gid)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        rows_html: list[str] = []
        for idx, a in enumerate(apps, start=1):
            rows_html.append(
                f"<tr>"
                f"<td>{idx}</td>"
                f"<td><code>{html.escape(str(a['local_id']))}</code></td>"
                f"<td><strong>{html.escape(str(a['display_label']))}</strong></td>"
                f"<td>{html.escape(str(a['grade'] or '—'))}</td>"
                f"<td>{html.escape(str(a['region'] or '—'))}</td>"
                f"<td>{html.escape(str(a['status']))}</td>"
                f"<td>{html.escape(str(a['questionnaire'].get('tshirt_size', '—')))}</td>"
                f"<td>{html.escape(str(a['questionnaire'].get('dietary_notes', '—')))}</td>"
                f"<td style='width:120px'></td>"
                f"</tr>"
            )
        safe_title = html.escape(str(ev["title"]))
        page = (
            "<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"
            f"<title>Ведомость явки — {safe_title}</title>"
            "<style>body{font-family:sans-serif;padding:20px;color:#111}table{width:100%;border-collapse:collapse;font-size:12.5px}"
            "th,td{border:1px solid #333;padding:6px 8px;text-align:left}th{background:#f1f5f9}"
            "@media print{.no-print{display:none}}</style></head><body>"
            f"<div class='no-print' style='margin-bottom:12px'><button onclick='window.print()'>Печать / Сохранить PDF</button> "
            f"<a href='/admin/camps/{event_id}'>← Назад к сборам</a></div>"
            f"<h2>Ведомость явки и расселения: {safe_title}</h2>"
            "<table><thead><tr><th>№</th><th>Код</th><th>Участник</th><th>Класс</th><th>Регион</th>"
            "<th>Статус</th><th>Футболка</th><th>Питание</th><th>Подпись / Явка</th></tr></thead>"
            f"<tbody>{''.join(rows_html) or '<tr><td colspan=9>Список пуст</td></tr>'}</tbody></table></body></html>"
        )
        log_port.emit(f"user:{human.user_id}", "camp.attendance_sheet", str(event_id), "ALLOW", {"rows": len(apps)})
        return HTMLResponse(page)

    # --- Wave 11 Layer 4: Weighted Rating Module (/admin/ratings/{event_id}) ---

    @router.get("/admin/ratings/{event_id}", response_class=HTMLResponse)
    async def admin_rating_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        error: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Interactive weighted rating builder and ranked leaderboard."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "rating.view", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        rcfg = await store.get_rating_config(event_id)
        all_metrics = await store.list_available_rating_metrics()
        avail = [m for m in all_metrics if m["field_key"] != rcfg["output_field_key"]]
        weights_map = {c["field_key"]: c["weight"] for c in rcfg["components"]}
        calc = await store.compute_weighted_rating(event_id, pii_cipher=pii_cipher, persist=False)
        leaderboard = calc["leaderboard"] if calc else []
        active_components = calc["components"] if calc else []
        return _render(
            "admin_rating.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                ev=ev,
                rating_cfg=rcfg,
                available_metrics=avail,
                weights_map=weights_map,
                active_components=active_components,
                leaderboard=leaderboard,
                msg=msg,
                error=error,
            ),
        )

    @router.post("/admin/ratings/{event_id}/compute")
    async def admin_rating_compute(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save interactive weights, recompute weighted sums, and persist into core.facts."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        form = await request.form()
        metric_keys = [str(k).strip() for k in form.getlist("metric_keys") if str(k).strip()]
        all_metrics = await store.list_available_rating_metrics()
        label_by_key = {m["field_key"]: m["label"] for m in all_metrics}
        rcfg = await store.get_rating_config(event_id)
        components: list[dict[str, Any]] = []
        for fk in metric_keys:
            if fk == rcfg["output_field_key"]:
                continue
            raw_w = str(form.get(f"weight_{fk}", "0") or "0").strip().replace(",", ".")
            try:
                w = float(raw_w)
            except ValueError:
                w = 0.0
            if abs(w) > 1e-12:
                components.append({"field_key": fk, "weight": w, "label": label_by_key.get(fk, fk)})
        await store.update_rating_config(
            event_id,
            {"output_field_key": rcfg["output_field_key"], "components": components},
        )
        res = await store.compute_weighted_rating(event_id, actor_user_id=human.user_id, pii_cipher=pii_cipher, persist=True)
        cnt = len(res["leaderboard"]) if res else 0
        log_port.emit(
            f"user:{human.user_id}",
            "rating.compute",
            str(event_id),
            "ALLOW",
            {"components": len(components), "participants": cnt},
        )
        return _flash_redirect(f"/admin/ratings/{event_id}", f"Рейтинг пересчитан и сохранён ({cnt} участников)")

    @router.get("/admin/ratings/{event_id}/export.csv")
    async def admin_rating_export_csv(
        event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> Response:
        """Export computed weighted rating leaderboard to CSV with formula-injection protection."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        calc = await store.compute_weighted_rating(event_id, pii_cipher=pii_cipher, persist=False)
        if calc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rating event not found")
        comps = calc["components"]
        cols = ["rank", "local_id", "participant", "grade", "region"] + [c["field_key"] for c in comps] + ["total"]
        rows: list[dict[str, Any]] = []
        for item in calc["leaderboard"]:
            row = {
                "rank": item["rank"],
                "local_id": item["local_id"],
                "participant": item["display_label"],
                "grade": item["grade"] or "",
                "region": item["region"] or "",
                "error_reason": item["total"],
            }
            for c in comps:
                row[c["field_key"]] = item["components"].get(c["field_key"], "")
            rows.append(row)
        csv_bytes = build_rejected_csv(cols[:-1], rows).replace(b";error_reason", b";total", 1)
        log_port.emit(f"user:{human.user_id}", "rating.export_csv", str(event_id), "ALLOW", {"rows": len(rows)})
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="rating_{str(event_id)[:8]}.csv"'},
        )


    # --- Wave 13C: Student Dossier (Brief) & Break-Glass Full Dossier ---

    def _can_view_full_dossier(human: HumanPrincipal) -> bool:
        return (
            "FULL_DOSSIER_ACCESS" in human.global_roles
            or "SYSTEM_ADMIN" in human.global_roles
            or human.role == "ADMIN"
        )

    async def _can_view_brief_dossier(human: HumanPrincipal, gid: UUID) -> bool:
        if _is_admin(human) or _can_view_full_dossier(human):
            return True
        if human.global_roles & {"DOSSIER_VIEWER", "EVENT_ORGANIZER", "JURY_CHAIR"}:
            return True
        return await store.user_has_event_access_to_subject(human.user_id, gid)

    @router.get("/admin/camps/{event_id}/student/{local_id}")
    async def admin_camp_student_redirect(
        event_id: UUID,
        local_id: str,
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> RedirectResponse:
        """Resolve camp local_id to subject gid server-side and redirect to the Student Dossier."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        gid = await store.resolve_local_id_to_gid(event_id, local_id)
        if gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Participant not found")
        return RedirectResponse(f"/admin/students/gid/{gid}", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/admin/students/gid/{gid}", response_class=HTMLResponse)
    async def admin_student_dossier_page(
        request: Request,
        gid: UUID,
        tab: str = "profile",
        back: str = "",
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Brief Student Dossier (profile, contacts, parents, achievements/events)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_view_brief_dossier(human, gid):
            log_port.emit(f"user:{human.user_id}", "dossier.brief_view", str(gid), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role for student dossier")
        dossier = await store.get_student_dossier(gid, pii_cipher=pii_cipher, include_full=False)
        if dossier is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        log_port.emit(f"user:{human.user_id}", "dossier.brief_view", str(gid), "ALLOW")
        return _render(
            "admin_student_dossier.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                dossier=dossier,
                active_tab=tab if tab in {"profile", "achievements"} else "profile",
                can_full_dossier=_can_view_full_dossier(human),
                back_url=(back if (back.startswith("/") and not back.startswith("//")) else ("/admin" if _is_admin(human) else "/staff/events")),
                msg=msg,
            ),
        )

    @router.post("/admin/students/gid/{gid}/edit")
    async def admin_student_dossier_edit(
        gid: UUID,
        full_name: str = Form(default=""),
        birth_date: str = Form(default=""),
        grade: str = Form(default=""),
        region: str = Form(default=""),
        school: str = Form(default=""),
        phone: str = Form(default=""),
        email: str = Form(default=""),
        telegram: str = Form(default=""),
        parent_name: str = Form(default=""),
        parent_phone: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Update encrypted PII fields and grade/region on a student's dossier (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        grade_int = int(grade.strip()) if grade.strip().isdigit() else None
        updates = {
            "full_name": full_name,
            "birth_date": birth_date,
            "school": school,
            "phone": phone,
            "email": email,
            "telegram": telegram,
            "parent_name": parent_name,
            "parent_phone": parent_phone,
            "_updated_at": datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M"),
        }
        ok = await store.update_student_pii_card(
            gid, updates=updates, grade=grade_int, region=region.strip() or None, pii_cipher=pii_cipher
        )
        if not ok:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        log_port.emit(f"user:{human.user_id}", "dossier.edit", str(gid), "ALLOW")
        return RedirectResponse(f"/admin/students/gid/{gid}?msg=Карточка+обновлена", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/admin/students/gid/{gid}/full-dossier", response_class=HTMLResponse)
    async def admin_student_full_dossier_gate(
        request: Request,
        gid: UUID,
        error: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Break-glass reason prompt before revealing a student's Full Dossier (FULL_DOSSIER_ACCESS / SYSTEM_ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _can_view_full_dossier(human):
            log_port.emit(f"user:{human.user_id}", "dossier.full_access", str(gid), "DENY", {"audit_level": "PROTOCOL"})
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Требуется особая роль FULL_DOSSIER_ACCESS или SYSTEM_ADMIN",
            )
        dossier = await store.get_student_dossier(gid, pii_cipher=pii_cipher, include_full=False)
        if dossier is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        return _render(
            "admin_student_full_dossier.html",
            await _ctx(
                request,
                human,
                active_nav="admin",
                dossier=dossier,
                unlocked=False,
                reason="",
                error=error,
            ),
        )

    @router.post("/admin/students/gid/{gid}/full-dossier", response_class=HTMLResponse)
    async def admin_student_full_dossier_unlock(
        request: Request,
        gid: UUID,
        reason: str = Form(...),
        export: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Any:
        """Unlock Full Dossier (including roommate history, documents, notes) after logging mandatory PROTOCOL audit reason."""
        if not _can_view_full_dossier(human):
            log_port.emit(f"user:{human.user_id}", "dossier.full_access", str(gid), "DENY", {"audit_level": "PROTOCOL"})
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Требуется особая роль FULL_DOSSIER_ACCESS или SYSTEM_ADMIN",
            )
        clean_reason = reason.strip()
        if len(clean_reason) < 5:
            dossier = await store.get_student_dossier(gid, pii_cipher=pii_cipher, include_full=False)
            return _render(
                "admin_student_full_dossier.html",
                await _ctx(
                    request,
                    human,
                    active_nav="admin",
                    dossier=dossier,
                    unlocked=False,
                    reason=clean_reason,
                    error="Укажите содержательную причину обращения (не менее 5 символов).",
                ),
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        dossier = await store.get_student_dossier(gid, pii_cipher=pii_cipher, include_full=True)
        if dossier is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        log_port.emit(
            f"user:{human.user_id}",
            "dossier.full_access",
            str(gid),
            "ALLOW",
            {"audit_level": "PROTOCOL", "reason": clean_reason, "export": export or "html"},
        )
        if export == "json":
            return Response(
                content=json.dumps(dossier, ensure_ascii=False, default=str, indent=2).encode("utf-8"),
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="full_dossier_{str(gid)[:8]}.json"'},
            )
        return _render(
            "admin_student_full_dossier.html",
            await _ctx(
                request,
                human,
                active_nav="admin",
                dossier=dossier,
                unlocked=True,
                reason=clean_reason,
                error="",
            ),
        )

    @router.get("/admin/students/{pick_uid}")
    async def admin_student_pick_redirect(
        pick_uid: str,
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> RedirectResponse:
        """Resolve session-scoped pick_uid to subject gid and open the Student Dossier."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if human.session_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session required")
        gid = await store.resolve_pick_uid(human.session_id, pick_uid)
        if gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student link expired")
        return RedirectResponse(f"/admin/students/gid/{gid}", status_code=status.HTTP_303_SEE_OTHER)

    return router

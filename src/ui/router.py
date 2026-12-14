"""Thin Unified Web Portal router (Jinja2 SSR + HTMX) over Minimal Core."""

from __future__ import annotations

import base64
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
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from src.core.db import CoreStore, HumanPrincipal
from src.core.log_port import LogPortEmitter
import secrets
from src.core.crypto import hash_api_key
from src.core.importer import (
    build_credentials_csv,
    build_rejected_csv,
    match_rows_to_subjects,
    parse_student_roster_rows,
    parse_tabular_bytes,
)
from src.drivers.file_vault import FileVaultDriver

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

KNOWN_GLOBAL_ROLES: list[str] = [
    "STUDENT",
    "PARENT",
    "TEAM_LEADER",
    "JURY",
    "JURY_CHAIR",
    "EVENT_ORGANIZER",
    "LEADER_MODERATOR",
    "VENUE_ADMIN",
    "SUPPORT",
    "SYSTEM_ADMIN",
]


def _is_admin(human: HumanPrincipal) -> bool:
    return "SYSTEM_ADMIN" in human.global_roles or human.role == "ADMIN"


def _is_support(human: HumanPrincipal) -> bool:
    return "SUPPORT" in human.global_roles or human.role == "SUPPORT"


STAFF_MANAGE_ROLES: set[str] = {
    "EVENT_ORGANIZER",
    "CAMP_CURATOR",
    "TEAM_LEADER",
    "LEADER_MODERATOR",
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
        return {
            "request": request,
            "human": human,
            "human_role_label": _human_role_label(human),
            "role_labels": ROLE_LABELS,
            "camp_status_labels": CAMP_STATUS_LABELS,
            "module_labels": MODULE_LABELS,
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
        request: Request, human: HumanPrincipal | None = Depends(current_human_optional)
    ) -> Any:
        """Render Student Personal Cabinet (profile, invited events, humanized results, parent invite)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        profile_data = (
            await store.get_my_profile(human.subject_gid)
            if human.subject_gid
            else {"grade": None, "region": None, "visible_facts": {}}
        )
        profile = {"role": _human_role_label(human), **profile_data}
        my_events = await store.list_my_events(human.subject_gid) if human.subject_gid else []
        field_descriptions = await store.get_field_descriptions()
        return _render(
            "me.html",
            await _ctx(
                request,
                human,
                active_nav="me",
                profile=profile,
                my_events=my_events,
                field_descriptions=field_descriptions,
            ),
        )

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
        request: Request, human: HumanPrincipal | None = Depends(current_human_optional)
    ) -> Any:
        """Render Admin & Support Console (events, pick_uid search, field catalog + manifest builder)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not (_is_admin(human) or _is_support(human)):
            log_port.emit(f"user:{human.user_id}", "ui.admin", "/admin", "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN or SUPPORT required")
        events = await store.list_events()
        modules = await store.list_modules()
        catalog = await store.list_field_catalog()
        return _render(
            "admin.html",
            await _ctx(request, human, active_nav="admin", events=events, modules=modules, catalog=catalog),
        )

    @router.get("/admin/settings", response_class=HTMLResponse)
    async def admin_settings_page(
        request: Request,
        saved: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Site Settings & External Layer-3 Services console (ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        modules = await store.list_modules()
        catalog = await store.list_field_catalog()
        return _render(
            "admin_settings.html",
            await _ctx(
                request,
                human,
                active_nav="admin_settings",
                saved=bool(saved),
                modules=modules,
                catalog=catalog,
                known_roles=KNOWN_GLOBAL_ROLES,
            ),
        )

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
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Invites & User Lifecycle Management page (ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        invites = await store.list_invites()
        users = await store.list_users_admin()
        events = await store.list_events()
        return _render(
            "admin_users.html",
            await _ctx(
                request,
                human,
                active_nav="admin_users",
                invites=invites,
                users=users,
                events=events,
                known_roles=KNOWN_GLOBAL_ROLES,
                msg=msg,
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
        await store.set_user_global_role(user_id, role_code.strip(), action)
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
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create a new event instance from a registered module template (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        mod_id, mod_ver = module_ref.split("|", 1)
        ev = await store.create_event(mod_id, mod_ver, title.strip(), {})
        log_port.emit(f"user:{human.user_id}", "events.create", str(ev["event_id"]), "ALLOW", {"module_id": mod_id})
        return RedirectResponse("/admin", status_code=status.HTTP_303_SEE_OTHER)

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
        request: Request, q: str = "", human: HumanPrincipal = Depends(require_ui_human)
    ) -> HTMLResponse:
        """HTMX partial: search subjects returning session-scoped pick_uid (masked for SUPPORT)."""
        if not (_is_admin(human) or _is_support(human)) or human.session_id is None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN or SUPPORT required")
        hits = await store.search_subjects_pick(human.session_id, q, masked=(not _is_admin(human)))
        events = await store.list_events()
        return _render(
            "partials/search_results.html",
            await _ctx(request, human, hits=hits, events=events),
        )

    @router.post("/admin/manual-add", response_class=HTMLResponse)
    async def admin_manual_add_partial(
        pick_uid: str = Form(...),
        event_id: UUID = Form(...),
        reason: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX partial: add picked subject to event outside rating with audited reason."""
        if not _is_admin(human) or human.session_id is None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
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
        field_key: str = Form(...),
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

    @router.get("/admin/camps/{event_id}", response_class=HTMLResponse)
    async def admin_camp_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Training Camp control console for admins and assigned camp staff."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "camp.view", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        apps = await store.list_camp_applications(event_id)
        scores_map = await store.list_camp_scores(event_id)
        for a in apps:
            sc = scores_map.get(a["local_id"], {"tours": {}, "total": 0.0})
            a["scores"] = sc["tours"]
            a["total_score"] = sc["total"]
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
        staff_roles = ["TEAM_LEADER", "CAMP_CURATOR", "JURY", "JURY_CHAIR", "VENUE_ADMIN", "EVENT_ORGANIZER"]
        return _render(
            "admin_camp.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                event=ev,
                event_info=event_info,
                apps=apps,
                counts=counts,
                staff=staff,
                all_users=all_users,
                staff_roles=staff_roles,
                msg=msg,
            ),
        )

    @router.post("/admin/camps/{event_id}/info")
    async def admin_camp_update_info(
        event_id: UUID,
        dates: str = Form(default=""),
        location: str = Form(default=""),
        packing_list: str = Form(default=""),
        contacts: str = Form(default=""),
        notes: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save participant memo (dates, location, packing_list, contacts, notes) into event config_json."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        updated = await store.update_event_info(
            event_id,
            {
                "dates": dates,
                "location": location,
                "packing_list": packing_list,
                "contacts": contacts,
                "notes": notes,
            },
        )
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(f"user:{human.user_id}", "camp.info_update", str(event_id), "ALLOW")
        return _flash_redirect(f"/admin/camps/{event_id}", "Памятка участника сохранена")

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
        await store.assign_event_role(event_id, user_id, role_code.strip(), {}, human.user_id)
        log_port.emit(f"user:{human.user_id}", "event.staff_add", str(event_id), "ALLOW", {"role_code": role_code})
        return _flash_redirect(f"/admin/camps/{event_id}", f"Преподаватель назначен ({role_code})")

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
        apps = await store.list_camp_applications(event_id)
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
        return _render(
            "me_camp.html",
            await _ctx(request, human, active_nav="me", app=app_data, msg=msg),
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
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Encrypted file missing from vault") from None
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
        event_id: UUID,
        action: str = Form(default="submit"),
        tshirt_size: str = Form(default="M"),
        dietary_notes: str = Form(default=""),
        emergency_contact: str = Form(default=""),
        file_passport: UploadFile | None = File(default=None),
        file_school: UploadFile | None = File(default=None),
        file_medical: UploadFile | None = File(default=None),
        file_consent: UploadFile | None = File(default=None),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Submit student's camp questionnaire & encrypted scans (DOCS_UPLOADED) or decline (DECLINED)."""
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No subject profile")
        existing = await store.get_my_camp_application(event_id, human.subject_gid)
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")

        questionnaire = {
            "tshirt_size": tshirt_size.strip(),
            "dietary_notes": dietary_notes.strip(),
            "emergency_contact": emergency_contact.strip(),
        }
        docs: dict[str, Any] = dict(existing.get("docs") or {})
        uploads = {
            "passport_scan": file_passport,
            "school_cert": file_school,
            "medical_cert": file_medical,
            "parent_consent": file_consent,
        }
        uploaded_count = 0
        if action != "decline":
            for slot_key, upload in uploads.items():
                if upload is None or not (upload.filename or "").strip():
                    continue
                orig_name = Path(upload.filename).name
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
                vault.store_file(str(fid), "pii_vault", content)
                await store.register_file_record(
                    file_id=fid,
                    file_class="pii_vault",
                    owner_gid=human.subject_gid,
                    event_id=event_id,
                    storage_key=f"pii/{fid}.enc",
                    mime_type=mime,
                    size_bytes=len(content),
                    is_encrypted=True,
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
        return RedirectResponse("/admin/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/settings/deadlines/{idx}/delete")
    async def admin_delete_deadline(
        idx: int, human: HumanPrincipal = Depends(require_ui_human)
    ) -> RedirectResponse:
        """Delete a deadline entry by index."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        site = await store.get_site_settings()
        deadlines = list(site.get("deadlines") or [])
        if 0 <= idx < len(deadlines):
            deadlines.pop(idx)
            await store.update_site_settings({"deadlines": deadlines})
        return RedirectResponse("/admin/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER)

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
        apps = await store.list_camp_applications(event_id)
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

    return router

"""Core Unified Web Portal router (auth, profile, admin, users, invites, import, dossiers) mounting modular feature routers."""

from __future__ import annotations

import csv
import io
from html import escape as html_escape
import json
import os
import time
from collections import defaultdict
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlencode
from uuid import UUID, uuid4

import yaml
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from src.core.crypto import hash_api_key, mask_secret_hint
from src.drivers.notifier_worker import NotifierConfig, build_notifier_from_config
from src.core.db import CoreStore, DEFAULT_CAMP_FORM_CONFIG, HumanPrincipal, PROFILE_LINKED_FIELDS, REUSABLE_DOC_KEYS, _normalize_camp_form_config, _normalize_reusable_doc_key
from src.core.importer import (
    build_credentials_csv,
    build_rejected_csv,
    match_rows_to_subjects,
    parse_student_roster_rows,
    parse_tabular_bytes,
)
from src.core.log_port import LogPortEmitter
from src.drivers.file_vault import FileVaultDriver
from src.modules.camp.router import build_camp_router
from src.modules.rating.router import build_rating_router
from src.modules.works.router import build_works_router
from src.ui.shared import (
    CAMP_STATUS_LABELS,
    EVENT_STAFF_ROLES,
    KNOWN_GLOBAL_ROLES,
    MODULE_LABELS,
    REPO_ROOT,
    ROLE_LABELS,
    SITE_TIMEZONES,
    get_meal_cutoffs,
    get_site_now,
    get_site_timezone_name,
    STAFF_MANAGE_ROLES,
    TEMPLATES_DIR,
    UiPortalDeps,
    _build_admin_calendar,
    _build_default_file_vault,
    _event_manage_url,
    _flash_redirect,
    _human_role_label,
    _is_admin,
    _is_sysadmin,
    _is_safe_app_url,
    _is_support,
    _module_display_name,
    _parse_iso_date,
    _slugify_key,
    _slugify_metric,
    _visible_nav_apps,
    validate_profile_fields,
)


_ONE_TIME_PW_RESETS: dict[str, tuple[UUID, str, str, int, float]] = {}


def _store_one_time_pw_reset(actor_id: UUID, login: str, temp_password: str, sessions_revoked: int, ttl_sec: int = 120) -> str:
    """Store a temporary reset password in memory for single-read display (never put passwords in URLs)."""
    now = time.monotonic()
    expired = [k for k, v in _ONE_TIME_PW_RESETS.items() if v[4] <= now]
    for k in expired:
        _ONE_TIME_PW_RESETS.pop(k, None)
    nonce = secrets.token_urlsafe(16)
    _ONE_TIME_PW_RESETS[nonce] = (actor_id, login, temp_password, sessions_revoked, now + ttl_sec)
    return nonce


def _pop_one_time_pw_reset(nonce: str, actor_id: UUID) -> dict[str, Any] | None:
    """Pop and return temporary password once for the same admin who initiated the reset."""
    if not nonce:
        return None
    entry = _ONE_TIME_PW_RESETS.get(nonce)
    if not entry:
        return None
    saved_actor, login, temp_pw, revoked, exp = entry
    if saved_actor != actor_id:
        return None
    _ONE_TIME_PW_RESETS.pop(nonce, None)
    if exp <= time.monotonic():
        return None
    return {"login": login, "password": temp_pw, "sessions_revoked": revoked}


def _extract_users_tab(request: Request, explicit_tab: str = "", default: str = "") -> str:
    """Extract active /admin/users tab from explicit form field or Referer query string."""
    allowed = {"search", "staff", "import", "invites"}
    t = (explicit_tab or "").strip().lower()
    if t in allowed:
        return t
    ref = str(request.headers.get("referer") or "")
    if ref:
        from urllib.parse import parse_qs, urlparse
        qs = parse_qs(urlparse(ref).query)
        rt = str((qs.get("tab") or [""])[0]).strip().lower()
        if rt in allowed:
            return rt
    return default if default in allowed else ""


def _admin_users_url(request: Request, explicit_tab: str = "", default: str = "") -> str:
    t = _extract_users_tab(request, explicit_tab, default)
    return f"/admin/users?tab={t}" if t else "/admin/users"


def build_ui_router(
    store: CoreStore,
    log_port: LogPortEmitter,
    cookie_secure: bool = True,
    cookie_domain: str | None = None,
    pii_cipher: Any = None,
    file_vault: FileVaultDriver | None = None,
) -> APIRouter:
    """Create Core SSR/HTMX portal router and mount Camp, Works, and Rating module routers."""
    router = APIRouter(include_in_schema=False)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    vault = file_vault or _build_default_file_vault()
    deps = UiPortalDeps(
        store=store,
        log_port=log_port,
        templates=templates,
        vault=vault,
        cookie_secure=cookie_secure,
        cookie_domain=cookie_domain,
        pii_cipher=pii_cipher,
    )
    rejected_batches: dict[str, bytes] = {}
    credentials_batches: dict[str, bytes] = {}
    auth_rate_buckets: dict[str, list[float]] = defaultdict(list)

    def _check_auth_rate_limit(request: Request, action: str) -> bool:
        """Sliding-window rate limiter (default 20 req / 60s per client IP) for /login and /register."""
        if os.environ.get("RATE_LIMIT_ENABLED", "true").lower() not in {"1", "true", "yes"}:
            return True
        max_attempts = max(5, int(os.environ.get("RATE_LIMIT_MAX_ATTEMPTS", "20")))
        client_ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")).split(",")[0].strip()
        if client_ip in {"testclient", ""}:
            return True
        key = f"{action}:{client_ip}"
        now = time.monotonic()
        bucket = [ts for ts in auth_rate_buckets[key] if now - ts < 60.0]
        if len(bucket) >= max_attempts:
            auth_rate_buckets[key] = bucket
            return False
        bucket.append(now)
        auth_rate_buckets[key] = bucket
        return True

    current_human_optional = deps.current_human_optional
    require_ui_human = deps.require_ui_human
    _render = deps.render
    _can_manage_event = deps.can_manage_event
    _ctx = deps.ctx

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
        if not _check_auth_rate_limit(request, "login"):
            log_port.emit(f"login:{login}", "auth.login_ui", "core.users", "DENY", {"reason": "rate_limited"})
            return _render(
                "login.html",
                await _ctx(request, None, active_nav="login", error="Слишком много попыток входа. Подождите минуту и попробуйте снова."),
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            )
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
    async def logout(request: Request) -> RedirectResponse:
        """Revoke server-side session in CoreStore, clear cookie, and redirect to /login."""
        raw_sid = request.cookies.get("olympiad_session")
        if raw_sid:
            try:
                sid = UUID(raw_sid)
                await store.revoke_session(sid)
                log_port.emit(f"session:{sid}", "auth.logout_ui", "core.sessions", "ALLOW")
            except Exception:
                pass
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
        if not _check_auth_rate_limit(request, "register"):
            log_port.emit(f"login:{login}", "auth.register", "core.users", "DENY", {"reason": "rate_limited"})
            return _render(
                "register.html",
                await _ctx(request, None, active_nav="register", invite_code=invite_code.strip(), error="Слишком много попыток регистрации. Подождите минуту.", success=None),
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            )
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
        err: str = "",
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
        _site_me = await store.get_site_settings()
        _ns_me = _site_me.get("notifier_settings") if isinstance(_site_me.get("notifier_settings"), dict) else {}
        notifier_public = {
            "tg_enabled": bool(_ns_me.get("tg_enabled")) and bool(_ns_me.get("tg_bot_username")) and bool(_ns_me.get("tg_bot_token_enc")),
            "tg_bot_username": str(_ns_me.get("tg_bot_username") or "").strip().lstrip("@"),
            "vk_enabled": bool(_ns_me.get("vk_enabled")) and bool(_ns_me.get("vk_group_id")) and bool(_ns_me.get("vk_group_token_enc")),
            "vk_group_id": str(_ns_me.get("vk_group_id") or "").strip(),
        }
        return _render(
            "me.html",
            await _ctx(
                request,
                human,
                active_nav="me",
                profile=profile,
                my_pii=my_pii,
                msg=msg,
                err=err,
                my_events=my_events,
                my_announcements=my_announcements,
                field_descriptions=field_descriptions,
                notifier_public=notifier_public,
                tg_bound=bool(my_pii.get("telegram_chat_id")),
                vk_bound=bool(my_pii.get("vk_user_id")),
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
        updates = {
            "full_name": full_name.strip(),
            "birth_date": birth_date.strip(),
            "school": school.strip(),
            "phone": phone.strip(),
            "email": email.strip(),
            "telegram": telegram.strip(),
            "parent_name": parent_name.strip(),
            "parent_phone": parent_phone.strip(),
        }
        val_errors = validate_profile_fields(updates, grade_raw=grade)
        if val_errors:
            return RedirectResponse(
                f"/me?err={quote_plus('; '.join(val_errors))}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        grade_int = int(grade.strip()) if grade.strip().isdigit() else None
        updates["_updated_at"] = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M")
        await store.update_student_pii_card(
            human.subject_gid, updates=updates, grade=grade_int, region=region.strip() or None, pii_cipher=pii_cipher
        )
        log_port.emit(f"user:{human.user_id}", "profile.self_edit", str(human.subject_gid), "ALLOW")
        return RedirectResponse("/me?msg=Личные+данные+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/me/password")
    async def me_change_password(
        request: Request,
        current_password: str = Form(...),
        new_password: str = Form(...),
        confirm_password: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Allow any authenticated user to change their own password and revoke all other active sessions."""
        if len(new_password) < 8:
            return _flash_redirect("/me", "Новый пароль должен содержать не менее 8 символов", param="err")
        if len(new_password) > 256:
            return _flash_redirect("/me", "Пароль слишком длинный", param="err")
        if new_password != confirm_password:
            return _flash_redirect("/me", "Новый пароль и подтверждение не совпадают", param="err")
        if new_password == current_password:
            return _flash_redirect("/me", "Новый пароль должен отличаться от текущего", param="err")
        cur_sid: UUID | None = None
        raw_sid = request.cookies.get("olympiad_session")
        if raw_sid:
            try:
                cur_sid = UUID(raw_sid)
            except ValueError:
                cur_sid = None
        ok, revoked = await store.change_own_password(
            human.user_id,
            current_password,
            new_password,
            keep_session_id=cur_sid,
        )
        if not ok:
            log_port.emit(
                f"user:{human.user_id}",
                "users.password_change",
                str(human.user_id),
                "DENY",
                {"reason": "invalid_current_password"},
            )
            return _flash_redirect("/me", "Текущий пароль указан неверно", param="err")
        log_port.emit(
            f"user:{human.user_id}",
            "users.password_change",
            str(human.user_id),
            "ALLOW",
            {"sessions_revoked": revoked},
        )
        suffix = f" (других активных сессий завершено: {revoked})" if revoked else ""
        return _flash_redirect("/me", f"Пароль успешно изменён{suffix}")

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

    @router.post("/me/messenger/bind-token", response_class=HTMLResponse)
    async def me_create_messenger_bind_token(
        channel: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """Issue a short-lived (15 min) one-time bind token for Telegram or VK bot linking."""
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No subject profile")
        ch = channel.strip().upper()
        if ch not in {"TG", "VK"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported channel")
        site = await store.get_site_settings()
        ns = site.get("notifier_settings") if isinstance(site.get("notifier_settings"), dict) else {}
        tok_map = dict(site.get("messenger_bind_tokens") or {})
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        # Prune expired tokens
        tok_map = {k: v for k, v in tok_map.items() if str(v.get("expires_at") or "") >= now_iso}
        if ch == "TG":
            code = secrets.token_urlsafe(12)
        else:
            alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
            code = "".join(secrets.choice(alphabet) for _ in range(6))
        tok_map[code] = {
            "gid": str(human.subject_gid),
            "channel": ch,
            "expires_at": (now + timedelta(minutes=15)).isoformat(),
        }
        await store.update_site_settings({"messenger_bind_tokens": tok_map})
        log_port.emit(f"user:{human.user_id}", "me.messenger_bind_token", ch, "ALLOW")
        if ch == "TG":
            bot_user = html_escape(str(ns.get("tg_bot_username") or "").strip().lstrip("@"))
            link = f"https://t.me/{bot_user}?start={code}"
            return HTMLResponse(
                f'<div style="padding:10px 12px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;font-size:13px;">'
                f'<div>Нажмите на ссылку и нажмите <b>Start</b> в Telegram (действует 15 мин):</div>'
                f'<div style="margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">'
                f'<a class="btn btn--sm btn--primary" href="{link}" target="_blank" rel="noopener">Открыть @{bot_user} в Telegram ↗</a>'
                f'<span class="muted" style="font-size:12px;">или отправьте боту: <code>/start {code}</code></span>'
                f'</div></div>'
            )
        gid_vk = html_escape(str(ns.get("vk_group_id") or "").strip())
        vk_link = f"https://vk.me/club{gid_vk}" if gid_vk.isdigit() else f"https://vk.me/{gid_vk}"
        return HTMLResponse(
            f'<div style="padding:10px 12px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;font-size:13px;">'
            f'<div>Откройте сообщения сообщества ВКонтакте и отправьте команду (действует 15 мин):</div>'
            f'<div style="margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">'
            f'<a class="btn btn--sm btn--primary" href="{vk_link}" target="_blank" rel="noopener">Написать в группу ВК ↗</a>'
            f'<code style="padding:4px 8px;background:#fff;border:1px solid #cbd5e1;border-radius:6px;font-size:13px;">ПРИВЯЗАТЬ {code}</code>'
            f'</div></div>'
        )

    @router.post("/me/messenger/unbind")
    async def me_unbind_messenger(
        channel: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Clear bound Telegram chat_id or VK user_id from the student's PII card."""
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No subject profile")
        ch = channel.strip().upper()
        if ch == "TG":
            await store.update_student_pii_card(human.subject_gid, {"telegram_chat_id": ""}, pii_cipher=pii_cipher)
            return RedirectResponse("/me?msg=Telegram+%D0%BE%D1%82%D0%B2%D1%8F%D0%B7%D0%B0%D0%BD", status_code=status.HTTP_303_SEE_OTHER)
        if ch == "VK":
            await store.update_student_pii_card(human.subject_gid, {"vk_user_id": ""}, pii_cipher=pii_cipher)
            return RedirectResponse("/me?msg=%D0%92%D0%9A%D0%BE%D0%BD%D1%82%D0%B0%D0%BA%D1%82%D0%B5+%D0%BE%D1%82%D0%B2%D1%8F%D0%B7%D0%B0%D0%BD", status_code=status.HTTP_303_SEE_OTHER)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported channel")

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
        mod_order: list[str] = ["camp", "works", "rating"]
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
        """Render Site Settings & External Layer-3 Services console (SYSTEM_ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        _site_s = await store.get_site_settings()
        modules = await store.list_modules()
        for _m in modules:
            _m["ui_name"] = _module_display_name(str(_m["module_id"]), str(_m.get("display_name") or ""), site=_site_s)
        catalog = await store.list_field_catalog()
        raw_ns = _site_s.get("notifier_settings") if isinstance(_site_s.get("notifier_settings"), dict) else {}
        notifier_view = {
            "dry_run": bool(raw_ns.get("dry_run", True)),
            "channel_priority": ",".join(raw_ns.get("channel_priority") or ["TG", "VK", "EMAIL"]),
            "portal_base_url": str(raw_ns.get("portal_base_url") or ""),
            "tg_enabled": bool(raw_ns.get("tg_enabled", True)),
            "tg_bot_username": str(raw_ns.get("tg_bot_username") or ""),
            "tg_has_token": bool(raw_ns.get("tg_bot_token_enc")),
            "tg_token_hint": str(raw_ns.get("tg_bot_token_hint") or ""),
            "smtp_enabled": bool(raw_ns.get("smtp_enabled", True)),
            "smtp_host": str(raw_ns.get("smtp_host") or "smtp.yandex.ru"),
            "smtp_port": int(raw_ns.get("smtp_port") or 465),
            "smtp_user": str(raw_ns.get("smtp_user") or ""),
            "smtp_from": str(raw_ns.get("smtp_from") or ""),
            "smtp_has_password": bool(raw_ns.get("smtp_password_enc")),
            "smtp_password_hint": str(raw_ns.get("smtp_password_hint") or ""),
            "vk_enabled": bool(raw_ns.get("vk_enabled", False)),
            "vk_group_id": str(raw_ns.get("vk_group_id") or ""),
            "vk_has_token": bool(raw_ns.get("vk_group_token_enc")),
            "vk_token_hint": str(raw_ns.get("vk_group_token_hint") or ""),
        }
        ticket_stats = await store.get_delivery_ticket_stats()
        recent_tickets = await store.list_delivery_tickets(limit=20)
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
                notifier_view=notifier_view,
                ticket_stats=ticket_stats,
                recent_tickets=recent_tickets,
                site_timezones=SITE_TIMEZONES,
                site_tz=get_site_timezone_name(_site_s),
                server_local_now=get_site_now(_site_s).strftime("%d.%m.%Y %H:%M:%S %Z"),
                server_utc_now=datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC"),
                meal_cutoffs=get_meal_cutoffs(_site_s),
                default_camp_form=_normalize_camp_form_config(
                    _site_s.get("default_camp_form") if isinstance(_site_s.get("default_camp_form"), dict) else None
                ),
                profile_linked_fields=PROFILE_LINKED_FIELDS,
                reusable_doc_keys=REUSABLE_DOC_KEYS,
            ),
        )

    @router.post("/admin/settings/modules/rename")
    async def admin_rename_module(
        module_id: str = Form(...),
        display_name: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Rename the UI display label of a registered module in site_settings (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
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
        """Register all built-in module manifests from src/modules/*/manifest.yaml (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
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
        """Validate and register a custom module manifest.yaml from Settings (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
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
        site_timezone: str = Form(default="Europe/Moscow"),
        cutoff_breakfast: str = Form(default="09:00"),
        cutoff_lunch: str = Form(default="14:00"),
        cutoff_dinner: str = Form(default="19:00"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Persist core portal settings including server timezone and meal cutoffs (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        if registration_mode not in {"closed", "invite_only", "open"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid registration_mode")
        from zoneinfo import ZoneInfo
        tz_clean = site_timezone.strip() or "Europe/Moscow"
        try:
            ZoneInfo(tz_clean)
        except Exception:
            tz_clean = "Europe/Moscow"
        cutoffs = get_meal_cutoffs({
            "meal_cutoffs": {
                "breakfast": cutoff_breakfast.strip(),
                "lunch": cutoff_lunch.strip(),
                "dinner": cutoff_dinner.strip(),
            }
        })
        await store.update_site_settings(
            {
                "site_title": site_title.strip() or "Олимпиадная система",
                "site_subtitle": site_subtitle.strip(),
                "support_contact": support_contact.strip(),
                "registration_mode": registration_mode,
                "announcement_banner": announcement_banner.strip(),
                "site_timezone": tz_clean,
                "meal_cutoffs": cutoffs,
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

    @router.post("/admin/settings/default-camp-form")
    async def admin_settings_default_camp_form(
        action: str = Form(...),
        key: str = Form(default=""),
        label: str = Form(default=""),
        q_type: str = Form(default="text"),
        options_raw: str = Form(default=""),
        required: str = Form(default=""),
        profile_key: str = Form(default=""),
        storage_class: str = Form(default="pii_vault"),
        ttl_days: int = Form(default=90),
        require_original: str = Form(default=""),
        reusable_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Manage global default camp questionnaire & required document slots (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        site_s = await store.get_site_settings()
        cur = _normalize_camp_form_config(
            site_s.get("default_camp_form") if isinstance(site_s.get("default_camp_form"), dict) else None
        )
        act = action.strip()
        if act == "reset":
            cur = _normalize_camp_form_config(None)
            msg_txt = "Дефолтная анкета сброшена к стандартной"
        elif act == "add_question":
            pk_clean = profile_key.strip()
            pk_spec = next((f for f in PROFILE_LINKED_FIELDS if f["profile_key"] == pk_clean), None) if pk_clean else None
            lbl = label.strip() or (pk_spec["label"] if pk_spec else "")
            if not lbl:
                return _flash_redirect("/admin/settings?tab=camp_form", "Укажите название вопроса", param="error")
            qk = _slugify_metric(key.strip() or (f"pf_{pk_spec['profile_key']}" if pk_spec else lbl), default="q_field")
            qs = [q for q in cur["questions"] if q.get("key") != qk]
            q_entry: dict[str, Any] = {
                "key": qk,
                "label": lbl,
                "type": "text" if pk_spec else (q_type if q_type in {"text", "select", "email", "phone", "date", "number"} else "text"),
                "required": bool(required),
            }
            if q_entry["type"] == "select":
                opts = [o.strip() for o in options_raw.split(",") if o.strip()]
                q_entry["options"] = opts or ["Да", "Нет"]
            if pk_spec:
                q_entry["profile_key"] = pk_spec["profile_key"]
            qs.append(q_entry)
            cur["questions"] = qs
            msg_txt = f"Вопрос «{lbl}» добавлен в дефолтную анкету"
        elif act == "delete_question":
            cur["questions"] = [q for q in cur["questions"] if q.get("key") != key.strip()]
            msg_txt = "Вопрос удалён из дефолтной анкеты"
        elif act == "add_document":
            lbl = label.strip()
            if not lbl:
                return _flash_redirect("/admin/settings?tab=camp_form", "Укажите название документа", param="error")
            dk = _slugify_metric(key.strip() or lbl, default="doc_slot")
            sc = storage_class if storage_class in {"pii_vault", "event_ttl"} else "pii_vault"
            ttl = max(1, min(3650, int(ttl_days or 90))) if sc == "event_ttl" else 0
            rk = _normalize_reusable_doc_key(reusable_key)
            ds = [d for d in cur["documents"] if d.get("key") != dk]
            ds.append({
                "key": dk,
                "label": lbl,
                "required": bool(required),
                "require_original": bool(require_original),
                "storage_class": sc,
                "ttl_days": ttl,
                "reusable_key": rk,
            })
            cur["documents"] = ds
            msg_txt = f"Документ «{lbl}» добавлен в дефолтный комплект"
        elif act == "delete_document":
            cur["documents"] = [d for d in cur["documents"] if d.get("key") != key.strip()]
            msg_txt = "Документ удалён из дефолтного комплекта"
        else:
            return _flash_redirect("/admin/settings?tab=camp_form", "Неизвестное действие", param="error")
        await store.update_site_settings({"default_camp_form": cur})
        log_port.emit(f"user:{human.user_id}", "settings.default_camp_form", act, "ALLOW")
        return _flash_redirect("/admin/settings?tab=camp_form", msg_txt)

    @router.post("/admin/settings/notifier")
    async def admin_settings_notifier_save(
        dry_run: str = Form(default=""),
        channel_priority: str = Form(default="TG,VK,EMAIL"),
        portal_base_url: str = Form(default=""),
        tg_enabled: str = Form(default=""),
        tg_bot_username: str = Form(default=""),
        tg_bot_token: str = Form(default=""),
        clear_tg_token: str = Form(default=""),
        smtp_enabled: str = Form(default=""),
        smtp_host: str = Form(default="smtp.yandex.ru"),
        smtp_port: str = Form(default="465"),
        smtp_user: str = Form(default=""),
        smtp_from: str = Form(default=""),
        smtp_password: str = Form(default=""),
        clear_smtp_password: str = Form(default=""),
        vk_enabled: str = Form(default=""),
        vk_group_id: str = Form(default=""),
        vk_group_token: str = Form(default=""),
        clear_vk_token: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save notifier channels with AEAD AES-256-GCM encryption for all tokens and passwords (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        site = await store.get_site_settings()
        cur = dict(site.get("notifier_settings") or {})

        prio_list = [c.strip().upper() for c in channel_priority.split(",") if c.strip().upper() in {"TG", "VK", "EMAIL", "MAX"}]
        if not prio_list:
            prio_list = ["TG", "VK", "EMAIL"]
        try:
            port_int = max(1, min(65535, int(smtp_port.strip() or "465")))
        except ValueError:
            port_int = 465

        updated = dict(cur)
        updated.update({
            "dry_run": bool(dry_run),
            "channel_priority": prio_list,
            "portal_base_url": portal_base_url.strip().rstrip("/"),
            "tg_enabled": bool(tg_enabled),
            "tg_bot_username": tg_bot_username.strip().lstrip("@"),
            "smtp_enabled": bool(smtp_enabled),
            "smtp_host": smtp_host.strip() or "smtp.yandex.ru",
            "smtp_port": port_int,
            "smtp_user": smtp_user.strip(),
            "smtp_from": smtp_from.strip() or smtp_user.strip(),
            "vk_enabled": bool(vk_enabled),
            "vk_group_id": vk_group_id.strip().lstrip("-"),
        })

        # Encrypt secrets with AES-256-GCM (never store plaintext, preserve existing when field left empty)
        if clear_tg_token:
            updated["tg_bot_token_enc"] = ""
            updated["tg_bot_token_hint"] = ""
        elif tg_bot_token.strip():
            updated["tg_bot_token_enc"] = pii_cipher.encrypt_secret(tg_bot_token.strip(), "notifier:telegram_bot_token")
            updated["tg_bot_token_hint"] = mask_secret_hint(tg_bot_token.strip())

        if clear_smtp_password:
            updated["smtp_password_enc"] = ""
            updated["smtp_password_hint"] = ""
        elif smtp_password.strip():
            updated["smtp_password_enc"] = pii_cipher.encrypt_secret(smtp_password.strip(), "notifier:smtp_password")
            updated["smtp_password_hint"] = mask_secret_hint(smtp_password.strip())

        if clear_vk_token:
            updated["vk_group_token_enc"] = ""
            updated["vk_group_token_hint"] = ""
        elif vk_group_token.strip():
            updated["vk_group_token_enc"] = pii_cipher.encrypt_secret(vk_group_token.strip(), "notifier:vk_group_token")
            updated["vk_group_token_hint"] = mask_secret_hint(vk_group_token.strip())

        await store.update_site_settings({"notifier_settings": updated})
        log_port.emit(
            f"user:{human.user_id}",
            "settings.notifier_update",
            "notifier",
            "ALLOW",
            {"tg": updated["tg_enabled"], "smtp": updated["smtp_enabled"], "vk": updated["vk_enabled"], "dry_run": updated["dry_run"]},
        )
        return RedirectResponse(
            "/admin/settings?tab=notifier&msg=%D0%9D%D0%B0%D1%81%D1%82%D1%80%D0%BE%D0%B9%D0%BA%D0%B8+%D1%80%D0%B0%D1%81%D1%81%D1%8B%D0%BB%D0%B0%D1%82%D0%BE%D1%80%D0%B0+%D1%81%D0%BE%D1%85%D1%80%D0%B0%D0%BD%D0%B5%D0%BD%D1%8B+(%D0%BA%D0%BB%D1%8E%D1%87%D0%B8+%D0%B7%D0%B0%D1%88%D0%B8%D1%84%D1%80%D0%BE%D0%B2%D0%B0%D0%BD%D1%8B)",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @router.post("/admin/settings/notifier/test")
    async def admin_settings_notifier_test(
        channel: str = Form(...),
        target: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Send a test notification through the selected configured channel (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        ch = channel.strip().upper()
        addr = target.strip()
        if ch not in {"EMAIL", "TG", "VK"} or not addr:
            return RedirectResponse(
                f"/admin/settings?tab=notifier&error={quote_plus('Укажите канал и адрес получателя для теста')}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        site = await store.get_site_settings()
        cfg = NotifierConfig.from_db_settings(site.get("notifier_settings"), pii_cipher, fallback_env=True)
        driver, transports = build_notifier_from_config(cfg)
        if ch not in transports:
            return RedirectResponse(
                f"/admin/settings?tab=notifier&error={quote_plus(f'Канал {ch} не включён или не задан ключ/пароль')}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        outcome = await driver.dispatch_ticket(
            contact_map={ch: addr},
            channel_priority=[ch],
            template_id="test_message",
            flat_vars={"site_title": site.get("site_title", "CMSAstro"), "channel": ch},
            attempt=1,
        )
        if outcome.status == "SENT":
            mode = " (тестовый режим Dry-Run)" if cfg.dry_run else ""
            return RedirectResponse(
                f"/admin/settings?tab=notifier&msg={quote_plus(f'Тестовое сообщение отправлено через {ch}{mode}')}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        return RedirectResponse(
            f"/admin/settings?tab=notifier&error={quote_plus(f'Ошибка отправки через {ch}: {outcome.error}')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @router.post("/admin/settings/apps/add")
    async def admin_add_external_app(
        app_id: str = Form(...),
        title: str = Form(...),
        url: str = Form(...),
        required_roles: str = Form(default=""),
        open_in_new_tab: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add or update an external Layer-3 service link in the portal navbar (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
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
        """Remove an external service link from the portal navbar (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        site = await store.get_site_settings()
        apps = [a for a in (site.get("nav_apps") or []) if a.get("app_id") != app_id]
        await store.update_site_settings({"nav_apps": apps})
        log_port.emit(f"user:{human.user_id}", "settings.nav_app_delete", app_id, "ALLOW")
        return RedirectResponse("/admin/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/admin/users", response_class=HTMLResponse)
    async def admin_users_page(
        request: Request,
        msg: str = "",
        err: str = "",
        reset_ref: str = "",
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
                known_roles=(KNOWN_GLOBAL_ROLES if _is_sysadmin(human) else [r for r in KNOWN_GLOBAL_ROLES if r != 'SYSTEM_ADMIN']),
                q=q.strip(),
                role_filter=role_filter.strip().upper(),
                status_filter=status_filter.strip().upper(),
                school_filter=school_filter.strip(),
                grade_filter=grade_filter.strip(),
                region_filter=region_filter.strip(),
                msg=msg,
                err=err,
                reset_password_once=_pop_one_time_pw_reset(reset_ref.strip(), human.user_id) if reset_ref.strip() else None,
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
                known_roles=(KNOWN_GLOBAL_ROLES if _is_sysadmin(human) else [r for r in KNOWN_GLOBAL_ROLES if r != 'SYSTEM_ADMIN']),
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
        clean_preset_role = (preset_global_role.strip() or "STUDENT").upper()
        if clean_preset_role == "SYSTEM_ADMIN" and not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only SYSTEM_ADMIN can create SYSTEM_ADMIN invites")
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
        return _flash_redirect("/admin/users?tab=invites", "Инвайт создан")

    @router.post("/admin/invites/{code}/revoke")
    async def admin_revoke_invite(code: str, human: HumanPrincipal = Depends(require_ui_human)) -> RedirectResponse:
        """Revoke an active invite code immediately."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.revoke_invite(code)
        log_port.emit(f"user:{human.user_id}", "invites.revoke", code, "ALLOW")
        return _flash_redirect("/admin/users?tab=invites", "Инвайт отозван")

    @router.post("/admin/users/{user_id}/status")
    async def admin_set_user_status(
        request: Request,
        user_id: UUID,
        status_val: str = Form(...),
        tab: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Approve (ACTIVE) or block (BLOCKED) a user account."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if status_val not in {"ACTIVE", "PENDING", "BLOCKED"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status")
        if user_id == human.user_id and status_val != "ACTIVE":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot block yourself")
        if not _is_sysadmin(human):
            target_u = next((u for u in await store.list_users_admin() if u["user_id"] == user_id), None)
            if target_u and ("SYSTEM_ADMIN" in (target_u.get("global_roles") or []) or target_u.get("role") == "ADMIN"):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only SYSTEM_ADMIN can modify SYSTEM_ADMIN status")
        await store.set_user_status(user_id, status_val)
        log_port.emit(f"user:{human.user_id}", "users.status", str(user_id), "ALLOW", {"status": status_val})
        return _flash_redirect(_admin_users_url(request, tab), "Статус обновлён")

    @router.post("/admin/users/{user_id}/role")
    async def admin_update_user_role(
        request: Request,
        user_id: UUID,
        role_code: str = Form(...),
        action: str = Form(default="add"),
        tab: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add or remove a global role for a user."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        clean_role = role_code.strip().upper()
        if clean_role == "SYSTEM_ADMIN" and not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only SYSTEM_ADMIN can grant or revoke SYSTEM_ADMIN")
        if action == "remove" and user_id == human.user_id and clean_role == "SYSTEM_ADMIN":
            return _flash_redirect(_admin_users_url(request, tab), "Нельзя снять с себя роль SYSTEM_ADMIN")
        await store.set_user_global_role(user_id, clean_role, action)
        log_port.emit(
            f"user:{human.user_id}",
            "users.role",
            str(user_id),
            "ALLOW",
            {"role_code": role_code, "action": action},
        )
        return _flash_redirect(_admin_users_url(request, tab), "Роли обновлены")

    @router.post("/admin/users/{user_id}/delete")
    async def admin_delete_user(
        request: Request,
        user_id: UUID,
        tab: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Delete a clean user account with zero facts/files (otherwise instruct to BLOCK)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if user_id == human.user_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot delete yourself")
        if not _is_sysadmin(human):
            target_u = next((u for u in await store.list_users_admin() if u["user_id"] == user_id), None)
            if target_u and ("SYSTEM_ADMIN" in (target_u.get("global_roles") or []) or target_u.get("role") == "ADMIN"):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only SYSTEM_ADMIN can delete SYSTEM_ADMIN")
        ok, info = await store.delete_user_if_clean(user_id)
        log_port.emit(f"user:{human.user_id}", "users.delete", str(user_id), "ALLOW" if ok else "DENY")
        return _flash_redirect(_admin_users_url(request, tab), info)

    @router.post("/admin/users/{user_id}/reset-password")
    async def admin_reset_user_password(
        request: Request,
        user_id: UUID,
        tab: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Generate a one-time temporary password for a user, revoke all their active sessions, and audit-log it."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if user_id == human.user_id:
            return _flash_redirect(
                "/admin/users",
                "Собственный пароль можно сменить в личном кабинете (/me)",
                param="err",
            )
        target_u = next((u for u in await store.list_users_admin() if u["user_id"] == user_id), None)
        if not target_u:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        if not _is_sysadmin(human) and (
            "SYSTEM_ADMIN" in (target_u.get("global_roles") or []) or target_u.get("role") == "ADMIN"
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only SYSTEM_ADMIN can reset SYSTEM_ADMIN password",
            )
        temp_password = secrets.token_urlsafe(10)
        target_login, revoked = await store.admin_reset_user_password(user_id, temp_password)
        if target_login is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        log_port.emit(
            f"user:{human.user_id}",
            "users.password_reset",
            str(user_id),
            "ALLOW",
            {"target_login": target_login, "sessions_revoked": revoked},
        )
        nonce = _store_one_time_pw_reset(human.user_id, target_login, temp_password, revoked)
        base_u = _admin_users_url(request, tab)
        sep = "&" if "?" in base_u else "?"
        return RedirectResponse(f"{base_u}{sep}reset_ref={nonce}", status_code=status.HTTP_303_SEE_OTHER)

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
        if fixed_uuid and hits:
            existing_apps = await store.list_camp_applications(fixed_uuid, pii_cipher=None)
            existing_gids: set[UUID] = set()
            for a in existing_apps:
                agid = a.get("gid") or await store.resolve_local_id_to_gid(fixed_uuid, a["local_id"])
                if agid:
                    existing_gids.add(agid)
            for h in hits:
                h_gid = await store.resolve_pick_uid(human.session_id, h["pick_uid"])
                h["already_in_camp"] = bool(h_gid and h_gid in existing_gids)
        else:
            for h in hits:
                h["already_in_camp"] = False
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
            ev_mod = (ev_obj or {}).get("module_id", "works")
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
            await _ctx(request, human, active_nav="help", role_tab=rt),
        )

    @router.get("/help/sysadmin", response_class=HTMLResponse)
    async def help_sysadmin_page(
        request: Request,
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Hidden technical security & sysadmin documentation (SYSTEM_ADMIN only)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        return _render(
            "help_sysadmin.html",
            await _ctx(request, human, active_nav="help"),
        )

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
        """Advance active student grades (+1) and graduate 11th graders (SYSTEM_ADMIN only)."""
        if not _is_sysadmin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        if confirm_text.strip().upper() != "PROMOTE":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Type PROMOTE to confirm")
        res = await store.promote_academic_year()
        log_port.emit(f"user:{human.user_id}", "subjects.promote_year", "core.subjects", "ALLOW", res)
        return RedirectResponse(
            f"/admin/settings?saved=1&promoted={res['promoted']}&graduated={res['graduated']}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    def _can_view_full_dossier(human: HumanPrincipal) -> bool:
        return (
            "FULL_DOSSIER_ACCESS" in human.global_roles
            or _is_sysadmin(human)
        )

    async def _can_view_brief_dossier(human: HumanPrincipal, gid: UUID) -> bool:
        if _is_admin(human) or _can_view_full_dossier(human):
            return True
        if human.global_roles & {"DOSSIER_VIEWER", "EVENT_ORGANIZER", "JURY_CHAIR"}:
            return True
        return await store.user_has_event_access_to_subject(human.user_id, gid)

    @router.get("/admin/students/gid/{gid}", response_class=HTMLResponse)
    async def admin_student_dossier_page(
        request: Request,
        gid: UUID,
        tab: str = "profile",
        back: str = "",
        msg: str = "",
        warn: str = "",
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
        camp_questionnaires: list[dict[str, Any]] = []
        for ev_item in dossier.get("events_history", []):
            ev_id_raw = ev_item.get("event_id")
            if not ev_id_raw:
                continue
            try:
                ev_uuid = UUID(str(ev_id_raw))
                app_rec = await store.get_my_camp_application(ev_uuid, gid)
            except Exception:
                app_rec = None
            if not app_rec:
                continue
            ans_dict = app_rec.get("questionnaire") or app_rec.get("answers") or {}
            if not isinstance(ans_dict, dict) or not any(str(v or "").strip() for v in ans_dict.values()):
                continue
            fcfg = app_rec.get("form_config") or {}
            q_labels = {
                str(q.get("key") or ""): str(q.get("label") or q.get("key") or "")
                for q in (fcfg.get("questions") or [])
                if isinstance(q, dict)
            }
            pairs = [
                {"key": k, "label": q_labels.get(k, k), "value": str(v)}
                for k, v in ans_dict.items()
                if str(v or "").strip()
            ]
            if pairs:
                camp_questionnaires.append(
                    {
                        "event_id": str(ev_id_raw),
                        "event_title": str(ev_item.get("title") or app_rec.get("event_title") or "Сборы"),
                        "status": str(app_rec.get("status") or ""),
                        "answers": pairs,
                    }
                )
        log_port.emit(f"user:{human.user_id}", "dossier.brief_view", str(gid), "ALLOW")
        return _render(
            "admin_student_dossier.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                dossier=dossier,
                camp_questionnaires=camp_questionnaires,
                active_tab=tab if tab in {"profile", "achievements"} else "profile",
                can_full_dossier=_can_view_full_dossier(human),
                back_url=(back if (back.startswith("/") and not back.startswith("//")) else ("/admin" if _is_admin(human) else "/staff/events")),
                msg=msg,
                warn=warn,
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
        val_warnings = validate_profile_fields(updates, grade_raw=grade)
        ok = await store.update_student_pii_card(
            gid, updates=updates, grade=grade_int, region=region.strip() or None, pii_cipher=pii_cipher
        )
        if not ok:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        log_port.emit(
            f"user:{human.user_id}",
            "dossier.edit",
            str(gid),
            "ALLOW",
            {"format_warnings": val_warnings} if val_warnings else {},
        )
        qs = urlencode({"msg": "Карточка обновлена", **({"warn": "; ".join(val_warnings)} if val_warnings else {})})
        return RedirectResponse(f"/admin/students/gid/{gid}?{qs}", status_code=status.HTTP_303_SEE_OTHER)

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


    # Mount decoupled module UI routers (Modular Monolith)
    router.include_router(build_works_router(deps))
    router.include_router(build_camp_router(deps))
    router.include_router(build_rating_router(deps))

    return router

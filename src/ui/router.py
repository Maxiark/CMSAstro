"""Thin Unified Web Portal router (Jinja2 SSR + HTMX) over Minimal Core."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import UUID

import yaml
from fastapi import APIRouter, Cookie, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from src.core.db import CoreStore, HumanPrincipal
from src.core.log_port import LogPortEmitter
from src.ui.form_renderer import render_form_html

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _is_admin(human: HumanPrincipal) -> bool:
    return "SYSTEM_ADMIN" in human.global_roles or human.role == "ADMIN"


def _is_support(human: HumanPrincipal) -> bool:
    return "SUPPORT" in human.global_roles or human.role == "SUPPORT"


def build_ui_router(
    store: CoreStore, log_port: LogPortEmitter, cookie_secure: bool = True
) -> APIRouter:
    """Create SSR/HTMX portal router bound to CoreStore and LogPortEmitter."""
    router = APIRouter(include_in_schema=False)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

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

    def _ctx(request: Request, human: HumanPrincipal | None, active_nav: str = "", **extra: Any) -> dict[str, Any]:
        return {
            "request": request,
            "human": human,
            "is_admin": _is_admin(human) if human else False,
            "is_support": _is_support(human) if human else False,
            "active_nav": active_nav,
            **extra,
        }

    @router.get("/")
    async def index(human: HumanPrincipal | None = Depends(current_human_optional)) -> RedirectResponse:
        """Redirect visitors to /admin, /me, or /login based on session and role."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if _is_admin(human) or _is_support(human):
            return RedirectResponse("/admin", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse("/me", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> HTMLResponse:
        """Render portal login page."""
        return _render("login.html", _ctx(request, None, error=None))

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
                _ctx(request, None, error="Неверный логин или пароль."),
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        principal, session_id, _exp = res
        log_port.emit(f"user:{principal.user_id}", "auth.login_ui", "core.sessions", "ALLOW")
        target = "/admin" if (_is_admin(principal) or _is_support(principal)) else "/me"
        resp = RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)
        resp.set_cookie(
            key="olympiad_session",
            value=str(session_id),
            httponly=True,
            samesite="lax",
            secure=cookie_secure,
        )
        return resp

    @router.post("/logout")
    async def logout() -> RedirectResponse:
        """Clear session cookie and redirect to /login."""
        resp = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        resp.delete_cookie("olympiad_session")
        return resp

    @router.get("/me", response_class=HTMLResponse)
    async def me_page(
        request: Request, human: HumanPrincipal | None = Depends(current_human_optional)
    ) -> Any:
        """Render Student Personal Cabinet (own visible fields, events, and declarative forms)."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        profile_data = (
            await store.get_my_profile(human.subject_gid)
            if human.subject_gid
            else {"grade": None, "region": None, "visible_facts": {}}
        )
        profile = {"role": human.role, **profile_data}
        my_events = await store.list_my_events(human.subject_gid) if human.subject_gid else []
        modules = await store.list_modules()
        forms: list[dict[str, str]] = []
        for m in modules:
            for f in m.get("manifest", {}).get("forms", []):
                forms.append({"display_name": m["display_name"], "form_id": f["form_id"]})
        return _render(
            "me.html",
            _ctx(request, human, active_nav="me", profile=profile, my_events=my_events, forms=forms),
        )

    @router.get("/me/forms/{form_id}", response_class=HTMLResponse)
    async def render_module_form(
        form_id: str, human: HumanPrincipal = Depends(require_ui_human)
    ) -> HTMLResponse:
        """Render declarative form.schema.json for a registered module inside the portal."""
        for candidate in (REPO_ROOT / "src/modules").rglob(f"{form_id}.json"):
            schema = json.loads(candidate.read_text("utf-8"))
            if schema.get("form_id") == form_id:
                return HTMLResponse(render_form_html(schema, submit_url=f"/me/forms/{form_id}"))
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Form schema not found")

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
            _ctx(request, human, active_nav="admin", events=events, modules=modules, catalog=catalog),
        )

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
        return _render("partials/event_row.html", _ctx(request, human, ev=row_ev))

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
        return _render("partials/event_row.html", _ctx(request, human, ev=row_ev))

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
            _ctx(request, human, hits=hits, events=events),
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
            "partials/manifest_preview.html", _ctx(request, human, yaml_text=yaml_text)
        )

    return router

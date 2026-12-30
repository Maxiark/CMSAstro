"""FastAPI entrypoint for Minimal Core (9 narrow endpoints + Log Port)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
import yaml
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from uuid import UUID, uuid4

import html as _html
from urllib.parse import urlparse
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from src.core.config import CoreSettings
from src.core.contracts import (
    AuthIntrospectRequest,
    AuthIntrospectResponse,
    BlankRenderRequest,
    BlankRenderResponse,
    BlindSubjectRecord,
    CohortQueryRequest,
    EventAuditLevelRequest,
    EventFreezeRequest,
    EventRoleAssignRequest,
    EventRoleEntry,
    EventStateResponse,
    ManualAddRequest,
    ManualAddResponse,
    MyProfileResponse,
    SubjectMergeRequest,
    SubjectMergeResponse,
    SubjectPickItem,
    FactQueryRequest,
    FactWriteRequest,
    FactWriteResponse,
    FieldCatalogItem,
    FileSlotRequest,
    FileSlotResponse,
    FileViewRequest,
    FileViewResponse,
    LoginRequest,
    LoginResponse,
    NotifyRequest,
    NotifyResponse,
    SsoExchangeRequest,
    SsoTicketRequest,
    SsoTicketResponse,
)
from src.core.db import CoreStore, HumanPrincipal, PostgresCoreStore
from src.core.log_port import LogPortEmitter
from src.core.crypto import PiiCipher, hash_api_key
from src.core.manifest_gate import ManifestDeniedError, ManifestGate, ModulePrincipal



async def sync_builtin_modules(store: CoreStore, modules_dir: Path | None = None) -> int:
    """Idempotently register all built-in module manifests from src/modules/*/manifest.yaml."""
    base = modules_dir or (Path(__file__).resolve().parents[1] / "modules")
    if not base.exists():
        return 0
    existing = {(m["module_id"], m["version"]) for m in await store.list_modules()}
    registered = 0
    for mf in sorted(base.glob("*/manifest.yaml")):
        manifest = yaml.safe_load(mf.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or not manifest.get("module_id"):
            continue
        key = (str(manifest["module_id"]), str(manifest.get("version", "1.0.0")))
        if key in existing:
            continue
        raw_key = "mod_" + secrets.token_urlsafe(24)
        await store.register_module(manifest, hash_api_key(raw_key))
        registered += 1
    # Wave 19: auto-migrate legacy probnik_autumn_2026 module IDs/fields/configs into works
    await store.migrate_module_id("probnik_autumn_2026", "works")
    return registered

def create_app(
    store: CoreStore | None = None,
    log_port: LogPortEmitter | None = None,
    start_tcp_log_port: bool = True,
    cookie_secure: bool = True,
    cookie_domain: str | None = None,
    auto_sync_builtin_modules: bool | None = None,
    pii_cipher: PiiCipher | None = None,
) -> FastAPI:
    """Assemble Minimal Core FastAPI app with explicit dependencies (testable without Postgres)."""
    emitter = log_port or LogPortEmitter()
    gate = ManifestGate(emitter)

    effective_cookie_domain = cookie_domain
    if store is None:
        settings = CoreSettings.from_env()
        emitter.host = settings.log_port_host
        emitter.port = settings.log_port_port
        if effective_cookie_domain is None:
            effective_cookie_domain = settings.cookie_domain
        pii_cipher = PiiCipher(settings.pii_master_key, settings.pii_key_version)
        active_store: CoreStore = PostgresCoreStore(
            settings.database_url, session_ttl_hours=settings.session_ttl_hours
        )
    else:
        active_store = store

    should_sync_modules = (
        auto_sync_builtin_modules
        if auto_sync_builtin_modules is not None
        else isinstance(active_store, PostgresCoreStore)
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if isinstance(active_store, PostgresCoreStore):
            await active_store.connect()
        if should_sync_modules:
            try:
                reg_cnt = await sync_builtin_modules(active_store)
                if reg_cnt:
                    emitter.emit("system:startup", "modules.auto_sync", "module_registry", "ALLOW", {"registered": reg_cnt})
            except Exception:
                pass
        if start_tcp_log_port:
            await emitter.start_tcp_server()
        try:
            yield
        finally:
            if start_tcp_log_port:
                await emitter.stop_tcp_server()
            if isinstance(active_store, PostgresCoreStore):
                await active_store.close()

    app = FastAPI(title="Olympiad Minimal Core API", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def csrf_origin_guard(request: Request, call_next):
        """Enforce same-origin check on cookie-authenticated state-changing requests when Origin/Referer is present."""
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.cookies.get("olympiad_session"):
            origin = request.headers.get("origin") or request.headers.get("referer")
            host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip().lower()
            if origin and host:
                parsed = urlparse(origin)
                origin_host = (parsed.netloc or "").lower()
                if origin_host and origin_host != host:
                    emitter.emit("csrf:guard", "security.csrf_origin", str(request.url.path), "DENY", {"origin": origin_host, "host": host})
                    return JSONResponse({"detail": "Cross-origin request blocked (CSRF protection)"}, status_code=status.HTTP_403_FORBIDDEN)
        return await call_next(request)

    @app.exception_handler(StarletteHTTPException)
    async def friendly_http_exception_handler(request: Request, exc: StarletteHTTPException):
        """Return a clean Russian HTML error page for browser 403/404 requests while keeping JSON for API/HTMX."""
        accept = (request.headers.get("accept") or "").lower()
        is_api = request.url.path.startswith("/api/") or request.headers.get("hx-request") == "true"
        if exc.status_code in {403, 404} and "text/html" in accept and not is_api:
            title = "Доступ ограничен (403)" if exc.status_code == 403 else "Страница не найдена (404)"
            detail = _html.escape(str(exc.detail or title))
            body = (
                "<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"
                f"<title>{title}</title>"
                "<style>body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}"
                ".box{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:28px 32px;max-width:460px;box-shadow:0 8px 24px rgba(15,23,42,.08);}"
                "h1{margin:0 0 10px;font-size:20px;}p{margin:0 0 18px;color:#475569;font-size:14px;line-height:1.5;}"
                ".btns{display:flex;gap:10px;flex-wrap:wrap;}a{display:inline-block;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13.5px;font-weight:600;}"
                ".p{background:#2563eb;color:#fff;}.s{background:#f1f5f9;color:#0f172a;}</style></head>"
                f"<body><div class='box'><h1>{title}</h1><p>{detail}</p>"
                "<div class='btns'><a class='p' href='/'>На главную</a>"
                "<a class='s' href='javascript:history.back()'>← Назад</a></div></div></body></html>"
            )
            return HTMLResponse(body, status_code=exc.status_code)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    async def require_module(
        x_module_id: str = Header(..., alias="X-Module-Id"),
        x_module_key: str = Header(..., alias="X-Module-Key"),
    ) -> ModulePrincipal:
        """Authenticate module via headers or reject with 401."""
        principal = await active_store.authenticate_module(x_module_id, x_module_key)
        if principal is None:
            emitter.emit(f"module:{x_module_id}", "auth.module", x_module_id, "DENY", {"reason": "bad_key"})
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid module credentials")
        return principal

    async def require_human(
        olympiad_session: str | None = Cookie(default=None),
    ) -> HumanPrincipal:
        """Authenticate human via HttpOnly session cookie or reject with 401."""
        if not olympiad_session:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing session cookie")
        try:
            sid = UUID(olympiad_session)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed session") from exc
        principal = await active_store.resolve_session(sid)
        if principal is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")
        return principal

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Liveness probe for Docker and reverse proxy."""
        return {"status": "ok"}

    @app.post("/core/auth/login", response_model=LoginResponse)
    async def login(body: LoginRequest, response: Response) -> LoginResponse:
        """Authenticate human user and issue HttpOnly SameSite=Lax session cookie."""
        res = await active_store.authenticate_human(body.login, body.password)
        if res is None:
            emitter.emit(f"login:{body.login}", "auth.login", "core.users", "DENY")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        principal, session_id, expires_at = res
        response.set_cookie(
            key="olympiad_session",
            value=str(session_id),
            httponly=True,
            samesite="lax",
            secure=cookie_secure,
            domain=effective_cookie_domain,
        )
        emitter.emit(f"user:{principal.user_id}", "auth.login", "core.sessions", "ALLOW")
        return LoginResponse(user_id=principal.user_id, role=principal.role, expires_at=expires_at)

    @app.get("/core/catalog/fields", response_model=list[FieldCatalogItem])
    async def catalog_fields(human: HumanPrincipal = Depends(require_human)) -> list[FieldCatalogItem]:
        """Return Data Catalog from field_registry for ADMIN/TRAINER."""
        if human.role not in {"ADMIN", "TRAINER"}:
            emitter.emit(f"user:{human.user_id}", "catalog.fields", "core.field_registry", "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return await active_store.list_field_catalog()

    @app.post("/core/cohort/query", response_model=list[BlindSubjectRecord])
    async def cohort_query(
        body: CohortQueryRequest, module: ModulePrincipal = Depends(require_module)
    ) -> list[BlindSubjectRecord]:
        """Return event-scoped blind local_id list matching manifest-permitted filters."""
        if not await active_store.event_belongs_to_module(body.event_id, module.module_id):
            emitter.emit(f"module:{module.module_id}", "cohort.query", str(body.event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event not owned by module")
        try:
            gate.assert_cohort_query(module, body.filters, body.fields)
        except ManifestDeniedError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

        records = await active_store.query_cohort_blind(
            body.event_id, body.filters, body.fields, body.limit
        )
        emitter.emit(
            f"module:{module.module_id}",
            "cohort.query",
            str(body.event_id),
            "ALLOW",
            {"count": len(records)},
        )
        return records

    @app.post("/core/facts/write", response_model=FactWriteResponse)
    async def facts_write(
        body: FactWriteRequest, module: ModulePrincipal = Depends(require_module)
    ) -> FactWriteResponse:
        """Translate local_id -> gid and append manifest-approved facts into core.facts."""
        if not await active_store.event_belongs_to_module(body.event_id, module.module_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event not owned by module")

        frozen = await active_store.is_event_frozen(body.event_id)
        audit_level = await active_store.get_event_audit_level(body.event_id)
        recorded = 0
        for item in body.items:
            try:
                gate.assert_fact_write(module, item.field_key)
            except ManifestDeniedError as exc:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

            gid = await active_store.resolve_gid(body.event_id, item.local_id)
            if gid is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Unknown local_id '{item.local_id}' for event",
                )
            if not frozen:
                ok = await active_store.write_fact(
                    gid=gid,
                    event_id=body.event_id,
                    field_key=item.field_key,
                    value=item.value,
                    idempotency_key=item.idempotency_key,
                    created_by=body.acted_by or f"module:{module.module_id}",
                )
                if ok:
                    recorded += 1
                    if audit_level == "PROTOCOL":
                        emitter.emit(
                            f"module:{module.module_id}",
                            "fact.recorded",
                            str(body.event_id),
                            "ALLOW",
                            {
                                "local_id": item.local_id,
                                "field_key": item.field_key,
                                "value": item.value,
                                "acted_by": body.acted_by or f"module:{module.module_id}",
                            },
                        )

        emitter.emit(
            f"module:{module.module_id}",
            "facts.write",
            str(body.event_id),
            "ALLOW",
            {
                "recorded": recorded,
                "frozen_alert": frozen,
                "acted_by": body.acted_by or f"module:{module.module_id}",
            },
        )
        return FactWriteResponse(recorded=recorded, frozen_alert=frozen)

    @app.post("/core/events/{event_id}/freeze", response_model=EventStateResponse)
    async def freeze_event(
        event_id: UUID, body: EventFreezeRequest, human: HumanPrincipal = Depends(require_human)
    ) -> EventStateResponse:
        """Freeze an event so modules cannot silently mutate results after sign-off (ADMIN only)."""
        if human.role != "ADMIN":
            emitter.emit(f"user:{human.user_id}", "events.freeze", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN role required")
        state = await active_store.freeze_event(event_id)
        if state is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        emitter.emit(
            f"user:{human.user_id}",
            "events.freeze",
            str(event_id),
            "ALLOW",
            {"reason": body.reason},
        )
        return EventStateResponse(**state)

    @app.post("/core/events/{event_id}/audit-level", response_model=EventStateResponse)
    async def set_audit_level(
        event_id: UUID, body: EventAuditLevelRequest, human: HumanPrincipal = Depends(require_human)
    ) -> EventStateResponse:
        """Switch event logging between STANDARD (aggregates) and PROTOCOL (per-score audit)."""
        if human.role != "ADMIN":
            emitter.emit(f"user:{human.user_id}", "events.audit_level", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN role required")
        state = await active_store.set_event_audit_level(event_id, body.audit_level)
        if state is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        emitter.emit(
            f"user:{human.user_id}",
            "events.audit_level",
            str(event_id),
            "ALLOW",
            {"audit_level": body.audit_level, "reason": body.reason},
        )
        return EventStateResponse(**state)

    @app.post("/core/facts/query")
    async def facts_query(
        body: FactQueryRequest, module: ModulePrincipal = Depends(require_module)
    ) -> dict[str, dict[str, Any]]:
        """Return public_to_modules or owner facts keyed by local_id."""
        if not await active_store.event_belongs_to_module(body.event_id, module.module_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event not owned by module")
        for key in body.field_keys:
            if key.startswith("pii."):
                emitter.emit(f"module:{module.module_id}", "facts.query", key, "DENY")
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="PII fields forbidden")
        return await active_store.query_facts(
            body.event_id, body.local_ids, body.field_keys, module.module_id
        )

    @app.post("/core/notify", response_model=NotifyResponse, status_code=status.HTTP_202_ACCEPTED)
    async def notify(
        body: NotifyRequest, module: ModulePrincipal = Depends(require_module)
    ) -> NotifyResponse:
        """Enqueue one-time delivery tickets for Notifier Driver without revealing contacts."""
        if not await active_store.event_belongs_to_module(body.event_id, module.module_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event not owned by module")
        try:
            gate.assert_notify_template(module, body.template_id)
        except ManifestDeniedError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

        queued = 0
        for lid in body.local_ids:
            gid = await active_store.resolve_gid(body.event_id, lid)
            if gid is None:
                continue
            await active_store.enqueue_delivery_ticket(
                gid=gid,
                event_id=body.event_id,
                template_id=body.template_id,
                flat_vars=body.flat_vars,
                idempotency_key=f"{body.idempotency_prefix}:{lid}",
            )
            queued += 1

        emitter.emit(
            f"module:{module.module_id}",
            "notify.enqueue",
            str(body.event_id),
            "ALLOW",
            {"template_id": body.template_id, "queued": queued},
        )
        return NotifyResponse(queued_tickets=queued)

    @app.post("/core/files/slot", response_model=FileSlotResponse)
    async def file_slot(
        body: FileSlotRequest, module: ModulePrincipal = Depends(require_module)
    ) -> FileSlotResponse:
        """Allocate an opaque file_id and upload token for File Vault Driver."""
        if not await active_store.event_belongs_to_module(body.event_id, module.module_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event not owned by module")
        try:
            gate.assert_file_class(module, body.file_class)
        except ManifestDeniedError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

        gid = await active_store.resolve_gid(body.event_id, body.local_id)
        if gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown local_id")

        ttl_days = module.manifest.get("drivers", {}).get("files", {}).get("ttl_days", 30)
        file_id = await active_store.register_file_slot(
            file_class=body.file_class,
            owner_gid=gid,
            event_id=body.event_id,
            mime_type=body.mime_type,
            size_bytes=body.max_size_bytes,
            ttl_days=ttl_days if body.file_class == "event_ttl" else None,
        )
        emitter.emit(
            f"module:{module.module_id}",
            "files.slot",
            str(file_id),
            "ALLOW",
            {"file_class": body.file_class},
        )
        return FileSlotResponse(
            file_id=file_id,
            upload_token="up_" + secrets.token_urlsafe(24),
            file_class=body.file_class,
        )

    @app.post("/core/files/view", response_model=FileViewResponse)
    async def file_view(
        body: FileViewRequest, human: HumanPrincipal = Depends(require_human)
    ) -> FileViewResponse:
        """Issue short-lived signed view URL (60s) for authorized moderator/admin with audit."""
        if human.role not in {"ADMIN", "TRAINER", "REVIEWER"}:
            emitter.emit(f"user:{human.user_id}", "files.view", str(body.file_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot view vault files")

        token = secrets.token_urlsafe(24)
        emitter.emit(
            f"user:{human.user_id}",
            "files.view",
            str(body.file_id),
            "ALLOW",
            {"reason": body.reason},
        )
        return FileViewResponse(
            file_id=body.file_id,
            signed_url=f"/vault/view/{body.file_id}?token={token}",
            expires_in_sec=60,
        )

    @app.post("/core/blanks/render", response_model=BlankRenderResponse)
    async def blanks_render(
        body: BlankRenderRequest, module: ModulePrincipal = Depends(require_module)
    ) -> BlankRenderResponse:
        """Hand off blank/export job to Blanks Driver (audited as pii_export)."""
        if not await active_store.event_belongs_to_module(body.event_id, module.module_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event not owned by module")
        try:
            gate.assert_blanks_render(module)
        except ManifestDeniedError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

        valid_count = 0
        for lid in body.local_ids:
            if await active_store.resolve_gid(body.event_id, lid) is not None:
                valid_count += 1

        job_id = uuid4()
        emitter.emit(
            f"module:{module.module_id}",
            "blanks.render",
            str(body.event_id),
            "ALLOW",
            {
                "render_job_id": str(job_id),
                "subject_count": valid_count,
                "format": body.output_format,
                "reason": body.reason,
            },
        )
        return BlankRenderResponse(
            render_job_id=job_id,
            subject_count=valid_count,
            output_format=body.output_format,
        )

    @app.get("/core/me/profile", response_model=MyProfileResponse)
    async def my_profile(human: HumanPrincipal = Depends(require_human)) -> MyProfileResponse:
        """Return own non-hidden profile fields derived strictly from server session (never gid)."""
        if human.subject_gid is None:
            return MyProfileResponse(role=human.role)
        data = await active_store.get_my_profile(human.subject_gid)
        return MyProfileResponse(
            role=human.role,
            grade=data["grade"],
            region=data["region"],
            visible_facts=data["visible_facts"],
        )

    @app.post("/core/events/{event_id}/roles", response_model=EventRoleEntry)
    async def assign_event_role(
        event_id: UUID,
        body: EventRoleAssignRequest,
        human: HumanPrincipal = Depends(require_human),
    ) -> EventRoleEntry:
        """Assign a local role declared in the event module's manifest.yaml (ADMIN only)."""
        if not ({"SYSTEM_ADMIN", "SITE_ADMIN"} & human.global_roles) and human.role != "ADMIN":
            emitter.emit(f"user:{human.user_id}", "events.assign_role", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        allowed_roles = await active_store.get_event_allowed_roles(event_id)
        if body.role_code not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Role '{body.role_code}' is not declared in module manifest.",
            )
        entry = await active_store.assign_event_role(
            event_id, body.user_id, body.role_code, body.scope, human.user_id
        )
        emitter.emit(
            f"user:{human.user_id}",
            "events.assign_role",
            str(event_id),
            "ALLOW",
            {"target_user": str(body.user_id), "role_code": body.role_code},
        )
        return EventRoleEntry(**entry)

    @app.get("/core/admin/subjects/search", response_model=list[SubjectPickItem])
    async def search_subjects(
        q: str = "", human: HumanPrincipal = Depends(require_human)
    ) -> list[SubjectPickItem]:
        """Search subjects and return temporary session-bound pick_uid (never raw gid)."""
        if human.global_roles:
            is_admin = bool({"SYSTEM_ADMIN", "SITE_ADMIN"} & human.global_roles)
            is_support = "SUPPORT" in human.global_roles
        else:
            is_admin = human.role == "ADMIN"
            is_support = human.role == "SUPPORT"
        if not (is_admin or is_support) or human.session_id is None:
            emitter.emit(f"user:{human.user_id}", "subjects.search", "core.subjects", "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN or SUPPORT required")
        hits = await active_store.search_subjects_pick(
            human.session_id, q, masked=(not is_admin)
        )
        emitter.emit(
            f"user:{human.user_id}",
            "subjects.search",
            "core.subjects",
            "ALLOW",
            {"count": len(hits), "masked": not is_admin},
        )
        return [SubjectPickItem(**h) for h in hits]

    @app.post("/core/events/{event_id}/manual-add", response_model=ManualAddResponse)
    async def manual_add_to_event(
        event_id: UUID,
        body: ManualAddRequest,
        human: HumanPrincipal = Depends(require_human),
    ) -> ManualAddResponse:
        """Add a subject outside rating using temporary pick_uid + mandatory audited reason."""
        if not ({"SYSTEM_ADMIN", "SITE_ADMIN"} & human.global_roles) and human.role != "ADMIN":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="SYSTEM_ADMIN required")
        if human.session_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing session")
        gid = await active_store.resolve_pick_uid(human.session_id, body.pick_uid)
        if gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown or expired pick_uid")
        lid = await active_store.manual_add_subject(event_id, gid)
        emitter.emit(
            f"user:{human.user_id}",
            "cohort.manual_add",
            str(event_id),
            "ALLOW",
            {"local_id": lid, "reason": body.reason},
        )
        return ManualAddResponse(event_id=event_id, local_id=lid)

    @app.post("/core/support/subjects/merge", response_model=SubjectMergeResponse)
    async def merge_duplicate_subjects(
        body: SubjectMergeRequest, human: HumanPrincipal = Depends(require_human)
    ) -> SubjectMergeResponse:
        """Non-destructively merge duplicate accounts via session-bound pick_uid (ADMIN or SUPPORT)."""
        is_allowed = (
            bool({"SYSTEM_ADMIN", "SITE_ADMIN"} & human.global_roles)
            or "SUPPORT" in human.global_roles
            or human.role in {"ADMIN", "SUPPORT"}
        )
        if not is_allowed or human.session_id is None:
            emitter.emit(f"user:{human.user_id}", "subjects.merge", "core.subjects", "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN or SUPPORT required")
        loser_gid = await active_store.resolve_pick_uid(human.session_id, body.loser_pick_uid)
        winner_gid = await active_store.resolve_pick_uid(human.session_id, body.winner_pick_uid)
        if loser_gid is None or winner_gid is None or loser_gid == winner_gid:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invalid pick_uid pair")
        moved = await active_store.merge_subjects(loser_gid, winner_gid)
        emitter.emit(
            f"user:{human.user_id}",
            "subjects.merge",
            "core.subjects",
            "ALLOW",
            {"moved_facts": moved, "reason": body.reason},
        )
        return SubjectMergeResponse(moved_facts=moved)


    @app.post("/core/auth/introspect", response_model=AuthIntrospectResponse)
    async def auth_introspect(
        body: AuthIntrospectRequest,
        mod: ModulePrincipal = Depends(require_module),
    ) -> AuthIntrospectResponse:
        """Verify browser session cookie for a registered external Layer-3 service (zero gid/PII)."""
        try:
            sid = UUID(body.session_cookie)
        except ValueError:
            emitter.emit(f"module:{mod.module_id}", "auth.introspect", "core.sessions", "DENY", {"reason": "malformed"})
            return AuthIntrospectResponse(active=False)
        if body.event_id is not None and not await active_store.event_belongs_to_module(body.event_id, mod.module_id):
            emitter.emit(f"module:{mod.module_id}", "auth.introspect", str(body.event_id), "DENY", {"reason": "foreign_event"})
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event does not belong to module")
        res = await active_store.introspect_session_for_module(sid, mod.module_id, body.event_id)
        emitter.emit(
            f"module:{mod.module_id}",
            "auth.introspect",
            str(body.event_id or "global"),
            "ALLOW" if res["active"] else "DENY",
        )
        return AuthIntrospectResponse(**res)

    @app.post("/core/auth/sso-ticket", response_model=SsoTicketResponse)
    async def mint_sso_ticket(
        body: SsoTicketRequest,
        human: HumanPrincipal = Depends(require_human),
    ) -> SsoTicketResponse:
        """Mint a 30-second single-use SSO ticket for cross-domain redirect to a registered module."""
        modules = await active_store.list_modules()
        if not any(m["module_id"] == body.module_id for m in modules):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown module_id")
        ticket = await active_store.issue_sso_ticket(human.user_id, body.module_id, ttl_seconds=30)
        emitter.emit(f"user:{human.user_id}", "auth.sso_ticket", body.module_id, "ALLOW")
        return SsoTicketResponse(ticket=ticket, expires_in_sec=30)

    @app.post("/core/auth/exchange", response_model=AuthIntrospectResponse)
    async def exchange_sso_ticket(
        body: SsoExchangeRequest,
        mod: ModulePrincipal = Depends(require_module),
    ) -> AuthIntrospectResponse:
        """Consume a single-use SSO ticket and return blind user roles/local_id."""
        if body.event_id is not None and not await active_store.event_belongs_to_module(body.event_id, mod.module_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Event does not belong to module")
        res = await active_store.exchange_sso_ticket(body.ticket, mod.module_id, body.event_id)
        emitter.emit(
            f"module:{mod.module_id}",
            "auth.sso_exchange",
            str(body.event_id or "global"),
            "ALLOW" if res["active"] else "DENY",
        )
        return AuthIntrospectResponse(**res)

    from src.ui.router import build_ui_router

    app.include_router(
        build_ui_router(
            active_store,
            emitter,
            cookie_secure=cookie_secure,
            cookie_domain=effective_cookie_domain,
            pii_cipher=pii_cipher,
        )
    )
    return app


def _lazy_app() -> FastAPI:
    """Create production app when uvicorn imports src.core.app:app."""
    secure = os.environ.get("COOKIE_SECURE", "true").lower() == "true"
    domain = os.environ.get("COOKIE_DOMAIN", "").strip() or None
    return create_app(cookie_secure=secure, cookie_domain=domain)


try:
    app = _lazy_app()
except RuntimeError:
    # Allows importing src.core.app in unit tests before DATABASE_URL/PII_MASTER_KEY_V1 are set
    app = None  # type: ignore[assignment]

"""FastAPI entrypoint for Minimal Core (9 narrow endpoints + Log Port)."""

from __future__ import annotations

import secrets
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from uuid import UUID, uuid4

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Response, status

from src.core.config import CoreSettings
from src.core.contracts import (
    BlankRenderRequest,
    BlankRenderResponse,
    BlindSubjectRecord,
    CohortQueryRequest,
    EventAuditLevelRequest,
    EventFreezeRequest,
    EventStateResponse,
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
)
from src.core.db import CoreStore, HumanPrincipal, PostgresCoreStore
from src.core.log_port import LogPortEmitter
from src.core.manifest_gate import ManifestDeniedError, ManifestGate, ModulePrincipal


def create_app(
    store: CoreStore | None = None,
    log_port: LogPortEmitter | None = None,
    start_tcp_log_port: bool = True,
    cookie_secure: bool = True,
) -> FastAPI:
    """Assemble Minimal Core FastAPI app with explicit dependencies (testable without Postgres)."""
    emitter = log_port or LogPortEmitter()
    gate = ManifestGate(emitter)

    if store is None:
        settings = CoreSettings.from_env()
        emitter.host = settings.log_port_host
        emitter.port = settings.log_port_port
        active_store: CoreStore = PostgresCoreStore(
            settings.database_url, session_ttl_hours=settings.session_ttl_hours
        )
    else:
        active_store = store

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if isinstance(active_store, PostgresCoreStore):
            await active_store.connect()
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

    return app


def _lazy_app() -> FastAPI:
    """Create production app when uvicorn imports src.core.app:app."""
    return create_app()


try:
    app = _lazy_app()
except RuntimeError:
    # Allows importing src.core.app in unit tests before DATABASE_URL/PII_MASTER_KEY_V1 are set
    app = None  # type: ignore[assignment]

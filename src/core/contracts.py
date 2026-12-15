"""Typed boundary DTOs shared across Core endpoints and validated by Pydantic v2."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field


class StrictModel(BaseModel):
    """Base DTO forbidding unknown fields across both Pydantic v1 and v2."""

    class Config:
        extra = "forbid"


class LoginRequest(StrictModel):
    """Human login credentials."""

    login: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=1, max_length=256)


class LoginResponse(StrictModel):
    """Authenticated human session summary."""

    user_id: UUID
    role: str
    expires_at: datetime


class FieldCatalogItem(StrictModel):
    """Single entry from core.field_registry describing data lineage and visibility."""

    field_key: str
    namespace: str
    owner_module: str
    data_type: str
    visibility: Literal["public_to_modules", "private_to_owner", "pii_only"]
    visible_to_subject: bool = False
    description: str


class CohortQueryRequest(StrictModel):
    """Module request to fetch blind local_id records matching manifest-approved filters."""

    event_id: UUID
    filters: dict[str, Any] = Field(default_factory=dict)
    fields: list[str] = Field(default_factory=list)
    limit: int = Field(default=100, ge=1, le=500)


class BlindSubjectRecord(StrictModel):
    """Event-scoped subject view returned to a module without gid or PII."""

    local_id: str
    fields: dict[str, Any]


class FactWriteItem(StrictModel):
    """Single append-only fact or status submitted by a module for a local_id."""

    local_id: str
    field_key: str
    value: Any
    idempotency_key: str = Field(min_length=4, max_length=128)


class FactWriteRequest(StrictModel):
    """Batch write of facts submitted by a module for its event, with optional jury acted_by."""

    event_id: UUID
    items: list[FactWriteItem]
    acted_by: str | None = Field(default=None, max_length=120)


class FactWriteResponse(StrictModel):
    """Summary of recorded facts."""

    recorded: int
    frozen_alert: bool = False


class FactQueryRequest(StrictModel):
    """Read allowed facts for a list of local_id values within an event."""

    event_id: UUID
    local_ids: list[str]
    field_keys: list[str]


class EventFreezeRequest(StrictModel):
    """Admin request to freeze an event against silent module mutations."""

    reason: str = Field(min_length=3, max_length=240)


class EventAuditLevelRequest(StrictModel):
    """Admin request to switch an event between STANDARD and PROTOCOL audit logging."""

    audit_level: Literal["STANDARD", "PROTOCOL"]
    reason: str = Field(min_length=3, max_length=240)


class EventStateResponse(StrictModel):
    """Updated event state summary after freeze or audit-level change."""

    event_id: UUID
    status: str
    audit_level: Literal["STANDARD", "PROTOCOL"]
    frozen: bool


class NotifyRequest(StrictModel):
    """Module request to enqueue template notifications via Notifier Driver."""

    event_id: UUID
    local_ids: list[str]
    template_id: str = Field(min_length=3, max_length=64)
    flat_vars: dict[str, str | int | float | bool] = Field(default_factory=dict)
    idempotency_prefix: str = Field(min_length=4, max_length=96)


class NotifyResponse(StrictModel):
    """Confirmation of enqueued one-time delivery tickets."""

    queued_tickets: int


class FileSlotRequest(StrictModel):
    """Module request to allocate a direct upload slot in File Vault Driver."""

    event_id: UUID
    local_id: str
    file_class: Literal["pii_vault", "event_ttl"]
    mime_type: str = Field(min_length=3, max_length=120)
    max_size_bytes: int = Field(default=10_485_760, ge=1, le=52_428_800)


class FileSlotResponse(StrictModel):
    """Opaque file_id and signed upload token for the File Vault Driver."""

    file_id: UUID
    upload_token: str
    file_class: Literal["pii_vault", "event_ttl"]


class FileViewRequest(StrictModel):
    """Authorized human request for a short-lived signed view URL."""

    file_id: UUID
    reason: str = Field(min_length=3, max_length=200)


class FileViewResponse(StrictModel):
    """Short-lived signed view URL (60 seconds) audited to Log Port."""

    file_id: UUID
    signed_url: str
    expires_in_sec: int = 60


class BlankRenderRequest(StrictModel):
    """Request Blanks/Export Driver to assemble named PDF/XLSX (requires explicit reason)."""

    event_id: UUID
    local_ids: list[str]
    template_id: str = Field(min_length=3, max_length=64)
    output_format: Literal["PDF", "XLSX"] = "PDF"
    reason: str = Field(min_length=4, max_length=240)


class BlankRenderResponse(StrictModel):
    """One-time render job token handed off to Blanks Driver."""

    render_job_id: UUID
    subject_count: int
    output_format: Literal["PDF", "XLSX"]


class LogPortEvent(StrictModel):
    """Tamper-evident sanitized event record streamed to the Core Log Port."""

    ts: datetime
    event_id: str
    actor: str
    action: str
    target: str
    status: Literal["ALLOW", "DENY", "ERROR"]
    meta: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = ""
    entry_hash: str = ""


class MyProfileResponse(StrictModel):
    """Self-service profile for /core/me/profile (never exposes gid or hidden fields)."""

    role: str
    grade: int | None = None
    region: str | None = None
    visible_facts: dict[str, Any] = Field(default_factory=dict)


class EventRoleAssignRequest(StrictModel):
    """Assign a manifest-declared local role to a user for a specific event."""

    user_id: UUID
    role_code: str = Field(min_length=3, max_length=40)
    scope: dict[str, Any] = Field(default_factory=dict)


class EventRoleEntry(StrictModel):
    """Assigned local role entry for an event."""

    event_id: UUID
    user_id: UUID
    role_code: str
    scope: dict[str, Any] = Field(default_factory=dict)


class SubjectPickItem(StrictModel):
    """Session-scoped search hit returning temporary pick_uid instead of real gid."""

    pick_uid: str
    display_label: str
    grade: int | None = None
    region: str | None = None
    login: str = ""


class ManualAddRequest(StrictModel):
    """Admin request to add a subject to an event outside rating using pick_uid + reason."""

    pick_uid: str = Field(min_length=6, max_length=64)
    reason: str = Field(min_length=4, max_length=240)


class ManualAddResponse(StrictModel):
    """Result of manual cohort addition."""

    event_id: UUID
    local_id: str
    source: Literal["manual_override"] = "manual_override"


class SubjectMergeRequest(StrictModel):
    """Support/Admin request to non-destructively merge duplicate subjects via pick_uid."""

    loser_pick_uid: str = Field(min_length=6, max_length=64)
    winner_pick_uid: str = Field(min_length=6, max_length=64)
    reason: str = Field(min_length=4, max_length=240)


class SubjectMergeResponse(StrictModel):
    """Result of duplicate account merge."""

    status: Literal["MERGED"] = "MERGED"
    moved_facts: int


class AuthIntrospectRequest(StrictModel):
    """External Layer-3 service request to verify a browser session cookie without touching PII."""

    session_cookie: str = Field(min_length=8, max_length=128)
    event_id: UUID | None = None


class AuthIntrospectResponse(StrictModel):
    """Blind session identity returned to an external service (never exposes gid or PII)."""

    active: bool
    local_id: str | None = None
    global_roles: list[str] = Field(default_factory=list)
    event_roles: list[str] = Field(default_factory=list)


class SsoTicketRequest(StrictModel):
    """Authenticated human request to mint a short-lived single-use SSO ticket for an external module."""

    module_id: str = Field(min_length=2, max_length=64)


class SsoTicketResponse(StrictModel):
    """Short-lived single-use SSO ticket handed to the browser for cross-domain redirect."""

    ticket: str
    expires_in_sec: int = 30


class SsoExchangeRequest(StrictModel):
    """External service request to exchange a one-time SSO ticket for blind user roles/local_id."""

    ticket: str = Field(min_length=12, max_length=128)
    event_id: UUID | None = None

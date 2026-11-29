"""Typed boundary DTOs shared across Core endpoints and validated by Pydantic v2."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class CohortQueryRequest(BaseModel):
    """Module request to fetch blind local_id records matching manifest-approved filters."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    filters: dict[str, Any] = Field(default_factory=dict)
    limit: int = Field(default=100, ge=1, le=500)


class BlindSubjectRecord(BaseModel):
    """Event-scoped subject view returned to a module without gid or PII."""

    model_config = ConfigDict(extra="forbid")

    local_id: str
    fields: dict[str, Any]


class FactWriteItem(BaseModel):
    """Single append-only fact or status submitted by a module for a local_id."""

    model_config = ConfigDict(extra="forbid")

    local_id: str
    field_key: str
    value: Any
    idempotency_key: str


class LogPortEvent(BaseModel):
    """Sanitized event record streamed to the Core Log Port for rotation and external audit."""

    model_config = ConfigDict(extra="forbid")

    ts: datetime
    event_id: str
    actor: str
    action: str
    target: str
    status: Literal["ALLOW", "DENY", "ERROR"]
    meta: dict[str, Any] = Field(default_factory=dict)

"""Narrow CoreStore protocol, PostgreSQL asyncpg adapter, and InMemory store for testing."""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from uuid import UUID, uuid4

from src.core.contracts import BlindSubjectRecord, FieldCatalogItem
from src.core.crypto import verify_api_key, verify_password
from src.core.manifest_gate import ModulePrincipal


@dataclass(frozen=True)
class HumanPrincipal:
    """Authenticated human user identity resolved from session or credentials."""

    user_id: UUID
    role: str
    subject_gid: UUID | None


class CoreStore(Protocol):
    """Minimal data-access interface separating Core HTTP routes from storage details."""

    async def authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None:
        """Verify credentials and create a new session."""

    async def resolve_session(self, session_id: UUID) -> HumanPrincipal | None:
        """Look up an active, non-expired human session."""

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


class PostgresCoreStore:
    """PostgreSQL 16 implementation using pure parameterized asyncpg SQL (no ORM)."""

    def __init__(self, database_url: str, session_ttl_hours: int = 24) -> None:
        """Configure connection DSN without opening sockets until connect() is called."""
        self._dsn = database_url
        self._session_ttl_hours = session_ttl_hours
        self._pool: Any = None

    async def connect(self) -> None:
        """Open the asyncpg connection pool."""
        import asyncpg  # Lazy import so unit tests run without asyncpg binary

        self._pool = await asyncpg.create_pool(dsn=self._dsn, min_size=1, max_size=10)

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
                user_id=row["user_id"], role=row["role"], subject_gid=row["subject_gid"]
            )
            return principal, session_id, expires_at

    async def resolve_session(self, session_id: UUID) -> HumanPrincipal | None:
        """Fetch active human principal for an HttpOnly session cookie."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT u.user_id, u.role, u.subject_gid FROM core.sessions s "
                "JOIN core.users u ON u.user_id = s.user_id "
                "WHERE s.session_id = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW() AND u.is_active = TRUE",
                session_id,
            )
            if not row:
                return None
            return HumanPrincipal(
                user_id=row["user_id"], role=row["role"], subject_gid=row["subject_gid"]
            )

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
        self.files: dict[UUID, dict[str, Any]] = {}

    async def authenticate_human(
        self, login: str, password: str
    ) -> tuple[HumanPrincipal, UUID, datetime] | None:
        """Verify scrypt password against in-memory users table."""
        user = self.users.get(login)
        if not user or not verify_password(password, user["password_hash"]):
            return None
        sid = uuid4()
        exp = datetime.now(timezone.utc) + timedelta(hours=24)
        principal = HumanPrincipal(
            user_id=user["user_id"], role=user["role"], subject_gid=user.get("subject_gid")
        )
        self.sessions[sid] = (principal, exp)
        return principal, sid, exp

    async def resolve_session(self, session_id: UUID) -> HumanPrincipal | None:
        """Return principal if session exists and has not expired."""
        entry = self.sessions.get(session_id)
        if not entry or entry[1] <= datetime.now(timezone.utc):
            return None
        return entry[0]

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
            self.tickets[idempotency_key] = uuid4()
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

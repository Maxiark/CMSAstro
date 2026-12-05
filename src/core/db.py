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
    global_roles: frozenset[str] = frozenset()
    session_id: UUID | None = None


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

    async def get_my_profile(self, gid: UUID) -> dict[str, Any]:
        """Return own grade/region and only visible_to_subject=True facts (never gid)."""

    async def get_event_allowed_roles(self, event_id: UUID) -> list[str]:
        """Return role_code list declared in the event module's manifest.yaml."""

    async def assign_event_role(
        self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID
    ) -> dict[str, Any]:
        """Grant a local role on event_id to user_id."""

    async def search_subjects_pick(
        self, session_id: UUID, query: str, masked: bool, limit: int = 10
    ) -> list[dict[str, Any]]:
        """Search subjects and return temporary session-bound pick_uid items (never gid)."""

    async def resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None:
        """Translate a session-scoped pick_uid back to internal gid inside Core."""

    async def manual_add_subject(self, event_id: UUID, gid: UUID) -> str:
        """Bind gid to event_id in core.id_map and return its local_id."""

    async def merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int:
        """Non-destructively merge loser_gid into winner_gid and return moved fact count."""

    async def list_events(self) -> list[dict[str, Any]]:
        """List all events ordered by creation time descending."""

    async def create_event(
        self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]
    ) -> dict[str, Any]:
        """Create a new event instance under a registered module."""

    async def list_modules(self) -> list[dict[str, Any]]:
        """List active registered modules with their display_name and manifest."""

    async def list_my_events(self, gid: UUID) -> list[dict[str, Any]]:
        """List events where gid is registered in core.id_map."""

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
        self._pick_cache: dict[tuple[UUID, str], UUID] = {}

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
            g_rows = await conn.fetch(
                "SELECT role_code FROM core.user_global_roles WHERE user_id = $1",
                row["user_id"],
            )
            g_roles = frozenset(r["role_code"] for r in g_rows) or (
                frozenset({"SYSTEM_ADMIN"}) if row["role"] == "ADMIN" else frozenset({"USER"})
            )
            return HumanPrincipal(
                user_id=row["user_id"],
                role=row["role"],
                subject_gid=row["subject_gid"],
                global_roles=g_roles,
                session_id=session_id,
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

    async def get_my_profile(self, gid: UUID) -> dict[str, Any]:
        """Load own subject metadata and strictly visible_to_subject=TRUE facts."""
        async with self._pool.acquire() as conn:
            subj = await conn.fetchrow("SELECT grade, region FROM core.subjects WHERE gid = $1", gid)
            rows = await conn.fetch(
                "SELECT f.field_key, f.value_json FROM core.facts f "
                "JOIN core.field_registry r ON r.field_key = f.field_key "
                "WHERE f.gid = $1 AND r.visible_to_subject = TRUE ORDER BY f.created_at ASC",
                gid,
            )
            facts = {
                r["field_key"]: (json.loads(r["value_json"]) if isinstance(r["value_json"], str) else r["value_json"])
                for r in rows
            }
            return {
                "grade": subj["grade"] if subj else None,
                "region": subj["region"] if subj else None,
                "visible_facts": facts,
            }

    async def get_event_allowed_roles(self, event_id: UUID) -> list[str]:
        """Read declared event_roles from the module manifest owning event_id."""
        async with self._pool.acquire() as conn:
            m_json = await conn.fetchval(
                "SELECT m.manifest_json FROM core.events e "
                "JOIN core.module_registry m ON m.module_id = e.module_id AND m.version = e.module_version "
                "WHERE e.event_id = $1",
                event_id,
            )
            if not m_json:
                return []
            manifest = json.loads(m_json) if isinstance(m_json, str) else dict(m_json)
            return [r["role_code"] for r in manifest.get("event_roles", [])]

    async def assign_event_role(
        self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID
    ) -> dict[str, Any]:
        """Upsert local role assignment in core.event_roles."""
        async with self._pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO core.event_roles (event_id, user_id, role_code, scope_json, granted_by) "
                "VALUES ($1, $2, $3, $4::jsonb, $5) "
                "ON CONFLICT (event_id, user_id, role_code) DO UPDATE SET scope_json = EXCLUDED.scope_json",
                event_id,
                user_id,
                role_code,
                json.dumps(scope, ensure_ascii=False),
                granted_by,
            )
            return {"event_id": event_id, "user_id": user_id, "role_code": role_code, "scope": scope}

    async def search_subjects_pick(
        self, session_id: UUID, query: str, masked: bool, limit: int = 10
    ) -> list[dict[str, Any]]:
        """Return active subjects bound to temporary session-scoped pick_uid tokens."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT gid, grade, region FROM core.subjects WHERE merged_into_gid IS NULL ORDER BY created_at DESC LIMIT $1",
                limit,
            )
            items: list[dict[str, Any]] = []
            for r in rows:
                pick_uid = "pick_" + secrets.token_hex(6)
                self._pick_cache[(session_id, pick_uid)] = r["gid"]
                label = f"Участник ({r['region'] or '—'}, {r['grade'] or '—'} кл.)"
                items.append({"pick_uid": pick_uid, "display_label": label, "grade": r["grade"], "region": r["region"]})
            return items

    async def resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None:
        """Resolve session-bound pick_uid back to internal gid."""
        return self._pick_cache.get((session_id, pick_uid))

    async def manual_add_subject(self, event_id: UUID, gid: UUID) -> str:
        """Allocate or reuse local_id in core.id_map for manual cohort addition."""
        async with self._pool.acquire() as conn:
            existing = await conn.fetchval(
                "SELECT local_id FROM core.id_map WHERE event_id = $1 AND gid = $2",
                event_id,
                gid,
            )
            if existing:
                return str(existing)
            lid = "loc_" + secrets.token_hex(6)
            await conn.execute(
                "INSERT INTO core.id_map (event_id, local_id, gid) VALUES ($1, $2, $3)",
                event_id,
                lid,
                gid,
            )
            return lid

    async def merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int:
        """Re-link facts, files, and relations from loser_gid to winner_gid in one ACID transaction."""
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                res = await conn.execute(
                    "UPDATE core.facts SET gid = $2 WHERE gid = $1", loser_gid, winner_gid
                )
                await conn.execute(
                    "UPDATE core.file_registry SET owner_gid = $2 WHERE owner_gid = $1", loser_gid, winner_gid
                )
                await conn.execute(
                    "UPDATE core.subjects SET status = 'MERGED', merged_into_gid = $2 WHERE gid = $1",
                    loser_gid,
                    winner_gid,
                )
                return int(res.split()[-1])

    async def list_events(self) -> list[dict[str, Any]]:
        """Fetch all events for the Admin console."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT event_id, module_id, module_version, title, status, audit_level, "
                "(frozen_at IS NOT NULL) AS frozen FROM core.events ORDER BY created_at DESC"
            )
            return [dict(r) for r in rows]

    async def create_event(
        self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]
    ) -> dict[str, Any]:
        """Insert a new event instance in core.events."""
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "INSERT INTO core.events (module_id, module_version, title, config_json) "
                "VALUES ($1, $2, $3, $4::jsonb) "
                "RETURNING event_id, module_id, module_version, title, status, audit_level, (frozen_at IS NOT NULL) AS frozen",
                module_id,
                module_version,
                title,
                json.dumps(config_json, ensure_ascii=False),
            )
            return dict(row)

    async def list_modules(self) -> list[dict[str, Any]]:
        """Fetch active registered modules."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT module_id, version, display_name, manifest_json FROM core.module_registry "
                "WHERE is_active = TRUE ORDER BY module_id"
            )
            out: list[dict[str, Any]] = []
            for r in rows:
                m = json.loads(r["manifest_json"]) if isinstance(r["manifest_json"], str) else dict(r["manifest_json"])
                out.append({"module_id": r["module_id"], "version": r["version"], "display_name": r["display_name"], "manifest": m})
            return out

    async def list_my_events(self, gid: UUID) -> list[dict[str, Any]]:
        """Fetch events linked to gid via core.id_map."""
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT e.event_id, e.module_id, e.title, e.status FROM core.id_map m "
                "JOIN core.events e ON e.event_id = m.event_id WHERE m.gid = $1 ORDER BY e.created_at DESC",
                gid,
            )
            return [dict(r) for r in rows]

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
        self.event_roles: list[dict[str, Any]] = []
        self.pick_cache: dict[tuple[UUID, str], UUID] = {}

    async def authenticate_human(
        self, login: str, password: str
    ) -> tuple[HumanPrincipal, UUID, datetime] | None:
        """Verify scrypt password against in-memory users table."""
        user = self.users.get(login)
        if not user or not verify_password(password, user["password_hash"]):
            return None
        sid = uuid4()
        exp = datetime.now(timezone.utc) + timedelta(hours=24)
        g_roles = frozenset(user.get("global_roles") or ({"SYSTEM_ADMIN"} if user["role"] == "ADMIN" else {"USER"}))
        principal = HumanPrincipal(
            user_id=user["user_id"],
            role=user["role"],
            subject_gid=user.get("subject_gid"),
            global_roles=g_roles,
            session_id=sid,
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

    async def get_my_profile(self, gid: UUID) -> dict[str, Any]:
        """Return own metadata and strictly visible_to_subject=True facts."""
        subj = self.subjects.get(gid, {})
        vis: dict[str, Any] = {}
        for f in self.facts:
            if f["gid"] != gid:
                continue
            reg = self.field_registry.get(f["field_key"])
            if reg and reg.visible_to_subject:
                vis[f["field_key"]] = f["value"]
        return {"grade": subj.get("grade"), "region": subj.get("region"), "visible_facts": vis}

    async def get_event_allowed_roles(self, event_id: UUID) -> list[str]:
        """Read declared event_roles from module manifest in memory."""
        ev = self.events.get(event_id)
        if not ev:
            return []
        mod = self.modules.get(ev["module_id"])
        if not mod:
            return []
        return [r["role_code"] for r in mod[1].get("event_roles", [])]

    async def assign_event_role(
        self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID
    ) -> dict[str, Any]:
        """Store local role assignment in memory."""
        entry = {"event_id": event_id, "user_id": user_id, "role_code": role_code, "scope": scope}
        self.event_roles.append(entry)
        return entry

    async def search_subjects_pick(
        self, session_id: UUID, query: str, masked: bool, limit: int = 10
    ) -> list[dict[str, Any]]:
        """Filter in-memory subjects by query and mint session-bound pick_uid."""
        q = query.strip().lower()
        out: list[dict[str, Any]] = []
        for gid, subj in self.subjects.items():
            if subj.get("status") == "MERGED":
                continue
            name = str(subj.get("full_name", ""))
            if q and q not in name.lower():
                continue
            pick_uid = "pick_" + secrets.token_hex(6)
            self.pick_cache[(session_id, pick_uid)] = gid
            display = (name[:1] + "***" + name[-1:]) if (masked and len(name) >= 2) else name
            out.append({"pick_uid": pick_uid, "display_label": display, "grade": subj.get("grade"), "region": subj.get("region")})
            if len(out) >= limit:
                break
        return out

    async def resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None:
        """Resolve session-bound pick_uid to internal gid."""
        return self.pick_cache.get((session_id, pick_uid))

    async def manual_add_subject(self, event_id: UUID, gid: UUID) -> str:
        """Allocate or reuse local_id for manual override."""
        existing = self.rev_id_map.get((event_id, gid))
        if existing:
            return existing
        lid = "loc_" + secrets.token_hex(6)
        self.rev_id_map[(event_id, gid)] = lid
        self.id_map[(event_id, lid)] = gid
        return lid

    async def merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int:
        """Re-link in-memory facts from loser_gid to winner_gid and mark loser MERGED."""
        moved = 0
        for f in self.facts:
            if f["gid"] == loser_gid:
                f["gid"] = winner_gid
                moved += 1
        if loser_gid in self.subjects:
            self.subjects[loser_gid]["status"] = "MERGED"
            self.subjects[loser_gid]["merged_into_gid"] = winner_gid
        return moved

    async def list_events(self) -> list[dict[str, Any]]:
        """Return all in-memory events formatted for Admin UI."""
        out: list[dict[str, Any]] = []
        for eid, ev in self.events.items():
            out.append(
                {
                    "event_id": eid,
                    "module_id": ev["module_id"],
                    "module_version": ev.get("module_version", "1.0.0"),
                    "title": ev.get("title", ev["module_id"]),
                    "status": ev.get("status", "OPEN"),
                    "audit_level": ev.get("audit_level", "STANDARD"),
                    "frozen": ev.get("frozen_at") is not None,
                }
            )
        return out

    async def create_event(
        self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]
    ) -> dict[str, Any]:
        """Insert a new in-memory event."""
        eid = uuid4()
        self.events[eid] = {
            "event_id": eid,
            "module_id": module_id,
            "module_version": module_version,
            "title": title,
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen_at": None,
            "config_json": config_json,
        }
        return {
            "event_id": eid,
            "module_id": module_id,
            "module_version": module_version,
            "title": title,
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen": False,
        }

    async def list_modules(self) -> list[dict[str, Any]]:
        """Return registered in-memory modules."""
        return [
            {
                "module_id": mid,
                "version": ver,
                "display_name": manifest.get("display_name", mid),
                "manifest": manifest,
            }
            for mid, (ver, manifest, _h) in self.modules.items()
        ]

    async def list_my_events(self, gid: UUID) -> list[dict[str, Any]]:
        """Return events where gid has an id_map entry."""
        eids = {eid for (eid, g) in self.rev_id_map if g == gid}
        return [
            {
                "event_id": eid,
                "module_id": self.events[eid]["module_id"],
                "title": self.events[eid].get("title", self.events[eid]["module_id"]),
                "status": self.events[eid].get("status", "OPEN"),
            }
            for eid in eids
            if eid in self.events
        ]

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

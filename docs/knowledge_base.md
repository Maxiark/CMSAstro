# Библиотека знаний (Auto-Generated from AST)

Файл генерируется автоматически скриптом `scripts/build_kb.py`. Не редактируйте вручную.

## `src/__init__.py`
Root package for the Olympiad Contingent System.


## `src/core/__init__.py`
Layer 1: Minimal Core (Auth, Manifest Gate, gid<->local_id, SQL Gate, Log Port).


## `src/core/app.py`
FastAPI entrypoint for Minimal Core (9 narrow endpoints + Log Port).

- **`create_app(store: CoreStore | None, log_port: LogPortEmitter | None, start_tcp_log_port: bool, cookie_secure: bool) -> FastAPI`** — Assemble Minimal Core FastAPI app with explicit dependencies (testable without Postgres).

## `src/core/cli.py`
SSH-only Admin CLI for bootstrapping ADMIN user, registering modules, and offline DB export.

- **`build_parser() -> argparse.ArgumentParser`** — Build argument parser for Core Admin CLI commands.
- **`main(argv: list[str] | None) -> int`** — Execute requested Admin CLI subcommand.

## `src/core/config.py`
Fail-closed runtime configuration loader for Minimal Core.

- **class `CoreSettings`** — Validated Core environment settings loaded at startup.
  - `from_env(cls) -> CoreSettings` — Load settings from environment variables and fail closed if secrets are missing.

## `src/core/contracts.py`
Typed boundary DTOs shared across Core endpoints and validated by Pydantic v2.

- **class `StrictModel`** — Base DTO forbidding unknown fields across both Pydantic v1 and v2.
- **class `LoginRequest`** — Human login credentials.
- **class `LoginResponse`** — Authenticated human session summary.
- **class `FieldCatalogItem`** — Single entry from core.field_registry describing data lineage and visibility.
- **class `CohortQueryRequest`** — Module request to fetch blind local_id records matching manifest-approved filters.
- **class `BlindSubjectRecord`** — Event-scoped subject view returned to a module without gid or PII.
- **class `FactWriteItem`** — Single append-only fact or status submitted by a module for a local_id.
- **class `FactWriteRequest`** — Batch write of facts submitted by a module for its event, with optional jury acted_by.
- **class `FactWriteResponse`** — Summary of recorded facts.
- **class `FactQueryRequest`** — Read allowed facts for a list of local_id values within an event.
- **class `EventFreezeRequest`** — Admin request to freeze an event against silent module mutations.
- **class `EventAuditLevelRequest`** — Admin request to switch an event between STANDARD and PROTOCOL audit logging.
- **class `EventStateResponse`** — Updated event state summary after freeze or audit-level change.
- **class `NotifyRequest`** — Module request to enqueue template notifications via Notifier Driver.
- **class `NotifyResponse`** — Confirmation of enqueued one-time delivery tickets.
- **class `FileSlotRequest`** — Module request to allocate a direct upload slot in File Vault Driver.
- **class `FileSlotResponse`** — Opaque file_id and signed upload token for the File Vault Driver.
- **class `FileViewRequest`** — Authorized human request for a short-lived signed view URL.
- **class `FileViewResponse`** — Short-lived signed view URL (60 seconds) audited to Log Port.
- **class `BlankRenderRequest`** — Request Blanks/Export Driver to assemble named PDF/XLSX (requires explicit reason).
- **class `BlankRenderResponse`** — One-time render job token handed off to Blanks Driver.
- **class `LogPortEvent`** — Tamper-evident sanitized event record streamed to the Core Log Port.
- **class `MyProfileResponse`** — Self-service profile for /core/me/profile (never exposes gid or hidden fields).
- **class `EventRoleAssignRequest`** — Assign a manifest-declared local role to a user for a specific event.
- **class `EventRoleEntry`** — Assigned local role entry for an event.
- **class `SubjectPickItem`** — Session-scoped search hit returning temporary pick_uid instead of real gid.
- **class `ManualAddRequest`** — Admin request to add a subject to an event outside rating using pick_uid + reason.
- **class `ManualAddResponse`** — Result of manual cohort addition.
- **class `SubjectMergeRequest`** — Support/Admin request to non-destructively merge duplicate subjects via pick_uid.
- **class `SubjectMergeResponse`** — Result of duplicate account merge.

## `src/core/crypto.py`
AEAD encryption for pii_vault, password scrypt hashing, and API key digests.

- **class `PiiCipher`** — AES-256-GCM cipher and HMAC identity hasher for isolated pii_vault storage.
  - `encrypt_pii(self, payload: dict[str, Any], aad_gid: str) -> tuple[bytes, bytes]` — Encrypt a PII dictionary bound to its subject gid via AAD; return (ciphertext, nonce).
  - `decrypt_pii(self, ciphertext: bytes, nonce: bytes, aad_gid: str) -> dict[str, Any]` — Decrypt a pii_vault record and verify integrity against its subject gid AAD.
  - `identity_hash(self, normalized_identity: str) -> bytes` — Compute deterministic HMAC-SHA256 for deduplication without exposing raw PII.
- **`hash_api_key(raw_key: str) -> str`** — Return hex SHA-256 digest of a high-entropy module API key.
- **`verify_api_key(raw_key: str, expected_hash: str) -> bool`** — Constant-time verification of a module API key against its stored SHA-256 hash.
- **`hash_password(password: str) -> str`** — Hash a human user password using stdlib scrypt with a random 16-byte salt.
- **`verify_password(password: str, stored_hash: str) -> bool`** — Verify a human password against a stored scrypt hash in constant time.

## `src/core/db.py`
Narrow CoreStore protocol, PostgreSQL asyncpg adapter, and InMemory store for testing.

- **class `HumanPrincipal`** — Authenticated human user identity resolved from session or credentials.
- **class `CoreStore`** — Minimal data-access interface separating Core HTTP routes from storage details.
  - `authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None` — Verify credentials and create a new session.
  - `resolve_session(self, session_id: UUID) -> HumanPrincipal | None` — Look up an active, non-expired human session.
  - `authenticate_module(self, module_id: str, api_key: str) -> ModulePrincipal | None` — Verify module API key and return its registered manifest.
  - `list_field_catalog(self) -> list[FieldCatalogItem]` — Return all registered fields from core.field_registry.
  - `event_belongs_to_module(self, event_id: UUID, module_id: str) -> bool` — Confirm that event_id is owned by module_id.
  - `is_event_frozen(self, event_id: UUID) -> bool` — Return True if event_id has frozen_at set.
  - `get_event_audit_level(self, event_id: UUID) -> str` — Return 'STANDARD' or 'PROTOCOL' audit level for event_id.
  - `freeze_event(self, event_id: UUID) -> dict[str, Any] | None` — Set frozen_at = NOW() and status = 'FROZEN' on event_id.
  - `set_event_audit_level(self, event_id: UUID, level: str) -> dict[str, Any] | None` — Update audit_level ('STANDARD' or 'PROTOCOL') on event_id.
  - `get_my_profile(self, gid: UUID) -> dict[str, Any]` — Return own grade/region and only visible_to_subject=True facts (never gid).
  - `get_event_allowed_roles(self, event_id: UUID) -> list[str]` — Return role_code list declared in the event module's manifest.yaml.
  - `assign_event_role(self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID) -> dict[str, Any]` — Grant a local role on event_id to user_id.
  - `search_subjects_pick(self, session_id: UUID, query: str, masked: bool, limit: int) -> list[dict[str, Any]]` — Search subjects and return temporary session-bound pick_uid items (never gid).
  - `resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None` — Translate a session-scoped pick_uid back to internal gid inside Core.
  - `manual_add_subject(self, event_id: UUID, gid: UUID) -> str` — Bind gid to event_id in core.id_map and return its local_id.
  - `merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int` — Non-destructively merge loser_gid into winner_gid and return moved fact count.
  - `list_events(self) -> list[dict[str, Any]]` — List all events ordered by creation time descending.
  - `create_event(self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]) -> dict[str, Any]` — Create a new event instance under a registered module.
  - `list_modules(self) -> list[dict[str, Any]]` — List active registered modules with their display_name and manifest.
  - `list_my_events(self, gid: UUID) -> list[dict[str, Any]]` — List events where gid is registered in core.id_map.
  - `query_cohort_blind(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[BlindSubjectRecord]` — Filter subjects, allocate pairwise local_id per event, and return non-PII fields.
  - `resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Translate event-scoped local_id back to internal gid (stays inside Core).
  - `write_fact(self, gid: UUID, event_id: UUID, field_key: str, value: Any, idempotency_key: str, created_by: str) -> bool` — Append a fact row idempotently with grade_at_event snapshot.
  - `query_facts(self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str) -> dict[str, dict[str, Any]]` — Return visible facts keyed by local_id for requester_module.
  - `enqueue_delivery_ticket(self, gid: UUID, event_id: UUID, template_id: str, flat_vars: dict[str, Any], idempotency_key: str) -> UUID` — Insert a one-time delivery ticket for Notifier Driver.
  - `register_file_slot(self, file_class: str, owner_gid: UUID, event_id: UUID, mime_type: str, size_bytes: int, ttl_days: int | None) -> UUID` — Register a pending file slot in core.file_registry and return opaque file_id.
- **class `PostgresCoreStore`** — PostgreSQL 16 implementation using pure parameterized asyncpg SQL (no ORM).
  - `connect(self) -> None` — Open the asyncpg connection pool.
  - `close(self) -> None` — Close the asyncpg connection pool.
  - `authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None` — Check scrypt password hash and insert a session row.
  - `resolve_session(self, session_id: UUID) -> HumanPrincipal | None` — Fetch active human principal for an HttpOnly session cookie.
  - `authenticate_module(self, module_id: str, api_key: str) -> ModulePrincipal | None` — Verify module API key against active core.module_registry entry.
  - `list_field_catalog(self) -> list[FieldCatalogItem]` — List all registered fields ordered by field_key.
  - `event_belongs_to_module(self, event_id: UUID, module_id: str) -> bool` — Check event ownership in core.events.
  - `is_event_frozen(self, event_id: UUID) -> bool` — Check frozen_at timestamp on core.events.
  - `get_event_audit_level(self, event_id: UUID) -> str` — Fetch audit_level column from core.events (defaults to STANDARD).
  - `freeze_event(self, event_id: UUID) -> dict[str, Any] | None` — Atomically mark event as FROZEN and stamp frozen_at.
  - `set_event_audit_level(self, event_id: UUID, level: str) -> dict[str, Any] | None` — Update audit_level on core.events.
  - `get_my_profile(self, gid: UUID) -> dict[str, Any]` — Load own subject metadata and strictly visible_to_subject=TRUE facts.
  - `get_event_allowed_roles(self, event_id: UUID) -> list[str]` — Read declared event_roles from the module manifest owning event_id.
  - `assign_event_role(self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID) -> dict[str, Any]` — Upsert local role assignment in core.event_roles.
  - `search_subjects_pick(self, session_id: UUID, query: str, masked: bool, limit: int) -> list[dict[str, Any]]` — Return active subjects bound to temporary session-scoped pick_uid tokens.
  - `resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None` — Resolve session-bound pick_uid back to internal gid.
  - `manual_add_subject(self, event_id: UUID, gid: UUID) -> str` — Allocate or reuse local_id in core.id_map for manual cohort addition.
  - `merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int` — Re-link facts, files, and relations from loser_gid to winner_gid in one ACID transaction.
  - `list_events(self) -> list[dict[str, Any]]` — Fetch all events for the Admin console.
  - `create_event(self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]) -> dict[str, Any]` — Insert a new event instance in core.events.
  - `list_modules(self) -> list[dict[str, Any]]` — Fetch active registered modules.
  - `list_my_events(self, gid: UUID) -> list[dict[str, Any]]` — Fetch events linked to gid via core.id_map.
  - `query_cohort_blind(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[BlindSubjectRecord]` — Select matching core.subjects, mint/reuse pairwise local_id, and return allowed fields.
  - `resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Resolve local_id to internal gid within event_id.
  - `write_fact(self, gid: UUID, event_id: UUID, field_key: str, value: Any, idempotency_key: str, created_by: str) -> bool` — Append fact row with grade_at_event snapshot; ignore duplicate idempotency_key.
  - `query_facts(self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str) -> dict[str, dict[str, Any]]` — Read latest non-superseded facts permitted for requester_module.
  - `enqueue_delivery_ticket(self, gid: UUID, event_id: UUID, template_id: str, flat_vars: dict[str, Any], idempotency_key: str) -> UUID` — Create a one-time delivery ticket idempotently.
  - `register_file_slot(self, file_class: str, owner_gid: UUID, event_id: UUID, mime_type: str, size_bytes: int, ttl_days: int | None) -> UUID` — Register file metadata in core.file_registry and return opaque file_id.
- **class `InMemoryCoreStore`** — Deterministic in-memory CoreStore for fast security & API unit testing without Postgres.
  - `authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None` — Verify scrypt password against in-memory users table.
  - `resolve_session(self, session_id: UUID) -> HumanPrincipal | None` — Return principal if session exists and has not expired.
  - `authenticate_module(self, module_id: str, api_key: str) -> ModulePrincipal | None` — Verify module API key against in-memory module_registry.
  - `list_field_catalog(self) -> list[FieldCatalogItem]` — Return sorted field catalog entries.
  - `event_belongs_to_module(self, event_id: UUID, module_id: str) -> bool` — Check whether event_id is registered under module_id.
  - `is_event_frozen(self, event_id: UUID) -> bool` — Check whether event_id has frozen_at set.
  - `get_event_audit_level(self, event_id: UUID) -> str` — Return configured audit_level for in-memory event.
  - `freeze_event(self, event_id: UUID) -> dict[str, Any] | None` — Mark in-memory event as FROZEN.
  - `set_event_audit_level(self, event_id: UUID, level: str) -> dict[str, Any] | None` — Update audit_level for in-memory event.
  - `get_my_profile(self, gid: UUID) -> dict[str, Any]` — Return own metadata and strictly visible_to_subject=True facts.
  - `get_event_allowed_roles(self, event_id: UUID) -> list[str]` — Read declared event_roles from module manifest in memory.
  - `assign_event_role(self, event_id: UUID, user_id: UUID, role_code: str, scope: dict[str, Any], granted_by: UUID) -> dict[str, Any]` — Store local role assignment in memory.
  - `search_subjects_pick(self, session_id: UUID, query: str, masked: bool, limit: int) -> list[dict[str, Any]]` — Filter in-memory subjects by query and mint session-bound pick_uid.
  - `resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None` — Resolve session-bound pick_uid to internal gid.
  - `manual_add_subject(self, event_id: UUID, gid: UUID) -> str` — Allocate or reuse local_id for manual override.
  - `merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int` — Re-link in-memory facts from loser_gid to winner_gid and mark loser MERGED.
  - `list_events(self) -> list[dict[str, Any]]` — Return all in-memory events formatted for Admin UI.
  - `create_event(self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]) -> dict[str, Any]` — Insert a new in-memory event.
  - `list_modules(self) -> list[dict[str, Any]]` — Return registered in-memory modules.
  - `list_my_events(self, gid: UUID) -> list[dict[str, Any]]` — Return events where gid has an id_map entry.
  - `query_cohort_blind(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[BlindSubjectRecord]` — Filter in-memory subjects and mint deterministic pairwise local_id per event.
  - `resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Translate event-scoped local_id back to internal gid.
  - `write_fact(self, gid: UUID, event_id: UUID, field_key: str, value: Any, idempotency_key: str, created_by: str) -> bool` — Record fact idempotently with grade_at_event snapshot.
  - `query_facts(self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str) -> dict[str, dict[str, Any]]` — Return facts visible to requester_module keyed by local_id.
  - `enqueue_delivery_ticket(self, gid: UUID, event_id: UUID, template_id: str, flat_vars: dict[str, Any], idempotency_key: str) -> UUID` — Store one-time delivery ticket idempotently.
  - `register_file_slot(self, file_class: str, owner_gid: UUID, event_id: UUID, mime_type: str, size_bytes: int, ttl_days: int | None) -> UUID` — Register opaque file_id in memory.

## `src/core/log_port.py`
Sanitized, hash-chained Log Port stream for local collectors and external auditors.

- **`sanitize_meta(value: Any) -> Any`** — Recursively mask sensitive keys, emails, and phone numbers before emitting log events.
- **`compute_entry_hash(ts_iso: str, event_id: str, actor: str, action: str, target: str, status: str, meta: dict[str, Any], prev_hash: str) -> str`** — Compute deterministic SHA-256 hash linking a log event to its predecessor.
- **`verify_log_chain(events: list[LogPortEvent]) -> bool`** — Verify SHA-256 integrity chain across an ordered sequence of LogPortEvent records.
- **class `LogPortEmitter`** — Non-blocking hash-chained JSONL broadcaster exposing a local TCP stream.
  - `emit(self, actor: str, action: str, target: str, status: Literal['ALLOW', 'DENY', 'ERROR'], meta: dict[str, Any] | None) -> LogPortEvent` — Sanitize actor and meta, link SHA-256 hash chain, and broadcast JSONL to subscribers.
  - `recent_events(self) -> list[LogPortEvent]` — Return a snapshot copy of recent sanitized, hash-chained events.
  - `start_tcp_server(self) -> None` — Start local TCP broadcast server so log-collector or auditor can subscribe to JSONL.
  - `stop_tcp_server(self) -> None` — Gracefully close the Log Port TCP server.

## `src/core/manifest_gate.py`
Deny-by-default manifest authorization gate for every module API call.

- **class `ManifestDeniedError`** — Raised whenever a module attempts an action not explicitly permitted by its manifest.
- **class `ModulePrincipal`** — Authenticated module identity with its immutable registered manifest.
- **class `ManifestGate`** — Enforces deny-by-default rules from manifest.yaml and logs every decision to Log Port.
  - `assert_cohort_query(self, principal: ModulePrincipal, filters: dict[str, Any], fields: list[str]) -> None` — Verify that every filter key and requested field is explicitly allowed and non-PII.
  - `assert_fact_write(self, principal: ModulePrincipal, field_key: str) -> None` — Verify that field_key belongs to mod.<module_id>.* and is declared in manifest.
  - `assert_notify_template(self, principal: ModulePrincipal, template_id: str) -> None` — Verify that template_id is in drivers.notifications.allowed_templates.
  - `assert_file_class(self, principal: ModulePrincipal, file_class: str) -> None` — Verify that file_class (pii_vault or event_ttl) is allowed in manifest.
  - `assert_blanks_render(self, principal: ModulePrincipal) -> None` — Verify that module is allowed to request blank rendering via Blanks Driver.

## `src/drivers/__init__.py`
Layer 2: Privileged Shell Drivers (Notifier, File Vault, Blanks/Export).


## `src/drivers/blanks.py`
Privileged Blanks & Export Driver: anti-injection CSV export and escaped printable HTML blanks.

- **`sanitize_csv_cell(value: Any) -> str`** — Neutralize CSV/Excel Formula Injection by prefixing dangerous leading characters with '.
- **`export_safe_csv(columns: list[str], rows: list[dict[str, Any]]) -> bytes`** — Export tabular rows to UTF-8-BOM CSV with every cell protected against Formula Injection.
- **`render_named_html_blanks(event_title: str, template_title: str, records: list[dict[str, Any]]) -> str`** — Render strictly HTML-escaped printable named blanks (zero SSTI / XSS risk).

## `src/drivers/file_vault.py`
Two-class centralized File Vault Driver (Class 1: AEAD PII Vault, Class 2: Event TTL cache).

- **class `FileExpiredError`** — Raised when an event_ttl file has passed its expiration timestamp.
- **class `FileVaultDriver`** — Stores Class 1 PII files encrypted at-rest (AES-256-GCM) and manages Class 2 TTL expiry.
  - `store_file(self, file_id: str, file_class: Literal['pii_vault', 'event_ttl'], content: bytes, expires_at: datetime | None) -> Path` — Save file bytes under opaque file_id (no original filename); encrypt if pii_vault.
  - `read_file(self, file_id: str, file_class: Literal['pii_vault', 'event_ttl'], now: datetime | None) -> bytes` — Decrypt and return a Class 1 file, or return a non-expired Class 2 file.
  - `purge_expired(self, now: datetime | None) -> int` — Delete expired Class 2 (event_ttl) files; Class 1 (pii_vault) files are never purged.

## `src/drivers/log_collector.py`
Local rotating log collector subscribing to Core Log Port with optional external auditor.

- **class `RotatingLogSink`** — Append-only JSONL file writer with strict byte-size rotation to cap disk usage.
  - `write_line(self, jsonl_line: str) -> None` — Append one JSONL line and rotate files whenever active_file exceeds max_bytes.
- **class `LogCollectorClient`** — Async TCP subscriber to Core Log Port with automatic reconnect and external auditor relay.
  - `handle_line(self, line: str, http_client: httpx.AsyncClient | None) -> None` — Persist line locally and forward to external auditor if configured.
  - `run_forever(self, retry_delay_sec: float) -> None` — Connect to Core Log Port and stream lines indefinitely with auto-reconnect.
- **`main() -> int`** — CLI entrypoint for the log-collector Docker service.

## `src/drivers/notifier.py`
Privileged Notifier Driver: flat {{var}} templates, channel fallback (TG/MAX/Email), backoff.

- **class `TemplateSecurityError`** — Raised if a notification template contains disallowed logic or expressions.
- **`render_flat_template(template_body: str, flat_vars: dict[str, Any]) -> str`** — Render strictly logicless {{var}} placeholders without eval or attribute access.
- **class `ChannelTransport`** — Minimal transport interface for Telegram, MAX, or Email delivery adapters.
  - `send(self, recipient_address: str, text: str) -> None` — Deliver rendered text to recipient_address or raise an exception on failure.
- **class `DeliveryOutcome`** — Result of one notification delivery attempt across prioritized channels.
- **class `NotifierDriver`** — Dispatches one-time delivery tickets across prioritized channels with exponential backoff.
  - `dispatch_ticket(self, contact_map: dict[str, str], channel_priority: list[str], template_id: str, flat_vars: dict[str, Any], attempt: int) -> DeliveryOutcome` — Render flat template and try available channels in order without logging raw contacts.

## `src/modules/__init__.py`
Layer 3: Independent Event Modules (zero direct DB or PII access).


## `src/modules/probnik/__init__.py`
Reference Event Module #1: Written Practice Exam (Probnik) using blind local_id only.


## `src/modules/probnik/client.py`
HTTP API client for independent event modules — zero direct imports of Core DB or Drivers.

- **class `CoreApiClient`** — Thin async HTTP client communicating strictly with the 9 narrow Core API endpoints.
  - `query_cohort(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[dict[str, Any]]` — Fetch blind local_id records matching manifest-permitted filters.
  - `write_facts(self, event_id: UUID, items: list[dict[str, Any]]) -> dict[str, Any]` — Submit batch of append-only facts for local_id values.
  - `notify(self, event_id: UUID, local_ids: list[str], template_id: str, flat_vars: dict[str, Any], idempotency_prefix: str) -> dict[str, Any]` — Request Core to enqueue template notifications via Notifier Driver.

## `src/modules/probnik/service.py`
Reference 4-step workflow for Probnik module: invite -> register -> RSVP -> grade.

- **class `LocalParticipation`** — Module-local participation state keyed strictly by blind local_id.
- **class `ProbnikModuleService`** — Self-contained event logic for Probnik operating solely on local_id via CoreApiClient.
  - `invite_cohort(self, event_id: UUID, grade: int, region: str | None) -> list[str]` — Step 1: Pull blind local_id cohort from Core and enqueue invitation pings.
  - `register_slot(self, local_id: str, slot_time: str) -> LocalParticipation` — Step 2: Record participant's chosen time slot from the declarative registration form.
  - `confirm_rsvp(self, local_id: str, going: bool) -> LocalParticipation` — Step 3: Record RSVP confirmation or decline before the exam day.
  - `grade_and_publish(self, event_id: UUID, scores: dict[str, float]) -> dict[str, object]` — Step 4: Push final scores and attendance facts to Core and notify graded participants.

## `src/ui/__init__.py`
Thin Unified Web UI (SSR form renderer from declarative JSON schemas).


## `src/ui/form_renderer.py`
Universal strictly-escaped HTML form renderer for declarative form.schema.json files.

- **`render_form_html(form_schema: dict[str, Any], submit_url: str) -> str`** — Render any valid form.schema.json into a clean, XSS-safe HTML5 form.

## `src/ui/router.py`
Thin Unified Web Portal router (Jinja2 SSR + HTMX) over Minimal Core.

- **`build_ui_router(store: CoreStore, log_port: LogPortEmitter, cookie_secure: bool) -> APIRouter`** — Create SSR/HTMX portal router bound to CoreStore and LogPortEmitter.

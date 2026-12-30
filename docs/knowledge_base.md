# Библиотека знаний (Auto-Generated from AST)

Файл генерируется автоматически скриптом `scripts/build_kb.py`. Не редактируйте вручную.

## `src/__init__.py`
Root package for the Olympiad Contingent System.


## `src/core/__init__.py`
Layer 1: Minimal Core (Auth, Manifest Gate, gid<->local_id, SQL Gate, Log Port).


## `src/core/app.py`
FastAPI entrypoint for Minimal Core (9 narrow endpoints + Log Port).

- **`sync_builtin_modules(store: CoreStore, modules_dir: Path | None) -> int`** — Idempotently register all built-in module manifests from src/modules/*/manifest.yaml.
- **`create_app(store: CoreStore | None, log_port: LogPortEmitter | None, start_tcp_log_port: bool, cookie_secure: bool, cookie_domain: str | None, auto_sync_builtin_modules: bool | None, pii_cipher: PiiCipher | None) -> FastAPI`** — Assemble Minimal Core FastAPI app with explicit dependencies (testable without Postgres).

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
- **class `AuthIntrospectRequest`** — External Layer-3 service request to verify a browser session cookie without touching PII.
- **class `AuthIntrospectResponse`** — Blind session identity returned to an external service (never exposes gid or PII).
- **class `SsoTicketRequest`** — Authenticated human request to mint a short-lived single-use SSO ticket for an external module.
- **class `SsoTicketResponse`** — Short-lived single-use SSO ticket handed to the browser for cross-domain redirect.
- **class `SsoExchangeRequest`** — External service request to exchange a one-time SSO ticket for blind user roles/local_id.

## `src/core/crypto.py`
AEAD encryption for pii_vault, password scrypt hashing, and API key digests.

- **class `PiiCipher`** — AES-256-GCM cipher and HMAC identity hasher for isolated pii_vault storage.
  - `encrypt_pii(self, payload: dict[str, Any], aad_gid: str) -> tuple[bytes, bytes]` — Encrypt a PII dictionary bound to its subject gid via AAD; return (ciphertext, nonce).
  - `decrypt_pii(self, ciphertext: bytes, nonce: bytes, aad_gid: str) -> dict[str, Any]` — Decrypt a pii_vault record and verify integrity against its subject gid AAD.
  - `identity_hash(self, normalized_identity: str) -> bytes` — Compute deterministic HMAC-SHA256 for deduplication without exposing raw PII.
  - `encrypt_secret(self, plaintext: str, purpose: str) -> str` — Encrypt a single secret string with AES-256-GCM bound to its purpose via AAD.
  - `decrypt_secret(self, token: str, purpose: str) -> str` — Decrypt a secret string previously produced by encrypt_secret.
- **`mask_secret_hint(plaintext: str) -> str`** — Return a safe masked preview hint (last 4 chars) for UI display without exposing the secret.
- **`hash_api_key(raw_key: str) -> str`** — Return hex SHA-256 digest of a high-entropy module API key.
- **`verify_api_key(raw_key: str, expected_hash: str) -> bool`** — Constant-time verification of a module API key against its stored SHA-256 hash.
- **`hash_password(password: str) -> str`** — Hash a human user password using stdlib scrypt with a random 16-byte salt.
- **`verify_password(password: str, stored_hash: str) -> bool`** — Verify a human password against a stored scrypt hash in constant time.

## `src/core/db.py`
Narrow CoreStore protocol, PostgreSQL asyncpg adapter, and InMemory store for testing.

- **`compute_camp_social_scores(entries: list[dict[str, Any]], base_score: int) -> dict[str, int]`** — Compute social rating score per local_id starting from base_score (default 100) using active entries.
- **class `HumanPrincipal`** — Authenticated human user identity resolved from session or credentials.
- **class `CoreStore`** — Minimal data-access interface separating Core HTTP routes from storage details.
  - `authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None` — Verify credentials and create a new session.
  - `resolve_session(self, session_id: UUID) -> HumanPrincipal | None` — Look up an active, non-expired human session.
  - `revoke_session(self, session_id: UUID) -> None` — Revoke an active human session on logout.
  - `change_own_password(self, user_id: UUID, current_password: str, new_password: str) -> tuple[bool, int]` — Verify current password, update hash, and revoke other active sessions. Returns (ok, revoked_count).
  - `admin_reset_user_password(self, user_id: UUID, new_password: str) -> tuple[str | None, int]` — Replace password hash for user_id and revoke all active sessions. Returns (login, revoked_count).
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
  - `search_subjects_pick(self, session_id: UUID, query: str, masked: bool, limit: int, pii_cipher: Any) -> list[dict[str, Any]]` — Search subjects by decrypted full_name/login/region/grade returning stable session-bound pick_uid.
  - `resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None` — Translate a session-scoped pick_uid back to internal gid inside Core.
  - `manual_add_subject(self, event_id: UUID, gid: UUID) -> str` — Bind gid to event_id in core.id_map and return its local_id.
  - `merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int` — Non-destructively merge loser_gid into winner_gid and return moved fact count.
  - `list_events(self) -> list[dict[str, Any]]` — List all events ordered by creation time descending.
  - `create_event(self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]) -> dict[str, Any]` — Create a new event instance under a registered module.
  - `toggle_event_archived(self, event_id: UUID, archived: bool) -> dict[str, Any] | None` — Set or clear the archived flag on an event in config_json.
  - `search_users_admin(self, query: str, status_filter: str, limit: int, pii_cipher: Any | None, role_filter: str, school_filter: str, grade_filter: str, region_filter: str) -> list[dict[str, Any]]` — Search user accounts by FIO, login, status, role, school, grade, or region.
  - `get_subject_profile_fields(self, gid: UUID, pii_cipher: Any) -> dict[str, str]` — Return decrypted standard profile card fields for pre-filling camp questionnaire forms.
  - `register_module(self, manifest: dict[str, Any], api_key_hash: str) -> None` — Register or update a module manifest and its declared writes in module_registry.
  - `list_modules(self) -> list[dict[str, Any]]` — List active registered modules with their display_name and manifest.
  - `list_my_events(self, gid: UUID) -> list[dict[str, Any]]` — List events where gid is registered in core.id_map.
  - `query_cohort_blind(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[BlindSubjectRecord]` — Filter subjects, allocate pairwise local_id per event, and return non-PII fields.
  - `resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Translate event-scoped local_id back to internal gid (stays inside Core).
  - `write_fact(self, gid: UUID, event_id: UUID, field_key: str, value: Any, idempotency_key: str, created_by: str) -> bool` — Append a fact row idempotently with grade_at_event snapshot.
  - `query_facts(self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str) -> dict[str, dict[str, Any]]` — Return visible facts keyed by local_id for requester_module.
  - `enqueue_delivery_ticket(self, gid: UUID, event_id: UUID, template_id: str, flat_vars: dict[str, Any], idempotency_key: str) -> UUID` — Insert a one-time delivery ticket for Notifier Driver.
  - `register_file_slot(self, file_class: str, owner_gid: UUID, event_id: UUID, mime_type: str, size_bytes: int, ttl_days: int | None) -> UUID` — Register a pending file slot in core.file_registry and return opaque file_id.
  - `get_site_settings(self) -> dict[str, Any]` — Return portal UI settings merged with safe defaults.
  - `update_site_settings(self, updates: dict[str, Any]) -> dict[str, Any]` — Persist one or more portal UI settings keys.
  - `create_invite(self, label: str, preset_global_role: str, preset_event_id: UUID | None, preset_event_role: str | None, max_uses: int | None, requires_approval: bool, expires_hours: int | None, created_by: UUID | None, link_to_subject_gid: UUID | None, link_relation_type: str | None) -> dict[str, Any]` — Create a single-use or multi-use invite link with optional TTL and approval flag.
  - `list_invites(self) -> list[dict[str, Any]]` — List all invites ordered newest first.
  - `revoke_invite(self, code: str) -> bool` — Immediately revoke an invite code so no further registrations can use it.
  - `register_user(self, login: str, password: str, grade: int | None, region: str | None, invite_code: str | None) -> dict[str, Any]` — Register a new user respecting registration_mode and invite constraints.
  - `list_users_admin(self) -> list[dict[str, Any]]` — List user accounts for admin lifecycle management (never exposes gid or PII).
  - `set_user_status(self, user_id: UUID, status_val: str) -> bool` — Change account status (ACTIVE, PENDING, BLOCKED) and revoke sessions on block.
  - `set_user_global_role(self, user_id: UUID, role_code: str, action: str) -> list[str]` — Add or remove a global role for user_id and return updated sorted roles.
  - `delete_user_if_clean(self, user_id: UUID) -> tuple[bool, str]` — Delete user only if they have zero facts/files; otherwise advise BLOCKED.
  - `introspect_session_for_module(self, session_id: UUID, module_id: str, event_id: UUID | None) -> dict[str, Any]` — Verify browser session for an external Layer-3 service returning only blind roles/local_id.
  - `issue_sso_ticket(self, user_id: UUID, module_id: str, ttl_seconds: int) -> str` — Mint a short-lived single-use SSO ticket for cross-domain external service login.
  - `exchange_sso_ticket(self, ticket: str, module_id: str, event_id: UUID | None) -> dict[str, Any]` — Consume a single-use SSO ticket and return blind roles/local_id for module_id.
  - `list_subjects_for_import(self) -> list[dict[str, Any]]` — Return in-memory candidate list (gid, login, full_name, grade, region) for tabular matching.
  - `record_import_batch(self, event_id: UUID | None, field_key: str, filename: str, total_rows: int, matched_rows: int, rejected_rows: int, created_by: UUID | None) -> UUID` — Record an audited import batch summary.
  - `list_import_batches(self) -> list[dict[str, Any]]` — List recent tabular import batches newest first.
  - `select_camp_by_rating(self, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None) -> int` — Select subjects with latest metric_key >= min_score into camp_applications (SELECTED).
  - `add_camp_application(self, event_id: UUID, gid: UUID, source: str) -> dict[str, Any]` — Bind gid to camp event and ensure a camp_applications row exists.
  - `list_camp_applications(self, event_id: UUID, pii_cipher: Any) -> list[dict[str, Any]]` — List camp applications keyed by local_id (never exposes raw gid to UI).
  - `get_my_camp_application(self, event_id: UUID, gid: UUID) -> dict[str, Any] | None` — Return student's own camp application status, questionnaire, and docs.
  - `send_camp_invitations(self, event_id: UUID, portal_url: str, deadline_text: str) -> int` — Transition SELECTED -> INVITED and enqueue camp_invite delivery tickets.
  - `send_camp_reminders(self, event_id: UUID, stale_hours: int, portal_url: str) -> int` — Transition stale INVITED (> stale_hours) -> REMINDED and enqueue camp_reminder tickets.
  - `submit_camp_student_data(self, event_id: UUID, gid: UUID, action: str, questionnaire: dict[str, Any], docs: dict[str, Any]) -> dict[str, Any] | None` — Save student's camp questionnaire/docs (DOCS_UPLOADED) or decline (DECLINED).
  - `moderate_camp_application(self, event_id: UUID, local_id: str, decision: str, comment: str, portal_url: str) -> dict[str, Any] | None` — Approve (CONFIRMED) or reject (DOCS_REJECTED) student's camp docs and enqueue notification.
  - `request_camp_status_change(self, event_id: UUID, gid: UUID, requested_action: str, reason: str) -> dict[str, Any] | None` — Record an explicit student request to change participation status (decline after confirm or restore after decline).
  - `resolve_camp_status_change(self, event_id: UUID, local_id: str, decision: str, comment: str) -> dict[str, Any] | None` — Approve or reject a pending student participation status change request.
  - `promote_academic_year(self) -> dict[str, int]` — Increment grade (+1) for active students (<11) and mark 11th graders as GRADUATED.
  - `bulk_import_students(self, records: list[dict[str, Any]], default_role: str, pii_cipher: Any) -> list[dict[str, Any]]` — Create or update a batch of student subjects + user accounts + optional encrypted PII.
  - `set_camp_operational_status(self, event_id: UUID, local_id: str, status_val: str, comment: str) -> dict[str, Any] | None` — Update operational status on camp (CHECKED_IN, DEPARTED, CONFIRMED, DECLINED).
  - `record_camp_score(self, event_id: UUID, local_id: str, tour_key: str, score: float, actor_user_id: UUID | None) -> dict[str, Any] | None` — Record an internal camp test score into core.facts under mod.camp_training.<tour_key>.
  - `list_camp_scores(self, event_id: UUID) -> dict[str, dict[str, Any]]` — Return recorded internal camp scores and totals keyed by local_id.
  - `list_event_staff(self, event_id: UUID) -> list[dict[str, Any]]` — List staff/teachers/jury assigned to a specific event.
  - `remove_event_role(self, event_id: UUID, user_id: UUID, role_code: str) -> bool` — Remove a staff event role assignment.
  - `has_event_role(self, user_id: UUID, event_id: UUID, allowed_roles: set[str] | None) -> bool` — Return True if user_id holds an event role (optionally within allowed_roles) on event_id.
  - `list_staff_events(self, user_id: UUID) -> list[dict[str, Any]]` — List events where user_id is assigned a staff/curator/coach/jury role.
  - `get_event_info(self, event_id: UUID) -> dict[str, str]` — Return participant memo fields (dates, location, packing_list, contacts, notes) from event config_json.
  - `update_event_info(self, event_id: UUID, info: dict[str, str]) -> dict[str, str] | None` — Persist participant memo fields inside core.events.config_json['info'].
  - `register_file_record(self, file_id: UUID, file_class: str, owner_gid: UUID, event_id: UUID, storage_key: str, mime_type: str, size_bytes: int, is_encrypted: bool, key_version: int | None, ttl_days: int | None) -> UUID` — Persist an already-stored FileVaultDriver object record in core.file_registry.
  - `get_file_record(self, file_id: UUID) -> dict[str, Any] | None` — Fetch metadata for an uploaded file from core.file_registry by file_id.
  - `find_reusable_student_docs(self, gid: UUID, reusable_keys: list[str], exclude_event_id: UUID | None) -> dict[str, dict[str, Any]]` — Find most recent valid previously uploaded files for this student matching reusable_keys.
  - `is_file_linked_to_camp(self, event_id: UUID, file_id: UUID, owner_gid: UUID | None) -> bool` — Return True if file_id is linked in a camp application's docs_json for event_id.
  - `get_field_descriptions(self) -> dict[str, str]` — Return mapping of field_key -> human-readable Russian description from core.field_registry.
  - `list_available_rating_metrics(self) -> list[dict[str, Any]]` — List conducted numeric rating/score metrics ordered by recency with human-readable labels.
  - `preview_camp_by_rating(self, session_id: UUID, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None, pii_cipher: Any) -> list[dict[str, Any]]` — Preview candidates meeting metric_key >= min_score (excluding already added) with stable pick_uid.
  - `get_camp_headcount(self, event_id: UUID, pii_cipher: Any) -> dict[str, Any]` — Compute current on-site headcount (students + staff) and day-by-day meal forecast.
  - `update_camp_headcount_dates(self, event_id: UUID, start_date: str, end_date: str) -> bool` — Set forecast date window for camp headcount/meals.
  - `update_camp_headcount_person(self, event_id: UUID, kind: str, person_key: str, payload: dict[str, Any]) -> bool` — Update arrival/departure schedule, on-site status, and dietary note for a student or staff member.
  - `get_camp_schedule(self, event_id: UUID) -> list[dict[str, Any]]` — Return day-by-day camp lesson schedule slots from event config_json.
  - `upsert_camp_schedule_slot(self, event_id: UUID, day: str, time_range: str, group_name: str, subject: str, teacher: str, room: str, note: str, slot_id: str) -> dict[str, Any]` — Create or update a camp schedule slot in event config_json.
  - `delete_camp_schedule_slot(self, event_id: UUID, slot_id: str) -> bool` — Delete a camp schedule slot by slot_id.
  - `list_camp_groups(self, event_id: UUID) -> list[dict[str, Any]]` — List defined study groups for a camp event.
  - `save_camp_group(self, event_id: UUID, name: str, curator: str, room: str, note: str, group_id: str) -> dict[str, Any]` — Create or update a study group definition in camp config_json.
  - `delete_camp_group(self, event_id: UUID, group_id: str) -> bool` — Delete a study group definition by group_id.
  - `resolve_local_id_to_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Resolve an event-scoped local_id back to its global subject gid.
  - `user_has_event_access_to_subject(self, user_id: UUID, gid: UUID) -> bool` — Return True if user_id is assigned as staff on any event where gid participates.
  - `get_student_dossier(self, gid: UUID, pii_cipher: Any, include_full: bool) -> dict[str, Any] | None` — Build a brief or full student dossier including events, scores, parents, and (when full) roommate history.
  - `update_student_pii_card(self, gid: UUID, updates: dict[str, Any], grade: int | None, region: str | None, pii_cipher: Any) -> bool` — Merge updated PII fields into pii_vault and optionally update subject grade and region.
  - `update_event_settings(self, event_id: UUID, start_date: str, end_date: str, dates_label: str, metric_key: str, title: str) -> bool` — Update event title, dates, and optional default metric key.
  - `get_work_tasks_and_scores(self, event_id: UUID) -> dict[str, Any]` — Return configured tasks (with max scores), per-participant task scores, and default metric key for a work event.
  - `save_work_tasks(self, event_id: UUID, tasks: list[dict[str, Any]], metric_key: str) -> None` — Save task definitions (label, max_score) and optional metric_key into work event config_json.
  - `add_work_task(self, event_id: UUID, label: str, max_score: float) -> dict[str, Any]` — Append a single task column to a work event.
  - `set_work_task_score(self, event_id: UUID, local_id: str, task_id: str, score: float | None, actor: str) -> dict[str, Any]` — Set a participant's score on a specific task, recompute total, and sync total to core.facts.
  - `get_event_config(self, event_id: UUID) -> dict[str, Any]` — Return raw JSON config dict for an event (core primitive for decoupled modules).
  - `save_event_config(self, event_id: UUID, cfg: dict[str, Any]) -> None` — Persist raw JSON config dict for an event (core primitive for decoupled modules).
  - `migrate_module_id(self, old_module_id: str, new_module_id: str) -> dict[str, int]` — Idempotently migrate events, field_registry, facts, configs, and settings from old_module_id to new_module_id.
  - `get_camp_timetable(self, event_id: UUID) -> dict[str, Any]` — Return template-driven matrix timetable (days -> rows -> group cells) for a camp.
  - `init_camp_timetable_day(self, event_id: UUID, day_key: str, day_label: str, pairs_count: int, pair_times: list[str] | None) -> dict[str, Any]` — Initialize or reset a camp timetable day from the customizable pair & regime template.
  - `update_camp_timetable_cell(self, event_id: UUID, day_key: str, row_id: str, group_name: str, subject: str, teacher: str, room: str, span: int) -> dict[str, Any]` — Update one (row, group) cell with optional colspan in the camp timetable matrix.
  - `update_camp_timetable_row(self, event_id: UUID, day_key: str, row_id: str, kind: str, label: str, time_str: str, title: str, delete: bool, action: str, insert_at: int | None) -> bool` — Add, reorder, update, or delete a row in a camp timetable day.
  - `get_camp_plusnik(self, event_id: UUID) -> dict[str, Any]` — Return olympiad plusnik sheets and marks for a camp event.
  - `create_camp_plusnik_sheet(self, event_id: UUID, title: str, problems_count: int, group_name: str, problem_labels: list[str] | None, date_str: str, default_max: float, sheet_group_id: str) -> dict[str, Any]` — Create a new problem sheet inside the camp plusnik.
  - `add_camp_plusnik_problem(self, event_id: UUID, sheet_id: str, label: str, max_score: float) -> dict[str, Any] | None` — Append a new problem column to an existing plusnik sheet.
  - `set_camp_plusnik_mark(self, event_id: UUID, sheet_id: str, local_id: str, problem: str, mark: str, graded_by: str) -> dict[str, Any]` — Record a plusnik mark (+, +., ±, -., -, н, or numeric score) and sync sheet total to core.facts.
  - `toggle_camp_presence_day(self, event_id: UUID, kind: str, person_key: str, day_iso: str, present: bool | None, event_type: str, meal_pos: str) -> dict[str, Any]` — Wave 16 store method.
  - `record_camp_presence_event(self, event_id: UUID, kind: str, person_key: str, event_type: str, day_iso: str, meal_pos: str, reason: str, return_date: str, return_meal_pos: str, actor: str) -> dict[str, Any]` — Wave 16 store method.
  - `save_camp_plusnik_sheet_group(self, event_id: UUID, name: str, group_id: str, is_default: bool, delete: bool) -> list[dict[str, Any]]` — Wave 16 store method.
  - `update_camp_plusnik_sheet(self, event_id: UUID, sheet_id: str, title: str | None, sheet_group_id: str | None, study_group: str | None, date_str: str | None, default_max: float | None) -> dict[str, Any] | None` — Wave 16 store method.
  - `update_camp_plusnik_problem(self, event_id: UUID, sheet_id: str, problem_id: str, new_label: str, max_score: float | None) -> dict[str, Any] | None` — Wave 16 store method.
  - `bulk_assign_camp_group(self, event_id: UUID, local_ids: list[str], group_name: str) -> int` — Wave 16 store method.
  - `get_camp_group_history(self, event_id: UUID) -> dict[str, list[str]]` — Wave 16 store method.
  - `get_metric_scores_by_gid(self, field_key: str) -> dict[UUID, float]` — Wave 16 store method.
  - `toggle_camp_doc_original(self, event_id: UUID, local_id: str, doc_key: str, received: bool) -> dict[str, Any]` — Wave 16 store method.
  - `get_camp_doc_originals(self, event_id: UUID) -> dict[str, dict[str, Any]]` — Wave 16 store method.
  - `list_camp_surveys(self, event_id: UUID) -> list[dict[str, Any]]` — Wave 16 store method.
  - `create_camp_survey(self, event_id: UUID, title: str, audience: str) -> dict[str, Any]` — Wave 16 store method.
  - `update_camp_survey_questions(self, event_id: UUID, survey_id: str, questions: list[dict[str, Any]]) -> dict[str, Any] | None` — Wave 16 store method.
  - `send_camp_survey(self, event_id: UUID, survey_id: str) -> int` — Wave 16 store method.
  - `submit_camp_survey_response(self, event_id: UUID, survey_id: str, local_id: str, answers: dict[str, Any]) -> bool` — Wave 16 store method.
  - `list_camp_social_entries(self, event_id: UUID, local_id: str | None) -> list[dict[str, Any]]` — List camp social rating and remarks entries.
  - `add_camp_social_entry(self, event_id: UUID, local_id: str, kind: str, delta: int, reason: str, author_id: str, author_login: str) -> dict[str, Any]` — Append a new social rating or remark entry for a camp participant.
  - `cancel_camp_social_entry(self, event_id: UUID, entry_id: str, actor_login: str, restore: bool) -> bool` — Soft-cancel or restore a social rating entry.
  - `update_camp_social_delta(self, event_id: UUID, entry_id: str, delta: int) -> bool` — Update numeric delta on an existing social rating or remark entry.
  - `list_delivery_tickets(self, limit: int) -> list[dict[str, Any]]` — List recent notification delivery tickets for admin monitoring.
  - `get_delivery_ticket_stats(self) -> dict[str, int]` — Return counts of delivery tickets grouped by status.
  - `list_event_delivery_tickets(self, event_id: UUID, pii_cipher: Any, limit: int) -> list[dict[str, Any]]` — List delivery tickets (mailings log) for a specific event with recipient labels.
  - `cancel_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool` — Cancel a pending/retry delivery ticket so it will not be sent.
  - `retry_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool` — Reset a delivery ticket to PENDING for selective re-delivery.
  - `enqueue_camp_custom_mailing(self, event_id: UUID, title: str, body: str, audience: str, portal_url: str) -> int` — Enqueue custom announcement delivery tickets for matching camp participants.
  - `fetch_due_delivery_tickets(self, limit: int) -> list[dict[str, Any]]` — Fetch PENDING or RETRY delivery tickets whose next_retry_at <= NOW().
  - `update_delivery_ticket_status(self, ticket_id: UUID, status: str, channel_used: str | None, error: str | None, backoff_sec: int) -> None` — Update delivery ticket status, attempts, next_retry_at, and diagnostic metadata.
  - `get_subject_contacts(self, gid: UUID, pii_cipher: Any) -> dict[str, str]` — Decrypt subject PII card and return channel contact map (EMAIL, TG, VK, MAX).
  - `find_subject_by_messenger_id(self, channel: str, external_chat_id: str, pii_cipher: Any) -> dict[str, Any] | None` — Find subject record matching a bound Telegram chat_id or VK user_id.
  - `get_camp_permissions(self, event_id: UUID) -> dict[str, dict[str, str]]` — Wave 16 store method.
  - `update_camp_permissions(self, event_id: UUID, perms: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]` — Wave 16 store method.
  - `get_camp_base_token(self, event_id: UUID) -> str` — Wave 16 store method.
  - `rotate_camp_base_token(self, event_id: UUID, disable: bool) -> str` — Wave 16 store method.
  - `resolve_camp_by_base_token(self, token: str) -> dict[str, Any] | None` — Wave 16 store method.
  - `search_staff_candidates(self, query: str) -> list[dict[str, Any]]` — Wave 16 store method.
  - `get_camp_sheet(self, event_id: UUID, pii_cipher: Any) -> dict[str, Any]` — Return camp spreadsheet columns and participant rows with cells.
  - `add_camp_sheet_column(self, event_id: UUID, col_key: str, label: str, col_type: str, visible_to_student: bool, source_metric_key: str) -> dict[str, Any] | None` — Add a custom column to the camp sheet.
  - `remove_camp_sheet_column(self, event_id: UUID, col_key: str) -> bool` — Remove a custom column from the camp sheet.
  - `set_camp_sheet_cell(self, event_id: UUID, local_id: str, col_key: str, raw_value: str) -> dict[str, Any] | None` — Update a single cell in the camp sheet (and sync numeric cells to core.facts).
  - `bulk_import_camp_sheet(self, event_id: UUID, rows: list[dict[str, str]], pii_cipher: Any) -> dict[str, Any]` — Import pasted TSV/CSV or uploaded table rows into the camp sheet by FIO, login, or local_id.
  - `get_my_camp_sheet_visible(self, event_id: UUID, gid: UUID) -> list[dict[str, Any]]` — Return student-visible camp sheet column/value pairs for a participant.
  - `list_camp_announcements(self, event_id: UUID) -> list[dict[str, Any]]` — List announcements for a camp event (pinned first, newest first).
  - `publish_camp_announcement(self, event_id: UUID, title: str, body: str, pinned: bool, audience: str, author_login: str, notify: bool, portal_url: str) -> dict[str, Any] | None` — Publish an announcement in camp config_json and optionally enqueue delivery_tickets.
  - `toggle_pin_camp_announcement(self, event_id: UUID, ann_id: str) -> bool` — Toggle pinned flag on a camp announcement.
  - `delete_camp_announcement(self, event_id: UUID, ann_id: str) -> bool` — Delete a camp announcement by ID.
  - `list_my_camp_announcements(self, gid: UUID, event_id: UUID | None) -> list[dict[str, Any]]` — List camp announcements visible to a specific student based on their camp application status.
  - `get_camp_form_config(self, event_id: UUID) -> dict[str, Any]` — Return customizable questionnaire fields & required documents for a camp event.
  - `update_camp_form_config(self, event_id: UUID, form_config: dict[str, Any]) -> dict[str, Any] | None` — Persist customized questionnaire fields & document slots in core.events.config_json['form_schema'].
  - `list_event_participants(self, event_id: UUID, pii_cipher: Any) -> list[dict[str, Any]]` — List all participants enrolled in any event with their recorded facts/scores.
  - `record_event_score(self, event_id: UUID, local_id: str, field_key: str, score: float, actor_user_id: UUID | None, description: str) -> dict[str, Any] | None` — Record a numeric score fact for an event participant by local_id.
  - `get_rating_config(self, event_id: UUID) -> dict[str, Any]` — Return weighted rating configuration (components & output_field_key) stored in event config_json.
  - `update_rating_config(self, event_id: UUID, rating_cfg: dict[str, Any]) -> dict[str, Any] | None` — Persist weighted rating configuration in core.events.config_json['weights'].
  - `compute_weighted_rating(self, event_id: UUID, actor_user_id: UUID | None, pii_cipher: Any, persist: bool) -> dict[str, Any] | None` — Compute weighted rating leaderboard and optionally persist totals into core.facts & field_registry.
- **class `PostgresCoreStore`** — PostgreSQL 16 implementation using pure parameterized asyncpg SQL (no ORM).
  - `connect(self) -> None` — Open the asyncpg connection pool.
  - `close(self) -> None` — Close the asyncpg connection pool.
  - `authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None` — Check scrypt password hash and insert a session row.
  - `resolve_session(self, session_id: UUID) -> HumanPrincipal | None` — Fetch active human principal for an HttpOnly session cookie.
  - `revoke_session(self, session_id: UUID) -> None` — Mark a session as revoked in PostgreSQL core.sessions.
  - `change_own_password(self, user_id: UUID, current_password: str, new_password: str) -> tuple[bool, int]` — Verify current scrypt hash, update password, and revoke other active sessions in Postgres.
  - `admin_reset_user_password(self, user_id: UUID, new_password: str) -> tuple[str | None, int]` — Overwrite user password hash and revoke all active sessions in Postgres.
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
  - `search_subjects_pick(self, session_id: UUID, query: str, masked: bool, limit: int, pii_cipher: Any) -> list[dict[str, Any]]` — Filter active subjects by decrypted full_name, login, region, or grade with stable pick_uid.
  - `resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None` — Resolve session-bound pick_uid back to internal gid.
  - `manual_add_subject(self, event_id: UUID, gid: UUID) -> str` — Allocate or reuse local_id in core.id_map for manual cohort addition.
  - `merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int` — Re-link facts, files, and relations from loser_gid to winner_gid in one ACID transaction.
  - `list_events(self) -> list[dict[str, Any]]` — Fetch all events for the Admin console including dates and archive flag.
  - `toggle_event_archived(self, event_id: UUID, archived: bool) -> dict[str, Any] | None` — Set or clear the archived flag in event config_json and return the updated event.
  - `create_event(self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]) -> dict[str, Any]` — Insert a new event instance in core.events.
  - `register_module(self, manifest: dict[str, Any], api_key_hash: str) -> None` — Register a module manifest in Postgres module_registry and register its field writes.
  - `list_modules(self) -> list[dict[str, Any]]` — Fetch active registered modules.
  - `list_my_events(self, gid: UUID) -> list[dict[str, Any]]` — Fetch events linked to gid via core.id_map, enriched with camp application_status.
  - `query_cohort_blind(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[BlindSubjectRecord]` — Select matching core.subjects, mint/reuse pairwise local_id, and return allowed fields.
  - `resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Resolve local_id to internal gid within event_id.
  - `write_fact(self, gid: UUID, event_id: UUID, field_key: str, value: Any, idempotency_key: str, created_by: str) -> bool` — Append fact row with grade_at_event snapshot; ignore duplicate idempotency_key.
  - `query_facts(self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str) -> dict[str, dict[str, Any]]` — Read latest non-superseded facts permitted for requester_module.
  - `enqueue_delivery_ticket(self, gid: UUID, event_id: UUID, template_id: str, flat_vars: dict[str, Any], idempotency_key: str) -> UUID` — Create a one-time delivery ticket idempotently.
  - `register_file_slot(self, file_class: str, owner_gid: UUID, event_id: UUID, mime_type: str, size_bytes: int, ttl_days: int | None) -> UUID` — Register file metadata in core.file_registry and return opaque file_id.
  - `get_site_settings(self) -> dict[str, Any]` — Load site settings from core.site_settings merged with defaults.
  - `update_site_settings(self, updates: dict[str, Any]) -> dict[str, Any]` — Upsert allowed site settings keys into core.site_settings.
  - `create_invite(self, label: str, preset_global_role: str, preset_event_id: UUID | None, preset_event_role: str | None, max_uses: int | None, requires_approval: bool, expires_hours: int | None, created_by: UUID | None, link_to_subject_gid: UUID | None, link_relation_type: str | None) -> dict[str, Any]` — Insert a new invite row into core.invites.
  - `list_invites(self) -> list[dict[str, Any]]` — List invites ordered newest first.
  - `revoke_invite(self, code: str) -> bool` — Mark invite as revoked.
  - `register_user(self, login: str, password: str, grade: int | None, region: str | None, invite_code: str | None) -> dict[str, Any]` — Register a new user obeying site registration_mode and invite rules.
  - `list_users_admin(self) -> list[dict[str, Any]]` — List human accounts with roles and status (no gid, no PII).
  - `search_users_admin(self, query: str, status_filter: str, limit: int, pii_cipher: Any | None, role_filter: str, school_filter: str, grade_filter: str, region_filter: str) -> list[dict[str, Any]]` — Search human accounts by login, FIO, status, role, school, grade, or region.
  - `get_subject_profile_fields(self, gid: UUID, pii_cipher: Any) -> dict[str, str]` — Return decrypted standard profile card fields for a subject in Postgres.
  - `set_user_status(self, user_id: UUID, status_val: str) -> bool` — Update user status and revoke active sessions if BLOCKED or PENDING.
  - `set_user_global_role(self, user_id: UUID, role_code: str, action: str) -> list[str]` — Add or remove a global role for user_id.
  - `delete_user_if_clean(self, user_id: UUID) -> tuple[bool, str]` — Delete user only if they have zero facts and zero files.
  - `introspect_session_for_module(self, session_id: UUID, module_id: str, event_id: UUID | None) -> dict[str, Any]` — Verify session cookie for an external Layer-3 service (zero gid/PII).
  - `issue_sso_ticket(self, user_id: UUID, module_id: str, ttl_seconds: int) -> str` — Create a 30-second single-use SSO ticket for module_id.
  - `exchange_sso_ticket(self, ticket: str, module_id: str, event_id: UUID | None) -> dict[str, Any]` — Atomically consume a single-use SSO ticket and return blind user identity.
  - `list_subjects_for_import(self) -> list[dict[str, Any]]` — Load subjects joined with users for tabular matching in memory.
  - `record_import_batch(self, event_id: UUID | None, field_key: str, filename: str, total_rows: int, matched_rows: int, rejected_rows: int, created_by: UUID | None) -> UUID` — Insert tabular import audit batch into core.import_batches.
  - `list_import_batches(self) -> list[dict[str, Any]]` — Return recent import batches ordered newest first.
  - `select_camp_by_rating(self, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None) -> int` — Select subjects whose latest fact on metric_key >= min_score into SELECTED.
  - `add_camp_application(self, event_id: UUID, gid: UUID, source: str) -> dict[str, Any]` — Bind gid to camp event and ensure a camp_applications row exists.
  - `list_camp_applications(self, event_id: UUID, pii_cipher: Any) -> list[dict[str, Any]]` — List camp applications keyed by local_id without exposing raw gid (decrypts full_name when pii_cipher given).
  - `get_my_camp_application(self, event_id: UUID, gid: UUID) -> dict[str, Any] | None` — Fetch student's own camp application including participant memo from event config_json.
  - `send_camp_invitations(self, event_id: UUID, portal_url: str, deadline_text: str) -> int` — Transition SELECTED -> INVITED and enqueue camp_invite tickets.
  - `send_camp_reminders(self, event_id: UUID, stale_hours: int, portal_url: str) -> int` — Transition stale INVITED (> stale_hours) -> REMINDED and enqueue camp_reminder tickets.
  - `submit_camp_student_data(self, event_id: UUID, gid: UUID, action: str, questionnaire: dict[str, Any], docs: dict[str, Any]) -> dict[str, Any] | None` — Update student's camp questionnaire/docs (DOCS_UPLOADED) or decline (DECLINED).
  - `moderate_camp_application(self, event_id: UUID, local_id: str, decision: str, comment: str, portal_url: str) -> dict[str, Any] | None` — Approve (CONFIRMED) or reject (DOCS_REJECTED) a camp application by local_id.
  - `request_camp_status_change(self, event_id: UUID, gid: UUID, requested_action: str, reason: str) -> dict[str, Any] | None` — Store an explicit participation status-change request inside questionnaire_json without mutating frozen status.
  - `resolve_camp_status_change(self, event_id: UUID, local_id: str, decision: str, comment: str) -> dict[str, Any] | None` — Approve or reject a student's pending status change request and clear the request marker.
  - `promote_academic_year(self) -> dict[str, int]` — Advance grades by +1 and graduate 11th graders while preserving historical grade_at_event.
  - `bulk_import_students(self, records: list[dict[str, Any]], default_role: str, pii_cipher: Any) -> list[dict[str, Any]]` — Create or update a batch of student subjects + optional encrypted PII + accounts in Postgres.
  - `set_camp_operational_status(self, event_id: UUID, local_id: str, status_val: str, comment: str) -> dict[str, Any] | None` — Update operational status on camp (CHECKED_IN, DEPARTED, CONFIRMED, DECLINED).
  - `record_camp_score(self, event_id: UUID, local_id: str, tour_key: str, score: float, actor_user_id: UUID | None) -> dict[str, Any] | None` — Record an internal camp test score in core.facts under mod.camp_training.<tour_key>.
  - `list_camp_scores(self, event_id: UUID) -> dict[str, dict[str, Any]]` — Return recorded internal camp scores and totals keyed by local_id.
  - `list_event_staff(self, event_id: UUID) -> list[dict[str, Any]]` — List staff/teachers/jury assigned to an event in Postgres.
  - `remove_event_role(self, event_id: UUID, user_id: UUID, role_code: str) -> bool` — Remove a staff event role assignment in Postgres.
  - `has_event_role(self, user_id: UUID, event_id: UUID, allowed_roles: set[str] | None) -> bool` — Check if user_id holds a staff role on event_id in Postgres.
  - `list_staff_events(self, user_id: UUID) -> list[dict[str, Any]]` — List events where user_id is assigned in core.event_roles.
  - `get_event_info(self, event_id: UUID) -> dict[str, str]` — Read participant memo from core.events.config_json['info'].
  - `update_event_info(self, event_id: UUID, info: dict[str, str]) -> dict[str, str] | None` — Update participant memo inside core.events.config_json['info'].
  - `register_file_record(self, file_id: UUID, file_class: str, owner_gid: UUID, event_id: UUID, storage_key: str, mime_type: str, size_bytes: int, is_encrypted: bool, key_version: int | None, ttl_days: int | None) -> UUID` — Persist a FileVaultDriver object record in core.file_registry.
  - `get_file_record(self, file_id: UUID) -> dict[str, Any] | None` — Fetch a file record from core.file_registry by file_id.
  - `find_reusable_student_docs(self, gid: UUID, reusable_keys: list[str], exclude_event_id: UUID | None) -> dict[str, dict[str, Any]]` — Find most recent valid previously uploaded files for this student matching reusable_keys.
  - `is_file_linked_to_camp(self, event_id: UUID, file_id: UUID, owner_gid: UUID | None) -> bool` — Return True if file_id is referenced in any camp_applications.docs_json for event_id.
  - `get_field_descriptions(self) -> dict[str, str]` — Return field_key -> description map from core.field_registry.
  - `list_available_rating_metrics(self) -> list[dict[str, Any]]` — List all selectable score columns: per-event works/probniks, camp plusniks (live counts), ratings, and standalone numeric facts.
  - `preview_camp_by_rating(self, session_id: UUID, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None, pii_cipher: Any) -> list[dict[str, Any]]` — Preview candidates meeting metric_key >= min_score (excluding existing camp members).
  - `get_camp_headcount(self, event_id: UUID, pii_cipher: Any) -> dict[str, Any]` — Compute on-site headcount (students + staff) and day-by-day meal forecast.
  - `update_camp_headcount_dates(self, event_id: UUID, start_date: str, end_date: str) -> bool` — Update forecast start/end dates for camp headcount and meals.
  - `update_camp_headcount_person(self, event_id: UUID, kind: str, person_key: str, payload: dict[str, Any]) -> bool` — Update arrival/departure schedule, on-site flag, and dietary note for a person.
  - `get_event_config(self, event_id: UUID) -> dict[str, Any]` — Return raw JSON config dict for an event from Postgres core.events.
  - `save_event_config(self, event_id: UUID, cfg: dict[str, Any]) -> None` — Persist raw JSON config dict for an event in Postgres core.events.
  - `migrate_module_id(self, old_module_id: str, new_module_id: str) -> dict[str, int]` — Idempotently migrate events, field_registry, facts, configs, and settings from old_module_id to new_module_id.
  - `get_camp_schedule(self, event_id: UUID) -> list[dict[str, Any]]` — Return day-by-day camp lesson schedule slots sorted by day, time, and group.
  - `upsert_camp_schedule_slot(self, event_id: UUID, day: str, time_range: str, group_name: str, subject: str, teacher: str, room: str, note: str, slot_id: str) -> dict[str, Any]` — Create or update a camp schedule slot in Postgres config_json.
  - `delete_camp_schedule_slot(self, event_id: UUID, slot_id: str) -> bool` — Delete a camp schedule slot from Postgres config_json.
  - `list_camp_groups(self, event_id: UUID) -> list[dict[str, Any]]` — Return study group definitions for a camp event from Postgres config_json.
  - `save_camp_group(self, event_id: UUID, name: str, curator: str, room: str, note: str, group_id: str) -> dict[str, Any]` — Create or update a study group definition in Postgres config_json.
  - `delete_camp_group(self, event_id: UUID, group_id: str) -> bool` — Delete a study group definition by group_id in Postgres config_json.
  - `resolve_local_id_to_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Resolve an event-scoped local_id back to its global subject gid in Postgres.
  - `user_has_event_access_to_subject(self, user_id: UUID, gid: UUID) -> bool` — Return True if user_id has a staff role on any event where gid is registered in Postgres.
  - `get_student_dossier(self, gid: UUID, pii_cipher: Any, include_full: bool) -> dict[str, Any] | None` — Build brief or full student dossier from Postgres subjects, pii_vault, facts, and camp records.
  - `update_student_pii_card(self, gid: UUID, updates: dict[str, Any], grade: int | None, region: str | None, pii_cipher: Any) -> bool` — Merge updated PII fields into Postgres pii_vault.subject_pii and optionally update grade/region.
  - `update_event_settings(self, event_id: UUID, start_date: str, end_date: str, dates_label: str, metric_key: str, title: str) -> bool` — Update event title, dates, and optional default metric key in Postgres.
  - `get_work_tasks_and_scores(self, event_id: UUID) -> dict[str, Any]` — Return tasks, per-participant task scores, and default metric key for a work event in Postgres.
  - `save_work_tasks(self, event_id: UUID, tasks: list[dict[str, Any]], metric_key: str) -> None` — Persist task definitions and optional metric_key in Postgres event config_json.
  - `add_work_task(self, event_id: UUID, label: str, max_score: float) -> dict[str, Any]` — Append a single task column to a work event in Postgres config_json.
  - `set_work_task_score(self, event_id: UUID, local_id: str, task_id: str, score: float | None, actor: str) -> dict[str, Any]` — Set a participant's score on a work task in Postgres, recompute sum, and sync to core.facts.
  - `get_camp_timetable(self, event_id: UUID) -> dict[str, Any]` — Return template-driven matrix timetable from Postgres config_json.
  - `init_camp_timetable_day(self, event_id: UUID, day_key: str, day_label: str, pairs_count: int, pair_times: list[str] | None) -> dict[str, Any]` — Initialize or reset a camp timetable day from the customizable template in Postgres.
  - `update_camp_timetable_cell(self, event_id: UUID, day_key: str, row_id: str, group_name: str, subject: str, teacher: str, room: str, span: int) -> dict[str, Any]` — Update one (row, group) cell with optional colspan in the camp timetable matrix in Postgres.
  - `update_camp_timetable_row(self, event_id: UUID, day_key: str, row_id: str, kind: str, label: str, time_str: str, title: str, delete: bool, action: str, insert_at: int | None) -> bool` — Add, reorder, update, or delete a row in a camp timetable day in Postgres.
  - `get_camp_plusnik(self, event_id: UUID) -> dict[str, Any]` — Return olympiad plusnik sheets, sheet_groups, and marks from Postgres config_json.
  - `create_camp_plusnik_sheet(self, event_id: UUID, title: str, problems_count: int, group_name: str, problem_labels: list[str] | None, date_str: str, default_max: float, sheet_group_id: str) -> dict[str, Any]` — Create a new problem sheet inside the camp plusnik in Postgres config_json.
  - `add_camp_plusnik_problem(self, event_id: UUID, sheet_id: str, label: str, max_score: float) -> dict[str, Any] | None` — Append a new problem column to an existing plusnik sheet in Postgres config_json.
  - `set_camp_plusnik_mark(self, event_id: UUID, sheet_id: str, local_id: str, problem: str, mark: str, graded_by: str) -> dict[str, Any]` — Record a plusnik mark (symbol or numeric) in Postgres config_json and sync sheet total to core.facts.
  - `toggle_camp_presence_day(self, event_id: UUID, kind: str, person_key: str, day_iso: str, present: bool | None, event_type: str, meal_pos: str) -> dict[str, Any]` — Toggle or explicitly set a person's presence (with optional meal position) on a camp day in Postgres.
  - `record_camp_presence_event(self, event_id: UUID, kind: str, person_key: str, event_type: str, day_iso: str, meal_pos: str, reason: str, return_date: str, return_meal_pos: str, actor: str) -> dict[str, Any]` — Log a departure/arrival event and cascade daily overrides forward in Postgres.
  - `save_camp_plusnik_sheet_group(self, event_id: UUID, name: str, group_id: str, is_default: bool, delete: bool) -> list[dict[str, Any]]` — Create, rename, set default, or delete a configurable plusnik sheet group in Postgres.
  - `update_camp_plusnik_sheet(self, event_id: UUID, sheet_id: str, title: str | None, sheet_group_id: str | None, study_group: str | None, date_str: str | None, default_max: float | None) -> dict[str, Any] | None` — Edit an existing plusnik sheet's title, sheet group, study group, date, or default max in Postgres.
  - `update_camp_plusnik_problem(self, event_id: UUID, sheet_id: str, problem_id: str, new_label: str, max_score: float | None) -> dict[str, Any] | None` — Rename a problem column or update its max score inside a plusnik sheet in Postgres.
  - `bulk_assign_camp_group(self, event_id: UUID, local_ids: list[str], group_name: str) -> int` — Assign multiple camp participants to a study group and record group_history in Postgres.
  - `get_camp_group_history(self, event_id: UUID) -> dict[str, list[str]]` — Return mapping local_id -> list of study groups the participant ever belonged to in Postgres.
  - `get_metric_scores_by_gid(self, field_key: str) -> dict[UUID, float]` — Return latest numeric score per subject gid for any metric/rating/plusnik field_key in Postgres.
  - `toggle_camp_doc_original(self, event_id: UUID, local_id: str, doc_key: str, received: bool) -> dict[str, Any]` — Mark or unmark physical original document receipt for a camp participant in Postgres.
  - `get_camp_doc_originals(self, event_id: UUID) -> dict[str, dict[str, Any]]` — Return mapping local_id -> {doc_key: {received, at}} in Postgres.
  - `list_camp_surveys(self, event_id: UUID) -> list[dict[str, Any]]` — List additional camp surveys/forms from Postgres config_json.
  - `create_camp_survey(self, event_id: UUID, title: str, audience: str) -> dict[str, Any]` — Create an additional camp survey/questionnaire in Postgres config_json.
  - `update_camp_survey_questions(self, event_id: UUID, survey_id: str, questions: list[dict[str, Any]]) -> dict[str, Any] | None` — Replace questions list in an additional camp survey in Postgres config_json.
  - `send_camp_survey(self, event_id: UUID, survey_id: str) -> int` — Publish an additional camp survey to target participants and mark sent_at in Postgres.
  - `submit_camp_survey_response(self, event_id: UUID, survey_id: str, local_id: str, answers: dict[str, Any]) -> bool` — Save a participant's response to an additional camp survey in Postgres.
  - `list_camp_social_entries(self, event_id: UUID, local_id: str | None) -> list[dict[str, Any]]` — List camp social rating and remarks entries from Postgres config_json.
  - `add_camp_social_entry(self, event_id: UUID, local_id: str, kind: str, delta: int, reason: str, author_id: str, author_login: str) -> dict[str, Any]` — Append a new social rating or remark entry in Postgres config_json.
  - `cancel_camp_social_entry(self, event_id: UUID, entry_id: str, actor_login: str, restore: bool) -> bool` — Soft-cancel or restore a social rating entry in Postgres config_json.
  - `update_camp_social_delta(self, event_id: UUID, entry_id: str, delta: int) -> bool` — Update numeric delta on an existing social rating/remark entry in Postgres.
  - `list_delivery_tickets(self, limit: int) -> list[dict[str, Any]]` — List recent notification delivery tickets from Postgres.
  - `list_event_delivery_tickets(self, event_id: UUID, pii_cipher: Any, limit: int) -> list[dict[str, Any]]` — List delivery tickets (mailings log) for an event in Postgres.
  - `cancel_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool` — Cancel a PENDING/RETRY delivery ticket in Postgres.
  - `retry_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool` — Reset a delivery ticket back to PENDING for re-delivery in Postgres.
  - `enqueue_camp_custom_mailing(self, event_id: UUID, title: str, body: str, audience: str, portal_url: str) -> int` — Enqueue custom camp_announcement delivery tickets for matching participants in Postgres.
  - `get_delivery_ticket_stats(self) -> dict[str, int]` — Return counts of delivery tickets grouped by status in Postgres.
  - `fetch_due_delivery_tickets(self, limit: int) -> list[dict[str, Any]]` — Fetch due PENDING/RETRY delivery tickets from Postgres.
  - `update_delivery_ticket_status(self, ticket_id: UUID, status: str, channel_used: str | None, error: str | None, backoff_sec: int) -> None` — Update delivery ticket status and diagnostic metadata in Postgres.
  - `get_subject_contacts(self, gid: UUID, pii_cipher: Any) -> dict[str, str]` — Decrypt subject PII card from Postgres and return channel contact map.
  - `find_subject_by_messenger_id(self, channel: str, external_chat_id: str, pii_cipher: Any) -> dict[str, Any] | None` — Scan active subjects in Postgres to locate one bound to a Telegram chat_id or VK user_id.
  - `get_camp_permissions(self, event_id: UUID) -> dict[str, dict[str, str]]` — Return camp section-by-role permissions matrix from Postgres config_json.
  - `update_camp_permissions(self, event_id: UUID, perms: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]` — Save updated camp section-by-role permissions matrix in Postgres config_json.
  - `get_camp_base_token(self, event_id: UUID) -> str` — Return active anonymous base-view share token for camp meals & housing in Postgres.
  - `rotate_camp_base_token(self, event_id: UUID, disable: bool) -> str` — Generate a new (or disable) anonymous base-view share token in Postgres.
  - `resolve_camp_by_base_token(self, token: str) -> dict[str, Any] | None` — Resolve camp event metadata by anonymous base_share_token in Postgres.
  - `search_staff_candidates(self, query: str) -> list[dict[str, Any]]` — Search users eligible for camp staff roles, strictly excluding users whose sole role is STUDENT.
  - `get_camp_sheet(self, event_id: UUID, pii_cipher: Any) -> dict[str, Any]` — Return camp spreadsheet columns, plusnik sheet-group totals, and participant rows.
  - `add_camp_sheet_column(self, event_id: UUID, col_key: str, label: str, col_type: str, visible_to_student: bool, source_metric_key: str) -> dict[str, Any] | None` — Add a custom column to the camp spreadsheet schema.
  - `remove_camp_sheet_column(self, event_id: UUID, col_key: str) -> bool` — Remove a custom column from the camp spreadsheet schema.
  - `set_camp_sheet_cell(self, event_id: UUID, local_id: str, col_key: str, raw_value: str) -> dict[str, Any] | None` — Set a cell in the camp spreadsheet and sync numeric columns to core.facts.
  - `bulk_import_camp_sheet(self, event_id: UUID, rows: list[dict[str, str]], pii_cipher: Any) -> dict[str, Any]` — Bulk-import pasted TSV/CSV or table rows into the camp spreadsheet.
  - `get_my_camp_sheet_visible(self, event_id: UUID, gid: UUID) -> list[dict[str, Any]]` — Return student-visible camp spreadsheet columns and values.
  - `list_camp_announcements(self, event_id: UUID) -> list[dict[str, Any]]` — List camp announcements sorted by pinned flag and timestamp.
  - `publish_camp_announcement(self, event_id: UUID, title: str, body: str, pinned: bool, audience: str, author_login: str, notify: bool, portal_url: str) -> dict[str, Any] | None` — Publish a camp announcement and optionally enqueue delivery tickets.
  - `toggle_pin_camp_announcement(self, event_id: UUID, ann_id: str) -> bool` — Toggle pinned status on a camp announcement.
  - `delete_camp_announcement(self, event_id: UUID, ann_id: str) -> bool` — Delete a camp announcement by ID.
  - `list_my_camp_announcements(self, gid: UUID, event_id: UUID | None) -> list[dict[str, Any]]` — List camp announcements visible to a student by their application status.
  - `get_camp_form_config(self, event_id: UUID) -> dict[str, Any]` — Read customizable camp form_schema from event config_json, falling back to site default_camp_form.
  - `update_camp_form_config(self, event_id: UUID, form_config: dict[str, Any]) -> dict[str, Any] | None` — Persist customized camp form_schema in core.events.config_json.
  - `list_event_participants(self, event_id: UUID, pii_cipher: Any) -> list[dict[str, Any]]` — List all participants enrolled in any event (via id_map) with their recorded facts/scores.
  - `record_event_score(self, event_id: UUID, local_id: str, field_key: str, score: float, actor_user_id: UUID | None, description: str) -> dict[str, Any] | None` — Record a numeric score fact for an event participant by local_id.
  - `get_rating_config(self, event_id: UUID) -> dict[str, Any]` — Return weighted rating configuration stored in core.events.config_json['weights'].
  - `update_rating_config(self, event_id: UUID, rating_cfg: dict[str, Any]) -> dict[str, Any] | None` — Persist weighted rating configuration in core.events.config_json['weights'].
  - `compute_weighted_rating(self, event_id: UUID, actor_user_id: UUID | None, pii_cipher: Any, persist: bool) -> dict[str, Any] | None` — Compute weighted rating leaderboard in Postgres (supporting event-scoped keys, live plusnik scores, and participant filters).
- **class `InMemoryCoreStore`** — Deterministic in-memory CoreStore for fast security & API unit testing without Postgres.
  - `authenticate_human(self, login: str, password: str) -> tuple[HumanPrincipal, UUID, datetime] | None` — Verify scrypt password against in-memory users table.
  - `resolve_session(self, session_id: UUID) -> HumanPrincipal | None` — Return principal if session exists and has not expired.
  - `revoke_session(self, session_id: UUID) -> None` — Remove an active session from in-memory sessions store.
  - `change_own_password(self, user_id: UUID, current_password: str, new_password: str) -> tuple[bool, int]` — Verify current scrypt hash, update password, and revoke other sessions in memory.
  - `admin_reset_user_password(self, user_id: UUID, new_password: str) -> tuple[str | None, int]` — Overwrite user password hash and revoke all active sessions in memory.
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
  - `search_subjects_pick(self, session_id: UUID, query: str, masked: bool, limit: int, pii_cipher: Any) -> list[dict[str, Any]]` — Filter in-memory subjects by full_name/login/region/grade with stable session-bound pick_uid.
  - `resolve_pick_uid(self, session_id: UUID, pick_uid: str) -> UUID | None` — Resolve session-bound pick_uid to internal gid.
  - `manual_add_subject(self, event_id: UUID, gid: UUID) -> str` — Allocate or reuse local_id for manual override.
  - `merge_subjects(self, loser_gid: UUID, winner_gid: UUID) -> int` — Re-link in-memory facts from loser_gid to winner_gid and mark loser MERGED.
  - `list_events(self) -> list[dict[str, Any]]` — Return all in-memory events formatted for Admin UI including dates and archive flag.
  - `toggle_event_archived(self, event_id: UUID, archived: bool) -> dict[str, Any] | None` — Set or clear the archived flag in an in-memory event's config_json.
  - `create_event(self, module_id: str, module_version: str, title: str, config_json: dict[str, Any]) -> dict[str, Any]` — Insert a new in-memory event.
  - `register_module(self, manifest: dict[str, Any], api_key_hash: str) -> None` — Register a module manifest in memory.
  - `list_modules(self) -> list[dict[str, Any]]` — Return registered in-memory modules.
  - `list_my_events(self, gid: UUID) -> list[dict[str, Any]]` — Return events where gid has an id_map entry, enriched with camp application_status.
  - `query_cohort_blind(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[BlindSubjectRecord]` — Filter in-memory subjects and mint deterministic pairwise local_id per event.
  - `resolve_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Translate event-scoped local_id back to internal gid.
  - `write_fact(self, gid: UUID, event_id: UUID, field_key: str, value: Any, idempotency_key: str, created_by: str) -> bool` — Record fact idempotently with grade_at_event snapshot.
  - `query_facts(self, event_id: UUID, local_ids: list[str], field_keys: list[str], requester_module: str) -> dict[str, dict[str, Any]]` — Return facts visible to requester_module keyed by local_id.
  - `enqueue_delivery_ticket(self, gid: UUID, event_id: UUID, template_id: str, flat_vars: dict[str, Any], idempotency_key: str) -> UUID` — Store one-time delivery ticket idempotently.
  - `register_file_slot(self, file_class: str, owner_gid: UUID, event_id: UUID, mime_type: str, size_bytes: int, ttl_days: int | None) -> UUID` — Register opaque file_id in memory.
  - `get_site_settings(self) -> dict[str, Any]` — Return copy of in-memory site settings.
  - `update_site_settings(self, updates: dict[str, Any]) -> dict[str, Any]` — Update allowed keys in in-memory site settings.
  - `create_invite(self, label: str, preset_global_role: str, preset_event_id: UUID | None, preset_event_role: str | None, max_uses: int | None, requires_approval: bool, expires_hours: int | None, created_by: UUID | None, link_to_subject_gid: UUID | None, link_relation_type: str | None) -> dict[str, Any]` — Create an in-memory invite entry.
  - `list_invites(self) -> list[dict[str, Any]]` — List in-memory invites newest first.
  - `revoke_invite(self, code: str) -> bool` — Revoke an in-memory invite.
  - `register_user(self, login: str, password: str, grade: int | None, region: str | None, invite_code: str | None) -> dict[str, Any]` — Register an in-memory user respecting registration_mode and invite constraints.
  - `list_users_admin(self) -> list[dict[str, Any]]` — List in-memory users without exposing gid or PII.
  - `search_users_admin(self, query: str, status_filter: str, limit: int, pii_cipher: Any | None, role_filter: str, school_filter: str, grade_filter: str, region_filter: str) -> list[dict[str, Any]]` — Search in-memory human accounts by login, FIO, status, role, school, grade, or region.
  - `get_subject_profile_fields(self, gid: UUID, pii_cipher: Any) -> dict[str, str]` — Return standard profile card fields for an in-memory subject.
  - `set_user_status(self, user_id: UUID, status_val: str) -> bool` — Update in-memory user status and drop active sessions if blocked/pending.
  - `set_user_global_role(self, user_id: UUID, role_code: str, action: str) -> list[str]` — Add or remove a global role in memory and demote legacy ADMIN/SUPPORT role column.
  - `delete_user_if_clean(self, user_id: UUID) -> tuple[bool, str]` — Delete in-memory user only if zero facts/files exist.
  - `introspect_session_for_module(self, session_id: UUID, module_id: str, event_id: UUID | None) -> dict[str, Any]` — Return blind roles/local_id for an active in-memory session.
  - `issue_sso_ticket(self, user_id: UUID, module_id: str, ttl_seconds: int) -> str` — Mint an in-memory 30-second single-use SSO ticket.
  - `exchange_sso_ticket(self, ticket: str, module_id: str, event_id: UUID | None) -> dict[str, Any]` — Consume a single-use in-memory SSO ticket.
  - `list_subjects_for_import(self) -> list[dict[str, Any]]` — Return in-memory candidate list for tabular import matching.
  - `record_import_batch(self, event_id: UUID | None, field_key: str, filename: str, total_rows: int, matched_rows: int, rejected_rows: int, created_by: UUID | None) -> UUID` — Record an in-memory import batch.
  - `list_import_batches(self) -> list[dict[str, Any]]` — List in-memory import batches newest first.
  - `select_camp_by_rating(self, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None) -> int` — Select in-memory subjects whose latest fact on metric_key >= min_score.
  - `add_camp_application(self, event_id: UUID, gid: UUID, source: str) -> dict[str, Any]` — Bind gid to camp event and ensure an in-memory camp application exists.
  - `list_camp_applications(self, event_id: UUID, pii_cipher: Any) -> list[dict[str, Any]]` — List in-memory camp applications keyed by local_id (no gid).
  - `get_my_camp_application(self, event_id: UUID, gid: UUID) -> dict[str, Any] | None` — Fetch student's own in-memory camp application including participant memo.
  - `send_camp_invitations(self, event_id: UUID, portal_url: str, deadline_text: str) -> int` — Transition SELECTED -> INVITED and record camp_invite tickets.
  - `send_camp_reminders(self, event_id: UUID, stale_hours: int, portal_url: str) -> int` — Transition stale INVITED -> REMINDED and record camp_reminder tickets.
  - `submit_camp_student_data(self, event_id: UUID, gid: UUID, action: str, questionnaire: dict[str, Any], docs: dict[str, Any]) -> dict[str, Any] | None` — Update student's in-memory camp application.
  - `moderate_camp_application(self, event_id: UUID, local_id: str, decision: str, comment: str, portal_url: str) -> dict[str, Any] | None` — Approve (CONFIRMED) or reject (DOCS_REJECTED) in-memory camp application.
  - `request_camp_status_change(self, event_id: UUID, gid: UUID, requested_action: str, reason: str) -> dict[str, Any] | None` — Store an explicit participation status-change request in memory.
  - `resolve_camp_status_change(self, event_id: UUID, local_id: str, decision: str, comment: str) -> dict[str, Any] | None` — Approve or reject a pending in-memory status change request.
  - `promote_academic_year(self) -> dict[str, int]` — Advance in-memory active student grades by +1 and graduate 11th graders.
  - `bulk_import_students(self, records: list[dict[str, Any]], default_role: str, pii_cipher: Any) -> list[dict[str, Any]]` — Create or update a batch of student subjects and accounts in memory.
  - `set_camp_operational_status(self, event_id: UUID, local_id: str, status_val: str, comment: str) -> dict[str, Any] | None` — Update in-memory operational status on camp.
  - `record_camp_score(self, event_id: UUID, local_id: str, tour_key: str, score: float, actor_user_id: UUID | None) -> dict[str, Any] | None` — Record an internal camp test score in memory.
  - `list_camp_scores(self, event_id: UUID) -> dict[str, dict[str, Any]]` — Return in-memory internal camp scores and totals keyed by local_id.
  - `list_event_staff(self, event_id: UUID) -> list[dict[str, Any]]` — List staff assigned to an in-memory event.
  - `remove_event_role(self, event_id: UUID, user_id: UUID, role_code: str) -> bool` — Remove an in-memory event role assignment.
  - `has_event_role(self, user_id: UUID, event_id: UUID, allowed_roles: set[str] | None) -> bool` — Check if user_id holds a staff role on event_id in memory.
  - `list_staff_events(self, user_id: UUID) -> list[dict[str, Any]]` — List events where user_id is assigned in self.event_roles.
  - `get_event_info(self, event_id: UUID) -> dict[str, str]` — Read participant memo from in-memory event config_json['info'].
  - `update_event_info(self, event_id: UUID, info: dict[str, str]) -> dict[str, str] | None` — Update participant memo inside in-memory event config_json['info'].
  - `register_file_record(self, file_id: UUID, file_class: str, owner_gid: UUID, event_id: UUID, storage_key: str, mime_type: str, size_bytes: int, is_encrypted: bool, key_version: int | None, ttl_days: int | None) -> UUID` — Persist a FileVaultDriver object record in memory.
  - `get_file_record(self, file_id: UUID) -> dict[str, Any] | None` — Fetch an in-memory file record by file_id.
  - `find_reusable_student_docs(self, gid: UUID, reusable_keys: list[str], exclude_event_id: UUID | None) -> dict[str, dict[str, Any]]` — Find most recent valid previously uploaded files in memory for this student matching reusable_keys.
  - `is_file_linked_to_camp(self, event_id: UUID, file_id: UUID, owner_gid: UUID | None) -> bool` — Return True if file_id is referenced in any in-memory camp application for event_id.
  - `get_field_descriptions(self) -> dict[str, str]` — Return field_key -> description map from in-memory field_registry.
  - `list_available_rating_metrics(self) -> list[dict[str, Any]]` — List all selectable score columns in memory: per-event works/probniks, camp plusniks (live counts), ratings, and standalone facts.
  - `preview_camp_by_rating(self, session_id: UUID, event_id: UUID, metric_key: str, min_score: float, grade_filter: int | None, pii_cipher: Any) -> list[dict[str, Any]]` — Preview in-memory candidates meeting metric_key >= min_score.
  - `get_camp_headcount(self, event_id: UUID, pii_cipher: Any) -> dict[str, Any]` — Compute on-site headcount (students + staff) and day-by-day meal forecast.
  - `update_camp_headcount_dates(self, event_id: UUID, start_date: str, end_date: str) -> bool` — Update forecast start/end dates for camp headcount and meals.
  - `update_camp_headcount_person(self, event_id: UUID, kind: str, person_key: str, payload: dict[str, Any]) -> bool` — Update arrival/departure schedule, on-site flag, and dietary note for a person.
  - `get_camp_schedule(self, event_id: UUID) -> list[dict[str, Any]]` — Return in-memory camp lesson schedule slots sorted by day, time, and group.
  - `upsert_camp_schedule_slot(self, event_id: UUID, day: str, time_range: str, group_name: str, subject: str, teacher: str, room: str, note: str, slot_id: str) -> dict[str, Any]` — Create or update an in-memory camp schedule slot.
  - `delete_camp_schedule_slot(self, event_id: UUID, slot_id: str) -> bool` — Delete an in-memory camp schedule slot by slot_id.
  - `list_camp_groups(self, event_id: UUID) -> list[dict[str, Any]]` — Return in-memory study group definitions for a camp event.
  - `save_camp_group(self, event_id: UUID, name: str, curator: str, room: str, note: str, group_id: str) -> dict[str, Any]` — Create or update an in-memory study group definition.
  - `delete_camp_group(self, event_id: UUID, group_id: str) -> bool` — Delete an in-memory study group definition by group_id.
  - `resolve_local_id_to_gid(self, event_id: UUID, local_id: str) -> UUID | None` — Resolve an in-memory event-scoped local_id back to its global subject gid.
  - `user_has_event_access_to_subject(self, user_id: UUID, gid: UUID) -> bool` — Return True if user_id is assigned as staff on any in-memory event where gid participates.
  - `get_student_dossier(self, gid: UUID, pii_cipher: Any, include_full: bool) -> dict[str, Any] | None` — Build brief or full in-memory student dossier including events, scores, parents, and roommate history.
  - `update_student_pii_card(self, gid: UUID, updates: dict[str, Any], grade: int | None, region: str | None, pii_cipher: Any) -> bool` — Update in-memory subject PII fields, grade, and region.
  - `update_event_settings(self, event_id: UUID, start_date: str, end_date: str, dates_label: str, metric_key: str, title: str) -> bool` — Update in-memory event title, dates, and optional default metric key.
  - `get_work_tasks_and_scores(self, event_id: UUID) -> dict[str, Any]` — Return tasks, per-participant task scores, and default metric key for an in-memory work event.
  - `save_work_tasks(self, event_id: UUID, tasks: list[dict[str, Any]], metric_key: str) -> None` — Persist task definitions and optional metric_key in an in-memory event.
  - `add_work_task(self, event_id: UUID, label: str, max_score: float) -> dict[str, Any]` — Append a single task column to an in-memory work event.
  - `set_work_task_score(self, event_id: UUID, local_id: str, task_id: str, score: float | None, actor: str) -> dict[str, Any]` — Set a participant's score on an in-memory work task, recompute sum, and sync to core.facts.
  - `get_event_config(self, event_id: UUID) -> dict[str, Any]` — Return raw JSON config dict for an event from in-memory store.
  - `save_event_config(self, event_id: UUID, cfg: dict[str, Any]) -> None` — Persist raw JSON config dict for an event in in-memory store.
  - `migrate_module_id(self, old_module_id: str, new_module_id: str) -> dict[str, int]` — Idempotently migrate events, field_registry, facts, configs, and settings in-memory.
  - `get_camp_timetable(self, event_id: UUID) -> dict[str, Any]` — Return template-driven matrix timetable from in-memory config_json.
  - `init_camp_timetable_day(self, event_id: UUID, day_key: str, day_label: str, pairs_count: int, pair_times: list[str] | None) -> dict[str, Any]` — Initialize or reset an in-memory camp timetable day from the customizable template.
  - `update_camp_timetable_cell(self, event_id: UUID, day_key: str, row_id: str, group_name: str, subject: str, teacher: str, room: str, span: int) -> dict[str, Any]` — Update one (row, group) cell with optional colspan in the camp timetable matrix in memory.
  - `update_camp_timetable_row(self, event_id: UUID, day_key: str, row_id: str, kind: str, label: str, time_str: str, title: str, delete: bool, action: str, insert_at: int | None) -> bool` — Add, reorder, update, or delete a row in a camp timetable day in memory.
  - `get_camp_plusnik(self, event_id: UUID) -> dict[str, Any]` — Return olympiad plusnik sheets, sheet_groups, and marks in memory.
  - `create_camp_plusnik_sheet(self, event_id: UUID, title: str, problems_count: int, group_name: str, problem_labels: list[str] | None, date_str: str, default_max: float, sheet_group_id: str) -> dict[str, Any]` — Create a new problem sheet inside the camp plusnik in memory.
  - `add_camp_plusnik_problem(self, event_id: UUID, sheet_id: str, label: str, max_score: float) -> dict[str, Any] | None` — Append a new problem column to an existing in-memory plusnik sheet.
  - `set_camp_plusnik_mark(self, event_id: UUID, sheet_id: str, local_id: str, problem: str, mark: str, graded_by: str) -> dict[str, Any]` — Record an in-memory plusnik mark (symbol or numeric) and sync sheet total to core.facts.
  - `toggle_camp_presence_day(self, event_id: UUID, kind: str, person_key: str, day_iso: str, present: bool | None, event_type: str, meal_pos: str) -> dict[str, Any]` — Toggle or explicitly set a person's presence (with optional meal position) on a camp day in memory.
  - `record_camp_presence_event(self, event_id: UUID, kind: str, person_key: str, event_type: str, day_iso: str, meal_pos: str, reason: str, return_date: str, return_meal_pos: str, actor: str) -> dict[str, Any]` — Log a departure/arrival event and cascade daily overrides forward in memory.
  - `save_camp_plusnik_sheet_group(self, event_id: UUID, name: str, group_id: str, is_default: bool, delete: bool) -> list[dict[str, Any]]` — Create, rename, set default, or delete a configurable plusnik sheet group in memory.
  - `update_camp_plusnik_sheet(self, event_id: UUID, sheet_id: str, title: str | None, sheet_group_id: str | None, study_group: str | None, date_str: str | None, default_max: float | None) -> dict[str, Any] | None` — Edit an existing plusnik sheet's metadata in memory.
  - `update_camp_plusnik_problem(self, event_id: UUID, sheet_id: str, problem_id: str, new_label: str, max_score: float | None) -> dict[str, Any] | None` — Rename a problem column or update its max score inside a plusnik sheet in memory.
  - `bulk_assign_camp_group(self, event_id: UUID, local_ids: list[str], group_name: str) -> int` — Assign multiple camp participants to a study group and record group_history in memory.
  - `get_camp_group_history(self, event_id: UUID) -> dict[str, list[str]]` — Return mapping local_id -> list of study groups the participant ever belonged to in memory.
  - `get_metric_scores_by_gid(self, field_key: str) -> dict[UUID, float]` — Return latest numeric score per subject gid for any metric/rating/plusnik field_key in memory.
  - `toggle_camp_doc_original(self, event_id: UUID, local_id: str, doc_key: str, received: bool) -> dict[str, Any]` — Mark or unmark physical original document receipt for a camp participant in memory.
  - `get_camp_doc_originals(self, event_id: UUID) -> dict[str, dict[str, Any]]` — Return mapping local_id -> {doc_key: {received, at}} in memory.
  - `list_camp_surveys(self, event_id: UUID) -> list[dict[str, Any]]` — List additional camp surveys/forms in memory.
  - `create_camp_survey(self, event_id: UUID, title: str, audience: str) -> dict[str, Any]` — Create an additional camp survey/questionnaire in memory.
  - `update_camp_survey_questions(self, event_id: UUID, survey_id: str, questions: list[dict[str, Any]]) -> dict[str, Any] | None` — Replace questions list in an additional camp survey in memory.
  - `send_camp_survey(self, event_id: UUID, survey_id: str) -> int` — Publish an additional camp survey to target participants in memory.
  - `submit_camp_survey_response(self, event_id: UUID, survey_id: str, local_id: str, answers: dict[str, Any]) -> bool` — Save a participant's response to an additional camp survey in memory.
  - `list_camp_social_entries(self, event_id: UUID, local_id: str | None) -> list[dict[str, Any]]` — List camp social rating and remarks entries in memory.
  - `add_camp_social_entry(self, event_id: UUID, local_id: str, kind: str, delta: int, reason: str, author_id: str, author_login: str) -> dict[str, Any]` — Append a new social rating or remark entry in memory.
  - `cancel_camp_social_entry(self, event_id: UUID, entry_id: str, actor_login: str, restore: bool) -> bool` — Soft-cancel or restore a social rating entry in memory.
  - `update_camp_social_delta(self, event_id: UUID, entry_id: str, delta: int) -> bool` — Update numeric delta on an existing social rating/remark entry in memory.
  - `list_delivery_tickets(self, limit: int) -> list[dict[str, Any]]` — List recent notification delivery tickets in memory.
  - `list_event_delivery_tickets(self, event_id: UUID, pii_cipher: Any, limit: int) -> list[dict[str, Any]]` — List delivery tickets (mailings log) for an event in memory.
  - `cancel_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool` — Cancel a PENDING/RETRY delivery ticket in memory.
  - `retry_delivery_ticket(self, event_id: UUID, ticket_id: UUID) -> bool` — Reset a delivery ticket back to PENDING for re-delivery in memory.
  - `enqueue_camp_custom_mailing(self, event_id: UUID, title: str, body: str, audience: str, portal_url: str) -> int` — Enqueue custom camp_announcement delivery tickets for matching participants in memory.
  - `get_delivery_ticket_stats(self) -> dict[str, int]` — Return counts of delivery tickets grouped by status in memory.
  - `fetch_due_delivery_tickets(self, limit: int) -> list[dict[str, Any]]` — Fetch due PENDING/RETRY delivery tickets in memory.
  - `update_delivery_ticket_status(self, ticket_id: UUID, status: str, channel_used: str | None, error: str | None, backoff_sec: int) -> None` — Update delivery ticket status and diagnostic metadata in memory.
  - `get_subject_contacts(self, gid: UUID, pii_cipher: Any) -> dict[str, str]` — Decrypt subject PII card in memory and return channel contact map.
  - `find_subject_by_messenger_id(self, channel: str, external_chat_id: str, pii_cipher: Any) -> dict[str, Any] | None` — Find subject record in memory matching a bound Telegram chat_id or VK user_id.
  - `get_camp_permissions(self, event_id: UUID) -> dict[str, dict[str, str]]` — Return camp section-by-role permissions matrix in memory.
  - `update_camp_permissions(self, event_id: UUID, perms: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]` — Save updated camp section-by-role permissions matrix in memory.
  - `get_camp_base_token(self, event_id: UUID) -> str` — Return active anonymous base-view share token for camp meals & housing in memory.
  - `rotate_camp_base_token(self, event_id: UUID, disable: bool) -> str` — Generate a new (or disable) anonymous base-view share token in memory.
  - `resolve_camp_by_base_token(self, token: str) -> dict[str, Any] | None` — Resolve camp event metadata by anonymous base_share_token in memory.
  - `search_staff_candidates(self, query: str) -> list[dict[str, Any]]` — Search users eligible for camp staff roles in memory, excluding users whose sole role is STUDENT.
  - `get_camp_sheet(self, event_id: UUID, pii_cipher: Any) -> dict[str, Any]` — Return camp spreadsheet columns, plusnik sheet-group totals, and participant rows in memory.
  - `add_camp_sheet_column(self, event_id: UUID, col_key: str, label: str, col_type: str, visible_to_student: bool, source_metric_key: str) -> dict[str, Any] | None` — Add a custom column to the camp spreadsheet schema.
  - `remove_camp_sheet_column(self, event_id: UUID, col_key: str) -> bool` — Remove a custom column from the camp spreadsheet schema.
  - `set_camp_sheet_cell(self, event_id: UUID, local_id: str, col_key: str, raw_value: str) -> dict[str, Any] | None` — Set a cell in the camp spreadsheet and sync numeric columns to core.facts.
  - `bulk_import_camp_sheet(self, event_id: UUID, rows: list[dict[str, str]], pii_cipher: Any) -> dict[str, Any]` — Bulk-import pasted TSV/CSV or table rows into the camp spreadsheet.
  - `get_my_camp_sheet_visible(self, event_id: UUID, gid: UUID) -> list[dict[str, Any]]` — Return student-visible camp spreadsheet columns and values.
  - `list_camp_announcements(self, event_id: UUID) -> list[dict[str, Any]]` — List camp announcements sorted by pinned flag and timestamp.
  - `publish_camp_announcement(self, event_id: UUID, title: str, body: str, pinned: bool, audience: str, author_login: str, notify: bool, portal_url: str) -> dict[str, Any] | None` — Publish a camp announcement and optionally enqueue delivery tickets.
  - `toggle_pin_camp_announcement(self, event_id: UUID, ann_id: str) -> bool` — Toggle pinned status on a camp announcement.
  - `delete_camp_announcement(self, event_id: UUID, ann_id: str) -> bool` — Delete a camp announcement by ID.
  - `list_my_camp_announcements(self, gid: UUID, event_id: UUID | None) -> list[dict[str, Any]]` — List camp announcements visible to a student by their application status.
  - `get_camp_form_config(self, event_id: UUID) -> dict[str, Any]` — Read customizable camp form_schema from event config_json, falling back to site default_camp_form.
  - `update_camp_form_config(self, event_id: UUID, form_config: dict[str, Any]) -> dict[str, Any] | None` — Persist customized camp form_schema in memory.
  - `list_event_participants(self, event_id: UUID, pii_cipher: Any) -> list[dict[str, Any]]` — List all participants enrolled in any event (in-memory) with their recorded facts/scores.
  - `record_event_score(self, event_id: UUID, local_id: str, field_key: str, score: float, actor_user_id: UUID | None, description: str) -> dict[str, Any] | None` — Record a numeric score fact for an event participant in memory.
  - `get_rating_config(self, event_id: UUID) -> dict[str, Any]` — Return weighted rating configuration from in-memory event config_json['weights'].
  - `update_rating_config(self, event_id: UUID, rating_cfg: dict[str, Any]) -> dict[str, Any] | None` — Persist weighted rating configuration in in-memory event config_json['weights'].
  - `compute_weighted_rating(self, event_id: UUID, actor_user_id: UUID | None, pii_cipher: Any, persist: bool) -> dict[str, Any] | None` — Compute weighted rating leaderboard in memory (supporting event-scoped keys, live plusnik scores, and participant filters).

## `src/core/importer.py`
Tabular results importer (CSV/XLSX) with FIO/login matching and safe rejected-rows CSV export.

- **`normalize_fio(raw: str) -> str`** — Normalize Russian/Latin full name for fuzzy matching (lowercase, single spaces, ё->е).
- **`parse_tabular_bytes(filename: str, raw: bytes) -> tuple[list[str], list[dict[str, str]]]`** — Parse uploaded CSV (UTF-8/CP1251, comma/semicolon) or XLSX file into header + row dicts.
- **class `ImportMatchResult`** — Structured outcome of matching tabular rows against Core subjects.
- **`match_rows_to_subjects(rows: list[dict[str, str]], candidates: list[dict[str, Any]]) -> ImportMatchResult`** — Match tabular rows against candidate subjects by login or normalized FIO (+ grade/region disambiguation).
- **`build_rejected_csv(headers: list[str], rejected_rows: list[dict[str, Any]]) -> bytes`** — Serialize rejected import rows with error_reason column and anti-formula-injection protection.
- **`generate_login_from_fio(full_name: str, grade: int | None) -> str`** — Generate a deterministic ASCII login from Russian/Latin FIO (e.g. 'abramov_a_11').
- **`parse_student_roster_rows(rows: list[dict[str, str]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]`** — Parse bulk student roster rows into validated student specs and rejected rows.
- **`build_credentials_csv(created_rows: list[dict[str, Any]]) -> bytes`** — Build a safe downloadable CSV of newly created student credentials.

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

## `src/drivers/file_vault_http.py`
HTTP Gateway for File Vault Driver (Layer 2): AEAD upload & 60-second HMAC-signed viewing.

- **`sign_vault_url(file_id: UUID, secret: bytes, expires_at: int) -> str`** — Compute hex HMAC-SHA256 signature binding file_id and expiry timestamp.
- **`verify_vault_signature(file_id: UUID, secret: bytes, expires_at: int, sig: str, now_ts: int | None) -> bool`** — Verify HMAC signature and ensure the 60-second signed link has not expired.
- **`create_vault_app(vault: FileVaultDriver, signing_secret: bytes, internal_token: str) -> FastAPI`** — Build isolated Layer-2 File Vault HTTP service for encrypted uploads and 60s signed views.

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

## `src/drivers/notifier_worker.py`
Production Notifier Worker, Transports (TG / VK / Yandex SMTP / MAX) & Interactive Bot Polling.

- **class `NotifierConfig`** — Configuration for the privileged Notifier Driver worker (from encrypted DB settings or env).
  - `from_env(cls) -> NotifierConfig` — Load channel credentials and priority from environment variables.
  - `from_db_settings(cls, raw: dict[str, Any] | None, pii_cipher: Any, fallback_env: bool) -> NotifierConfig` — Build NotifierConfig from encrypted DB site_settings['notifier_settings'] with optional env fallback.
- **class `DryRunTransport`** — Safe transport that records rendered messages in memory without touching external APIs.
  - `send(self, recipient_address: str, text: str) -> None` — Record rendered message in memory without sending externally.
- **class `YandexSmtpTransport`** — Sends UTF-8 plain-text email via Yandex SMTP SSL (465) or STARTTLS (587).
  - `send(self, recipient_address: str, text: str) -> None` — Send UTF-8 email asynchronously via Yandex SMTP.
- **class `TelegramBotTransport`** — Sends message via official Telegram Bot API sendMessage.
  - `send(self, recipient_address: str, text: str) -> None` — Deliver message to Telegram chat_id via Bot API.
- **class `VkBotTransport`** — Sends message to a VK user via VK Community Bot API (messages.send v5.199).
  - `send(self, recipient_address: str, text: str) -> None` — Deliver message to VK user_id / peer_id via VK API messages.send.
- **class `MaxBotTransport`** — Optional transport: sends message via MAX Bot HTTP API.
  - `send(self, recipient_address: str, text: str) -> None` — Deliver message to MAX user_id via MAX Bot HTTP API.
- **`build_notifier_from_config(cfg: NotifierConfig, extra_templates: dict[str, str] | None) -> tuple[NotifierDriver, dict[str, ChannelTransport]]`** — Assemble NotifierDriver with configured transports (TG / VK / Yandex SMTP / MAX).
- **`dispatch_with_priority(driver: NotifierDriver, contact_map: dict[str, str], template_id: str, flat_vars: dict[str, Any], priority: list[str] | None, attempt: int) -> DeliveryOutcome`** — Dispatch a single notification ticket following configured channel priority.
- **`format_student_schedule_text(store: Any, gid: UUID) -> str`** — Build a concise plain-text schedule message for a student's active camp(s) respecting visibility rules.
- **`format_student_status_text(store: Any, gid: UUID) -> str`** — Build a concise plain-text summary of a student's active events and camp statuses.
- **`handle_bot_command(store: Any, pii_cipher: Any, channel: str, chat_id: str, text: str) -> str`** — Process an incoming Telegram or VK message/command and return the reply text.
- **`process_due_tickets_once(store: Any, pii_cipher: Any, cfg: NotifierConfig | None) -> int`** — Fetch due delivery tickets from store and dispatch them using current NotifierConfig.
- **`run_notifier_worker() -> None`** — Main entrypoint for the standalone notifier-worker Docker container.

## `src/modules/__init__.py`
Layer 3: Independent Event Modules (zero direct DB or PII access).


## `src/modules/camp/__init__.py`
Camp module package (schedule, timetable, plusnik, housing, headcount, UI router).


## `src/modules/camp/router.py`
Camp module UI router (selection, timetable, groups, plusnik, housing, headcount, forms, portal).

- **`build_camp_router(deps: UiPortalDeps) -> APIRouter`** — Create Camp module sub-router mounted into the unified portal.

## `src/modules/camp/schedule.py`
Decoupled camp schedule module helpers operating strictly via CoreStore get/save_event_config.

- **`format_day_label(day_key: str) -> str`** — Format an ISO date string as 'DD.MM.YYYY, пн' or return the raw key.
- **`current_camp_today_iso() -> str`** — Return current camp calendar date (Europe/Moscow UTC+3) in YYYY-MM-DD format.
- **`build_camp_days_timeline(event_cfg: dict[str, Any], timetable: dict[str, Any], today_iso: str) -> dict[str, Any]`** — Build ordered list of all camp days (start_date..end_date + existing days) with default-open and ready state.
- **`save_day_as_template(store: CoreStore, event_id: UUID, day_key: str) -> bool`** — Save a day's row structure (without subjects/teachers) as the default template for this camp.
- **`toggle_day_ready(store: CoreStore, event_id: UUID, day_key: str, is_ready: bool) -> bool`** — Toggle whether a camp day's schedule is marked ready/published for students.
- **`init_day_from_template_or_copy(store: CoreStore, event_id: UUID, day_key: str, day_label: str, source_day_key: str) -> dict[str, Any]`** — Initialize a camp day from a copied day, saved camp template, or built-in default template.
- **`save_day_bulk(store: CoreStore, event_id: UUID, day_key: str, rows_payload: list[dict[str, Any]], group_names: list[str] | None) -> dict[str, Any] | None`** — Save all rows and cells of a camp timetable day in one atomic config update, stripping absorbed span cells.
- **`resolve_group_cell(row: dict[str, Any], group_names: list[str], target_group: str) -> dict[str, Any] | None`** — Resolve the cell covering target_group in a pair row, respecting merged colspan blocks.
- **`swap_pair_cells(store: CoreStore, event_id: UUID, day_key: str, row_id: str, group_idx: int, group_names: list[str], direction: str, target_row_id: str, target_group_idx: int | None) -> bool`** — Swap a pair cell (or merged block) vertically (up/down/target_row) or horizontally (left/right/target_group).

## `src/modules/rating/__init__.py`
Rating module package (weighted formulas, computation, CSV export, UI router).


## `src/modules/rating/router.py`
Rating module UI router (weighted multi-source formulas, computation, CSV export).

- **`build_rating_router(deps: UiPortalDeps) -> APIRouter`** — Create Rating module sub-router mounted into the unified portal.

## `src/modules/works/__init__.py`
Reference Event Module #1: Written Practice Exam (Probnik) using blind local_id only.


## `src/modules/works/client.py`
HTTP API client for independent event modules — zero direct imports of Core DB or Drivers.

- **class `CoreApiClient`** — Thin async HTTP client communicating strictly with the 9 narrow Core API endpoints.
  - `query_cohort(self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int) -> list[dict[str, Any]]` — Fetch blind local_id records matching manifest-permitted filters.
  - `write_facts(self, event_id: UUID, items: list[dict[str, Any]]) -> dict[str, Any]` — Submit batch of append-only facts for local_id values.
  - `notify(self, event_id: UUID, local_ids: list[str], template_id: str, flat_vars: dict[str, Any], idempotency_prefix: str) -> dict[str, Any]` — Request Core to enqueue template notifications via Notifier Driver.

## `src/modules/works/router.py`
Works module UI router (events, task matrices, score recording/import, staff, freeze, audit).

- **`build_works_router(deps: UiPortalDeps) -> APIRouter`** — Create Works module sub-router mounted into the unified portal.

## `src/modules/works/service.py`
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

- **`render_form_html(form_schema: dict[str, Any], submit_url: str, show_storage_badges: bool) -> str`** — Render any valid form.schema.json into a clean, XSS-safe HTML5 form.

## `src/ui/router.py`
Core Unified Web Portal router (auth, profile, admin, users, invites, import, dossiers) mounting modular feature routers.

- **`build_ui_router(store: CoreStore, log_port: LogPortEmitter, cookie_secure: bool, cookie_domain: str | None, pii_cipher: Any, file_vault: FileVaultDriver | None) -> APIRouter`** — Create Core SSR/HTMX portal router and mount Camp, Works, and Rating module routers.

## `src/ui/shared.py`
Shared UI portal dependencies, constants, auth helpers, and Jinja2 context builders.

- **`get_site_timezone_name(site: dict[str, Any] | None) -> str`** — Return configured IANA timezone name (defaults to Europe/Moscow).
- **`get_site_now(site: dict[str, Any] | None) -> datetime`** — Return current timezone-aware datetime in the configured site timezone.
- **`get_meal_cutoffs(site: dict[str, Any] | None) -> dict[str, str]`** — Return normalized HH:MM meal cutoff times for headcount calculation.
- **class `UiPortalDeps`** — Shared dependency container passed from Core UI router to modular feature routers.
  - `current_human_optional(self, olympiad_session: str | None) -> HumanPrincipal | None` — Resolve optional human principal from HttpOnly session cookie.
  - `require_ui_human(self, olympiad_session: str | None) -> HumanPrincipal` — Require authenticated human session for portal routes.
  - `render(self, template_name: str, context: dict[str, Any], status_code: int) -> HTMLResponse` — Render Jinja2 template directly to HTMLResponse.
  - `can_manage_event(self, human: HumanPrincipal, event_id: UUID) -> bool` — Return True if human is global admin or assigned event staff with management rights.
  - `ctx(self, request: Request, human: HumanPrincipal | None, active_nav: str) -> dict[str, Any]` — Build common Jinja2 template context shared across Core and all module UI pages.
- **`validate_profile_fields(updates: dict[str, Any], grade_raw: str) -> list[str]`** — Validate format of student profile fields (email, phone, birth_date, telegram, grade); return Russian error list.
- **`validate_question_value(value: str, validator: str, label: str) -> str | None`** — Validate a custom camp questionnaire answer against an optional format filter (email, phone, date).

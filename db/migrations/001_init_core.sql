-- ============================================================================
-- Olympiad Contingent System — Wave 0 Initial PostgreSQL 16 Schema
-- Schemas:
--   1) core      — Subjects (gid), Events, Facts, id_map, field_registry, auth
--   2) pii_vault — AEAD-encrypted PII (isolated schema, master key outside DB)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS core;
CREATE SCHEMA IF NOT EXISTS pii_vault;

-- ----------------------------------------------------------------------------
-- 1. Core Auth & Module Registry
-- ----------------------------------------------------------------------------
CREATE TABLE core.users (
    user_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    login          TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('ADMIN', 'TRAINER', 'REVIEWER', 'VENUE_ADMIN', 'APPLICANT')),
    subject_gid    UUID NULL,
    is_active      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE core.sessions (
    session_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE core.module_registry (
    module_id       TEXT NOT NULL,
    version         TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    manifest_json   JSONB NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    api_key_hash    TEXT NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    registered_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (module_id, version)
);

-- ----------------------------------------------------------------------------
-- 2. Stone #1: Subjects (Blind GID) + Isolated PII Vault
-- ----------------------------------------------------------------------------
CREATE TABLE core.subjects (
    gid            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    grade          SMALLINT NULL CHECK (grade BETWEEN 1 AND 12),
    region         TEXT NULL,
    status         TEXT NOT NULL DEFAULT 'ACTIVE',
    version        INTEGER NOT NULL DEFAULT 1,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE pii_vault.subject_pii (
    gid            UUID PRIMARY KEY REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    ciphertext     BYTEA NOT NULL,          -- AES-256-GCM encrypted JSON of PII fields
    nonce          BYTEA NOT NULL,          -- 12-byte unique nonce per write
    key_version    SMALLINT NOT NULL DEFAULT 1,
    identity_hash  BYTEA NOT NULL UNIQUE,   -- HMAC-SHA256 for deduplication without revealing PII
    version        INTEGER NOT NULL DEFAULT 1,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 3. Stone #2: Events (First-class Event Entities) & Pairwise ID Translation
-- ----------------------------------------------------------------------------
CREATE TABLE core.events (
    event_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    module_id      TEXT NOT NULL,
    module_version TEXT NOT NULL,
    title          TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('DRAFT', 'OPEN', 'FROZEN', 'CLOSED')),
    frozen_at      TIMESTAMPTZ NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (module_id, module_version) REFERENCES core.module_registry(module_id, version)
);

-- Core translates gid <-> local_id so modules never see global gid and cannot join databases
CREATE TABLE core.id_map (
    event_id       UUID NOT NULL REFERENCES core.events(event_id) ON DELETE CASCADE,
    local_id       TEXT NOT NULL,
    gid            UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, local_id),
    UNIQUE (event_id, gid)
);

-- ----------------------------------------------------------------------------
-- 4. Field Registry (Data Catalog with Strict Namespaces)
-- ----------------------------------------------------------------------------
CREATE TYPE core.field_visibility AS ENUM ('public_to_modules', 'private_to_owner', 'pii_only');

CREATE TABLE core.field_registry (
    field_key      TEXT PRIMARY KEY,        -- e.g., core.grade, pii.full_name, mod.probnik_2026.score
    namespace      TEXT NOT NULL CHECK (namespace IN ('core', 'pii') OR namespace LIKE 'mod.%'),
    owner_module   TEXT NOT NULL,           -- 'core' or exact module_id
    data_type      TEXT NOT NULL CHECK (data_type IN ('int', 'decimal', 'string', 'bool', 'enum', 'file_id', 'json')),
    visibility     core.field_visibility NOT NULL,
    description    TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed baseline Core & PII fields
INSERT INTO core.field_registry (field_key, namespace, owner_module, data_type, visibility, description) VALUES
    ('core.grade',         'core', 'core', 'int',    'public_to_modules', 'Текущий класс участника (1..12)'),
    ('core.region',        'core', 'core', 'string', 'public_to_modules', 'Регион участника'),
    ('core.status',        'core', 'core', 'enum',   'public_to_modules', 'Системный статус в сборной'),
    ('pii.full_name',      'pii',  'core', 'string', 'pii_only',          'ФИО участника (только Драйверы)'),
    ('pii.parent_name',    'pii',  'core', 'string', 'pii_only',          'ФИО родителя/представителя'),
    ('pii.parent_phone',   'pii',  'core', 'string', 'pii_only',          'Телефон родителя'),
    ('pii.email',          'pii',  'core', 'string', 'pii_only',          'Email участника'),
    ('pii.tg_chat_id',     'pii',  'core', 'string', 'pii_only',          'Telegram chat_id для Почтальона'),
    ('pii.max_id',         'pii',  'core', 'string', 'pii_only',          'MAX ID для Почтальона')
ON CONFLICT (field_key) DO NOTHING;

-- ----------------------------------------------------------------------------
-- 5. Stone #3: Append-Only Facts (Scores, Statuses, Tags, File References)
-- ----------------------------------------------------------------------------
CREATE TABLE core.facts (
    fact_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    gid            UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    event_id       UUID NULL REFERENCES core.events(event_id) ON DELETE RESTRICT,
    field_key      TEXT NOT NULL REFERENCES core.field_registry(field_key) ON DELETE RESTRICT,
    value_json     JSONB NOT NULL,
    grade_at_event SMALLINT NULL,           -- Snapshot of grade at time of recording
    supersedes_id  UUID NULL UNIQUE REFERENCES core.facts(fact_id),
    idempotency_key TEXT NOT NULL UNIQUE,
    created_by     TEXT NOT NULL,           -- 'module:<id>' or 'user:<uuid>'
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_facts_gid_field ON core.facts (gid, field_key, created_at DESC);
CREATE INDEX idx_facts_event ON core.facts (event_id, field_key);

-- ----------------------------------------------------------------------------
-- 6. Centralized File Registry (2 Classes: pii_vault vs event_ttl)
-- ----------------------------------------------------------------------------
CREATE TYPE core.file_class AS ENUM ('pii_vault', 'event_ttl');

CREATE TABLE core.file_registry (
    file_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_class     core.file_class NOT NULL,
    owner_gid      UUID NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    event_id       UUID NULL REFERENCES core.events(event_id) ON DELETE SET NULL,
    storage_key    TEXT NOT NULL UNIQUE,    -- Random UUID path on disk/S3 (no original filename)
    mime_type      TEXT NOT NULL,
    size_bytes     BIGINT NOT NULL CHECK (size_bytes > 0),
    is_encrypted   BOOLEAN NOT NULL DEFAULT TRUE,
    key_version    SMALLINT NULL,
    expires_at     TIMESTAMPTZ NULL,        -- Required for event_ttl, NULL for pii_vault
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (file_class = 'pii_vault' AND is_encrypted = TRUE AND key_version IS NOT NULL)
        OR (file_class = 'event_ttl' AND expires_at IS NOT NULL)
    )
);

-- ----------------------------------------------------------------------------
-- 7. One-Time Delivery Tickets for Notifier Driver (Zero Bulk PII Access)
-- ----------------------------------------------------------------------------
CREATE TABLE core.delivery_tickets (
    ticket_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    gid              UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    event_id         UUID NULL REFERENCES core.events(event_id) ON DELETE SET NULL,
    template_id      TEXT NOT NULL,
    flat_vars        JSONB NOT NULL DEFAULT '{}'::jsonb,
    channel_priority TEXT[] NOT NULL DEFAULT ARRAY['TG', 'MAX', 'EMAIL'],
    idempotency_key  TEXT NOT NULL UNIQUE,
    status           TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT', 'RETRY', 'DEAD_LETTER')),
    attempts         SMALLINT NOT NULL DEFAULT 0,
    next_retry_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    consumed_at      TIMESTAMPTZ NULL,      -- Atomically stamped when Notifier fetches 1 contact
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_delivery_pending ON core.delivery_tickets (status, next_retry_at)
    WHERE status IN ('PENDING', 'RETRY');

-- ============================================================================
-- Olympiad Contingent System — Consolidated Clean PostgreSQL 16 Schema
-- Single idempotent initialization file (replaces legacy 001..006 migrations).
-- Schemas:
--   1) core      — Subjects (gid), Events, Facts, id_map, field_registry, auth,
--                  roles, settings, invites, SSO tickets, camps, imports
--   2) pii_vault — AEAD-encrypted PII (isolated schema, master key outside DB)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS core;
CREATE SCHEMA IF NOT EXISTS pii_vault;

-- Native Russian е/ё-insensitive normalization helper for SQL searches
CREATE OR REPLACE FUNCTION core.norm_ru(val TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE AS $$
    SELECT replace(lower(COALESCE(val, '')), 'ё', 'е');
$$;

-- ----------------------------------------------------------------------------
-- 1. Core Auth, Roles & Module Registry
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS core.users (
    user_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    login           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'USER'
                    CHECK (role IN ('ADMIN', 'TRAINER', 'REVIEWER', 'VENUE_ADMIN', 'APPLICANT', 'USER', 'SUPPORT')),
    subject_gid     UUID NULL,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    status          TEXT NOT NULL DEFAULT 'ACTIVE'
                    CHECK (status IN ('ACTIVE', 'PENDING', 'BLOCKED')),
    invited_by_code TEXT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS core.sessions (
    session_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS core.user_global_roles (
    user_id        UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    role_code      TEXT NOT NULL CHECK (
        role_code IN (
            'SYSTEM_ADMIN',
            'SITE_ADMIN',
            'EVENT_ORGANIZER',
            'CAMP_CURATOR',
            'TEAM_LEADER',
            'TEACHER',
            'JURY',
            'STUDENT',
            'PARENT',
            'SUPPORT',
            'DOSSIER_VIEWER',
            'FULL_DOSSIER_ACCESS',
            'USER'
        )
    ),
    granted_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, role_code)
);

CREATE TABLE IF NOT EXISTS core.module_registry (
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
-- 2. Subjects (Blind GID) + Isolated PII Vault + Relations
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS core.subjects (
    gid             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    grade           SMALLINT NULL CHECK (grade BETWEEN 1 AND 12),
    region          TEXT NULL,
    status          TEXT NOT NULL DEFAULT 'ACTIVE',
    merged_into_gid UUID NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    version         INTEGER NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_subjects_no_self_merge CHECK (merged_into_gid IS NULL OR merged_into_gid <> gid)
);

CREATE TABLE IF NOT EXISTS pii_vault.subject_pii (
    gid            UUID PRIMARY KEY REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    ciphertext     BYTEA NOT NULL,          -- AES-256-GCM encrypted JSON of PII fields
    nonce          BYTEA NOT NULL,          -- 12-byte unique nonce per write
    key_version    SMALLINT NOT NULL DEFAULT 1,
    identity_hash  BYTEA NOT NULL UNIQUE,   -- HMAC-SHA256 for deduplication without revealing PII
    version        INTEGER NOT NULL DEFAULT 1,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS core.subject_relations (
    user_id        UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    child_gid      UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    relation_type  TEXT NOT NULL CHECK (relation_type IN ('LEGAL_GUARDIAN', 'TEAM_LEADER')),
    verified_by    UUID NULL REFERENCES core.users(user_id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, child_gid, relation_type)
);

-- ----------------------------------------------------------------------------
-- 3. Events, Pairwise ID Translation & Per-Event Roles
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS core.events (
    event_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    module_id      TEXT NOT NULL,
    module_version TEXT NOT NULL,
    title          TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('DRAFT', 'OPEN', 'FROZEN', 'CLOSED')),
    audit_level    TEXT NOT NULL DEFAULT 'STANDARD' CHECK (audit_level IN ('STANDARD', 'PROTOCOL')),
    config_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    frozen_at      TIMESTAMPTZ NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (module_id, module_version) REFERENCES core.module_registry(module_id, version)
);

CREATE TABLE IF NOT EXISTS core.id_map (
    event_id       UUID NOT NULL REFERENCES core.events(event_id) ON DELETE CASCADE,
    local_id       TEXT NOT NULL,
    gid            UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, local_id),
    UNIQUE (event_id, gid)
);

CREATE TABLE IF NOT EXISTS core.event_roles (
    event_id       UUID NOT NULL REFERENCES core.events(event_id) ON DELETE CASCADE,
    user_id        UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    role_code      TEXT NOT NULL,
    scope_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    granted_by     UUID NULL REFERENCES core.users(user_id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, user_id, role_code)
);

CREATE INDEX IF NOT EXISTS idx_event_roles_user ON core.event_roles (user_id, event_id);

-- ----------------------------------------------------------------------------
-- 4. Field Registry (Data Catalog with Strict Namespaces)
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'field_visibility' AND n.nspname = 'core') THEN
        CREATE TYPE core.field_visibility AS ENUM ('public_to_modules', 'private_to_owner', 'pii_only');
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS core.field_registry (
    field_key          TEXT PRIMARY KEY,
    namespace          TEXT NOT NULL CHECK (namespace IN ('core', 'pii') OR namespace LIKE 'mod.%'),
    owner_module       TEXT NOT NULL,
    data_type          TEXT NOT NULL CHECK (data_type IN ('int', 'decimal', 'string', 'bool', 'enum', 'file_id', 'json')),
    visibility         core.field_visibility NOT NULL,
    visible_to_subject BOOLEAN NOT NULL DEFAULT FALSE,
    description        TEXT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO core.field_registry (field_key, namespace, owner_module, data_type, visibility, visible_to_subject, description) VALUES
    ('core.grade',         'core', 'core', 'int',    'public_to_modules', TRUE,  'Текущий класс участника (1..12)'),
    ('core.region',        'core', 'core', 'string', 'public_to_modules', TRUE,  'Регион участника'),
    ('core.status',        'core', 'core', 'enum',   'public_to_modules', TRUE,  'Системный статус в сборной'),
    ('pii.full_name',      'pii',  'core', 'string', 'pii_only',          FALSE, 'ФИО участника (только Драйверы)'),
    ('pii.parent_name',    'pii',  'core', 'string', 'pii_only',          FALSE, 'ФИО родителя/представителя'),
    ('pii.parent_phone',   'pii',  'core', 'string', 'pii_only',          FALSE, 'Телефон родителя'),
    ('pii.email',          'pii',  'core', 'string', 'pii_only',          FALSE, 'Email участника'),
    ('pii.tg_chat_id',     'pii',  'core', 'string', 'pii_only',          FALSE, 'Telegram chat_id для Почтальона'),
    ('pii.max_id',         'pii',  'core', 'string', 'pii_only',          FALSE, 'MAX ID для Почтальона')
ON CONFLICT (field_key) DO NOTHING;

-- ----------------------------------------------------------------------------
-- 5. Append-Only Facts (Scores, Statuses, Tags, File References)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS core.facts (
    fact_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    gid             UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    event_id        UUID NULL REFERENCES core.events(event_id) ON DELETE RESTRICT,
    field_key       TEXT NOT NULL REFERENCES core.field_registry(field_key) ON DELETE RESTRICT,
    value_json      JSONB NOT NULL,
    grade_at_event  SMALLINT NULL,
    supersedes_id   UUID NULL UNIQUE REFERENCES core.facts(fact_id),
    idempotency_key TEXT NOT NULL UNIQUE,
    created_by      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_facts_gid_field ON core.facts (gid, field_key, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_facts_event ON core.facts (event_id, field_key);

-- ----------------------------------------------------------------------------
-- 6. Centralized File Registry
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'file_class' AND n.nspname = 'core') THEN
        CREATE TYPE core.file_class AS ENUM ('pii_vault', 'event_ttl');
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS core.file_registry (
    file_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_class       core.file_class NOT NULL,
    owner_gid        UUID NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    event_id         UUID NULL REFERENCES core.events(event_id) ON DELETE SET NULL,
    storage_key      TEXT NOT NULL UNIQUE,
    mime_type        TEXT NOT NULL,
    size_bytes       BIGINT NOT NULL CHECK (size_bytes > 0),
    is_encrypted     BOOLEAN NOT NULL DEFAULT TRUE,
    key_version      SMALLINT NULL,
    expires_at       TIMESTAMPTZ NULL,
    retention_policy TEXT NOT NULL DEFAULT 'event_short'
                     CHECK (retention_policy IN ('event_short', 'event_tactical', 'legal_archive', 'profile_permanent')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (file_class = 'pii_vault' AND is_encrypted = TRUE AND key_version IS NOT NULL)
        OR (file_class = 'event_ttl' AND expires_at IS NOT NULL)
    )
);

-- ----------------------------------------------------------------------------
-- 7. Delivery Tickets (Notifier Driver)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS core.delivery_tickets (
    ticket_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    gid              UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    event_id         UUID NULL REFERENCES core.events(event_id) ON DELETE SET NULL,
    template_id      TEXT NOT NULL,
    flat_vars        JSONB NOT NULL DEFAULT '{}'::jsonb,
    channel_priority TEXT[] NOT NULL DEFAULT ARRAY['TG', 'MAX', 'EMAIL'],
    idempotency_key  TEXT NOT NULL UNIQUE,
    status           TEXT NOT NULL DEFAULT 'PENDING'
                     CHECK (status IN ('PENDING', 'SENT', 'RETRY', 'DEAD_LETTER', 'CANCELLED')),
    attempts         SMALLINT NOT NULL DEFAULT 0,
    next_retry_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    consumed_at      TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_delivery_pending ON core.delivery_tickets (status, next_retry_at)
    WHERE status IN ('PENDING', 'RETRY');

-- ----------------------------------------------------------------------------
-- 8. Site Settings, Invites & External SSO Tickets
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS core.site_settings (
    key        TEXT PRIMARY KEY,
    value_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO core.site_settings (key, value_json) VALUES
    ('site_title', '"Олимпиадная система"'::jsonb),
    ('site_subtitle', '"Единый портал олимпиадного контингента"'::jsonb),
    ('support_contact', '""'::jsonb),
    ('registration_mode', '"closed"'::jsonb),
    ('announcement_banner', '""'::jsonb),
    ('nav_apps', '[]'::jsonb),
    ('site_timezone', '"Europe/Moscow"'::jsonb),
    ('meal_cutoffs', '{"breakfast":"09:00","lunch":"14:00","dinner":"19:00"}'::jsonb)
ON CONFLICT (key) DO NOTHING;

CREATE TABLE IF NOT EXISTS core.invites (
    code                TEXT PRIMARY KEY,
    label               TEXT NOT NULL DEFAULT '',
    preset_global_role  TEXT NOT NULL DEFAULT 'STUDENT',
    preset_event_id     UUID REFERENCES core.events(event_id) ON DELETE SET NULL,
    preset_event_role   TEXT,
    max_uses            INT CHECK (max_uses IS NULL OR max_uses > 0),
    used_count          INT NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    requires_approval   BOOLEAN NOT NULL DEFAULT FALSE,
    link_to_subject_gid UUID REFERENCES core.subjects(gid) ON DELETE CASCADE,
    link_relation_type  TEXT,
    expires_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_by          UUID REFERENCES core.users(user_id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_invites_active
    ON core.invites (expires_at)
    WHERE revoked_at IS NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_users_invited_by_code') THEN
        ALTER TABLE core.users
            ADD CONSTRAINT fk_users_invited_by_code
            FOREIGN KEY (invited_by_code) REFERENCES core.invites(code) ON DELETE SET NULL;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS core.sso_tickets (
    ticket     TEXT PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    module_id  TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_sso_tickets_exp
    ON core.sso_tickets (expires_at)
    WHERE used_at IS NULL;

-- ----------------------------------------------------------------------------
-- 9. Training Camp Applications & Tabular Import Audit
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS core.camp_applications (
    event_id          UUID NOT NULL REFERENCES core.events(event_id) ON DELETE CASCADE,
    gid               UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE CASCADE,
    status            TEXT NOT NULL DEFAULT 'SELECTED' CHECK (
        status IN (
            'SELECTED',
            'INVITED',
            'REMINDED',
            'DOCS_UPLOADED',
            'DOCS_VERIFIED',
            'DOCS_REJECTED',
            'CONFIRMED',
            'CHECKED_IN',
            'DEPARTED',
            'DECLINED'
        )
    ),
    selection_source  TEXT NOT NULL DEFAULT 'rating',
    questionnaire_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    docs_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    moderator_comment TEXT NOT NULL DEFAULT '',
    invited_at        TIMESTAMPTZ,
    reminded_at       TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, gid)
);

CREATE INDEX IF NOT EXISTS idx_camp_apps_event_status
    ON core.camp_applications (event_id, status);

CREATE TABLE IF NOT EXISTS core.import_batches (
    batch_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id      UUID REFERENCES core.events(event_id) ON DELETE SET NULL,
    field_key     TEXT NOT NULL,
    filename      TEXT NOT NULL,
    total_rows    INT NOT NULL DEFAULT 0,
    matched_rows  INT NOT NULL DEFAULT 0,
    rejected_rows INT NOT NULL DEFAULT 0,
    created_by    UUID REFERENCES core.users(user_id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

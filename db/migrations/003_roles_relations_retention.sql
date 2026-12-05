-- ============================================================================
-- Wave 4 Migration (003):
--   1) core.events.config_json (per-event settings for reusable module templates)
--   2) core.subjects.merged_into_gid (non-destructive duplicate account merge)
--   3) core.field_registry.visible_to_subject (deny-by-default for /core/me)
--   4) core.user_global_roles (multi-role global permissions, incl. SUPPORT)
--   5) core.event_roles (extensible per-event roles declared in module manifest)
--   6) core.subject_relations (LEGAL_GUARDIAN / TEAM_LEADER links)
--   7) core.file_registry.retention_policy (4 clear retention presets)
-- Safe and idempotent on an existing Wave 0..3.5 database.
-- ============================================================================

ALTER TABLE core.events
    ADD COLUMN IF NOT EXISTS config_json JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE core.subjects
    ADD COLUMN IF NOT EXISTS merged_into_gid UUID NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_subjects_no_self_merge'
    ) THEN
        ALTER TABLE core.subjects
            ADD CONSTRAINT chk_subjects_no_self_merge CHECK (merged_into_gid IS NULL OR merged_into_gid <> gid);
    END IF;
END $$;

ALTER TABLE core.field_registry
    ADD COLUMN IF NOT EXISTS visible_to_subject BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE core.field_registry
SET visible_to_subject = TRUE
WHERE field_key IN ('core.grade', 'core.region', 'core.status');

-- Multi-role global permissions (backward-compatible backfill from core.users.role)
CREATE TABLE IF NOT EXISTS core.user_global_roles (
    user_id        UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    role_code      TEXT NOT NULL CHECK (role_code IN ('SYSTEM_ADMIN', 'SUPPORT', 'STAFF_MODERATOR', 'USER')),
    granted_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, role_code)
);

INSERT INTO core.user_global_roles (user_id, role_code)
SELECT
    user_id,
    CASE role
        WHEN 'ADMIN' THEN 'SYSTEM_ADMIN'
        ELSE 'USER'
    END
FROM core.users
ON CONFLICT (user_id, role_code) DO NOTHING;

-- Extensible per-event roles (role_code validated against event module's manifest.yaml)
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

-- Point-to-point relations (Parent/Guardian -> Child, Team Leader -> Student)
CREATE TABLE IF NOT EXISTS core.subject_relations (
    user_id        UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    child_gid      UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE RESTRICT,
    relation_type  TEXT NOT NULL CHECK (relation_type IN ('LEGAL_GUARDIAN', 'TEAM_LEADER')),
    verified_by    UUID NULL REFERENCES core.users(user_id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, child_gid, relation_type)
);

-- 4 explicit retention presets for File Vault
ALTER TABLE core.file_registry
    ADD COLUMN IF NOT EXISTS retention_policy TEXT NOT NULL DEFAULT 'event_short'
    CHECK (retention_policy IN ('event_short', 'event_tactical', 'legal_archive', 'profile_permanent'));

-- Wave 6 Migration: Site settings, flexible invites, user lifecycle statuses, and External Services SSO tickets.
-- Idempotent and safe to run on existing Wave 4/5 databases or fresh installs.

CREATE TABLE IF NOT EXISTS core.site_settings (
    key TEXT PRIMARY KEY,
    value_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO core.site_settings (key, value_json) VALUES
    ('site_title', '"Олимпиадная система"'::jsonb),
    ('site_subtitle', '"Единый портал олимпиадного контингента"'::jsonb),
    ('support_contact', '""'::jsonb),
    ('registration_mode', '"closed"'::jsonb),
    ('announcement_banner', '""'::jsonb),
    ('nav_apps', '[]'::jsonb)
ON CONFLICT (key) DO NOTHING;

CREATE TABLE IF NOT EXISTS core.invites (
    code TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    preset_global_role TEXT NOT NULL DEFAULT 'STUDENT',
    preset_event_id UUID REFERENCES core.events(event_id) ON DELETE SET NULL,
    preset_event_role TEXT,
    max_uses INT CHECK (max_uses IS NULL OR max_uses > 0),
    used_count INT NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    link_to_subject_gid UUID REFERENCES core.subjects(gid) ON DELETE CASCADE,
    link_relation_type TEXT,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_by UUID REFERENCES core.users(user_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_invites_active
    ON core.invites (expires_at)
    WHERE revoked_at IS NULL;

ALTER TABLE core.users
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'ACTIVE';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_users_status'
    ) THEN
        ALTER TABLE core.users
            ADD CONSTRAINT chk_users_status CHECK (status IN ('ACTIVE', 'PENDING', 'BLOCKED'));
    END IF;
END $$;

ALTER TABLE core.users
    ADD COLUMN IF NOT EXISTS invited_by_code TEXT REFERENCES core.invites(code) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS core.sso_tickets (
    ticket TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES core.users(user_id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_sso_tickets_exp
    ON core.sso_tickets (expires_at)
    WHERE used_at IS NULL;

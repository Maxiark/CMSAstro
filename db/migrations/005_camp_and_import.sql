-- Wave 7 Migration: Training Camp lifecycle (statuses, questionnaire, docs) & Tabular Import audit.
-- Idempotent and safe to run on existing Wave 6 databases or fresh installs.

CREATE TABLE IF NOT EXISTS core.camp_applications (
    event_id UUID NOT NULL REFERENCES core.events(event_id) ON DELETE CASCADE,
    gid UUID NOT NULL REFERENCES core.subjects(gid) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'SELECTED' CHECK (
        status IN (
            'SELECTED',
            'INVITED',
            'REMINDED',
            'DOCS_UPLOADED',
            'DOCS_VERIFIED',
            'DOCS_REJECTED',
            'CONFIRMED',
            'DECLINED'
        )
    ),
    selection_source TEXT NOT NULL DEFAULT 'rating',
    questionnaire_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    docs_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    moderator_comment TEXT NOT NULL DEFAULT '',
    invited_at TIMESTAMPTZ,
    reminded_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, gid)
);

CREATE INDEX IF NOT EXISTS idx_camp_apps_event_status
    ON core.camp_applications (event_id, status);

CREATE TABLE IF NOT EXISTS core.import_batches (
    batch_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id UUID REFERENCES core.events(event_id) ON DELETE SET NULL,
    field_key TEXT NOT NULL,
    filename TEXT NOT NULL,
    total_rows INT NOT NULL DEFAULT 0,
    matched_rows INT NOT NULL DEFAULT 0,
    rejected_rows INT NOT NULL DEFAULT 0,
    created_by UUID REFERENCES core.users(user_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

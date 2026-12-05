-- ============================================================================
-- Wave 3.5 Migration: Per-event Audit Level (STANDARD vs PROTOCOL)
-- Safe to apply on an existing Wave 0..3 database.
-- ============================================================================

ALTER TABLE core.events
    ADD COLUMN IF NOT EXISTS audit_level TEXT NOT NULL DEFAULT 'STANDARD'
    CHECK (audit_level IN ('STANDARD', 'PROTOCOL'));

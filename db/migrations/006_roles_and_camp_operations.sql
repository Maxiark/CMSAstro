-- Wave 9 Migration: Expand global role codes for self-registration & invites,
-- and add on-camp operational statuses (CHECKED_IN, DEPARTED).
-- Idempotent and safe to run on existing Wave 5-8 databases or fresh installs.

-- 1. Expand core.user_global_roles role_code CHECK constraint to allow all portal roles.
DO $$
DECLARE
    cname TEXT;
BEGIN
    SELECT conname INTO cname
    FROM pg_constraint
    WHERE conrelid = 'core.user_global_roles'::regclass
      AND contype = 'c';
    IF cname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE core.user_global_roles DROP CONSTRAINT %I', cname);
    END IF;
    ALTER TABLE core.user_global_roles
        ADD CONSTRAINT chk_user_global_roles_code CHECK (
            role_code IN (
                'SYSTEM_ADMIN',
                'SITE_ADMIN',
                'SUPPORT',
                'STAFF_MODERATOR',
                'USER',
                'STUDENT',
                'PARENT',
                'TEAM_LEADER',
                'CAMP_CURATOR',
                'TEACHER',
                'JURY',
                'JURY_CHAIR',
                'EVENT_ORGANIZER',
                'LEADER_MODERATOR',
                'VENUE_ADMIN',
                'DOSSIER_VIEWER',
                'FULL_DOSSIER_ACCESS'
            )
        );
END $$;

-- 2. Expand core.camp_applications status CHECK constraint with CHECKED_IN and DEPARTED.
DO $$
DECLARE
    cname TEXT;
BEGIN
    SELECT conname INTO cname
    FROM pg_constraint
    WHERE conrelid = 'core.camp_applications'::regclass
      AND contype = 'c';
    IF cname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE core.camp_applications DROP CONSTRAINT %I', cname);
    END IF;
    ALTER TABLE core.camp_applications
        ADD CONSTRAINT chk_camp_applications_status CHECK (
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
        );
END $$;

-- 3. Native Russian е/ё-insensitive normalization helper for SQL searches.
CREATE OR REPLACE FUNCTION core.norm_ru(val TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE AS $$
    SELECT replace(lower(COALESCE(val, '')), 'ё', 'е');
$$;

-- 4. Allow CANCELLED status on core.delivery_tickets for selective mailing cancellation.
DO $$
DECLARE
    cname TEXT;
BEGIN
    SELECT conname INTO cname
    FROM pg_constraint
    WHERE conrelid = 'core.delivery_tickets'::regclass
      AND contype = 'c';
    IF cname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE core.delivery_tickets DROP CONSTRAINT %I', cname);
    END IF;
    ALTER TABLE core.delivery_tickets
        ADD CONSTRAINT chk_delivery_tickets_status CHECK (
            status IN ('PENDING', 'SENT', 'RETRY', 'DEAD_LETTER', 'CANCELLED')
        );
END $$;

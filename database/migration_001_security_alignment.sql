
-- ==========================================
-- LifeQuest Database Migration 001
-- Security Requirements Alignment
-- Date: November 25, 2026
-- ==========================================

BEGIN;

-- 1. Align name extension with the
-- instructor's maximum name length.

ALTER TABLE public.users
    ALTER COLUMN name_extension TYPE VARCHAR(50);


-- 2. Align email length with Section 4.8.

ALTER TABLE public.users
    ALTER COLUMN email TYPE VARCHAR(100);

ALTER TABLE public.email_otps
    ALTER COLUMN email TYPE VARCHAR(100);


-- 3. Support all three OTP purposes
-- required by Section 6.2.

ALTER TABLE public.email_otps
    DROP CONSTRAINT email_otps_purpose_check;

ALTER TABLE public.email_otps
    ADD CONSTRAINT email_otps_purpose_check
    CHECK (
        purpose IN (
            'registration',
            'login',
            'password_reset'
        )
    );


-- 4. Preserve the exact username entered
-- during failed login attempts.

ALTER TABLE public.activity_logs
    ADD COLUMN username_typed TEXT;


COMMIT;

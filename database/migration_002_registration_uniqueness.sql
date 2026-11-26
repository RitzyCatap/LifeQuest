
-- Migration 002
-- Enforce case-insensitive registration uniqueness

BEGIN;

CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_unique
ON public.users (LOWER(email));

CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique
ON public.users (LOWER(username));

COMMIT;

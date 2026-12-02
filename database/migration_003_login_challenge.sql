-- Migration 003
-- Secure login OTP authentication challenges

BEGIN;


-- ==========================================
-- 1. ADD LOGIN CHALLENGE COLUMNS
-- ==========================================

ALTER TABLE public.email_otps

    ADD COLUMN challenge_token_hash
        character varying(64),

    ADD COLUMN challenge_expires_at
        timestamp with time zone,

    ADD COLUMN challenge_ip_address
        inet;


-- ==========================================
-- 2. VALIDATE LOGIN CHALLENGE DATA
-- ==========================================

ALTER TABLE public.email_otps

    ADD CONSTRAINT email_otps_login_challenge_check

    CHECK (

        (
            purpose = 'login'

            AND user_id IS NOT NULL

            AND challenge_token_hash IS NOT NULL

            AND challenge_token_hash
                ~ '^[0-9a-f]{64}$'

            AND challenge_expires_at IS NOT NULL

            AND challenge_ip_address IS NOT NULL

            AND challenge_expires_at > created_at

            AND expires_at <= challenge_expires_at
        )

        OR

        (
            purpose <> 'login'

            AND challenge_token_hash IS NULL

            AND challenge_expires_at IS NULL

            AND challenge_ip_address IS NULL
        )

    );


-- ==========================================
-- 3. PREVENT DUPLICATE ACTIVE CHALLENGES
-- ==========================================

CREATE UNIQUE INDEX email_otps_active_challenge_unique

ON public.email_otps (
    challenge_token_hash
)

WHERE purpose = 'login'
    AND used_at IS NULL;


-- ==========================================
-- 4. ALLOW ONLY ONE PENDING LOGIN PER USER
-- ==========================================

CREATE UNIQUE INDEX email_otps_pending_login_unique

ON public.email_otps (
    user_id
)

WHERE purpose = 'login'
    AND used_at IS NULL;


-- ==========================================
-- 5. OPTIMIZE LOGIN OTP HISTORY LOOKUPS
-- ==========================================

CREATE INDEX idx_email_otps_login_history

ON public.email_otps (
    user_id,
    created_at DESC
)

WHERE purpose = 'login';


-- ==========================================
-- 6. DOCUMENT SECURITY COLUMNS
-- ==========================================

COMMENT ON COLUMN
    public.email_otps.challenge_token_hash

IS 'SHA-256 hash of the pending login challenge token.';


COMMENT ON COLUMN
    public.email_otps.challenge_expires_at

IS 'Absolute expiration of the login challenge, preserved across OTP resends.';


COMMENT ON COLUMN
    public.email_otps.challenge_ip_address

IS 'Normalized source IP address associated with the login challenge.';


COMMIT;
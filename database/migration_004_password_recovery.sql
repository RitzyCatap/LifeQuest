-- Migration 004
-- Secure password recovery and password change challenges

BEGIN;


-- ==========================================
-- 1. CREATE PASSWORD RECOVERY TABLE
-- ==========================================

CREATE TABLE public.password_recovery_challenges (

    recovery_id bigint
        GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    user_id character varying(9)
        NOT NULL
        REFERENCES public.users(id_number)
        ON DELETE CASCADE,

    purpose character varying(20)
        NOT NULL,

    challenge_token_hash character varying(64)
        NOT NULL UNIQUE,

    ip_address inet
        NOT NULL,

    otp_hash text
        NOT NULL,

    otp_expires_at timestamp with time zone
        NOT NULL,

    otp_attempt_count smallint
        NOT NULL DEFAULT 0,

    otp_resend_count smallint
        NOT NULL DEFAULT 0,

    otp_last_sent_at timestamp with time zone
        NOT NULL DEFAULT clock_timestamp(),

    otp_verified_at timestamp with time zone,

    answer_attempt_count smallint
        NOT NULL DEFAULT 0,

    answers_verified_at timestamp with time zone,

    created_at timestamp with time zone
        NOT NULL DEFAULT clock_timestamp(),

    expires_at timestamp with time zone
        NOT NULL,

    completed_at timestamp with time zone,

    invalidated_at timestamp with time zone,


    -- ======================================
    -- 2. SECURITY CONSTRAINTS
    -- ======================================

    CONSTRAINT recovery_purpose_check

        CHECK (
            purpose IN (
                'forgot_password',
                'change_password'
            )
        ),

    CONSTRAINT recovery_token_hash_check

        CHECK (
            challenge_token_hash
                ~ '^[0-9a-f]{64}$'
        ),

    CONSTRAINT recovery_otp_hash_check

        CHECK (
            otp_hash ~ '^[0-9a-f]{64}$'
        ),

    CONSTRAINT recovery_otp_attempt_check

        CHECK (
            otp_attempt_count BETWEEN 0 AND 3
        ),

    CONSTRAINT recovery_otp_resend_check

        CHECK (
            otp_resend_count BETWEEN 0 AND 3
        ),

    CONSTRAINT recovery_answer_attempt_check

        CHECK (
            answer_attempt_count BETWEEN 0 AND 3
        ),

    CONSTRAINT recovery_expiry_check

        CHECK (
            expires_at > created_at
        ),

    CONSTRAINT recovery_otp_expiry_check

        CHECK (
            otp_expires_at > created_at

            AND otp_expires_at <= expires_at
        ),

    CONSTRAINT recovery_otp_verified_check

        CHECK (
            otp_verified_at IS NULL

            OR (
                otp_verified_at >= created_at

                AND otp_verified_at < otp_expires_at
            )
        ),

    CONSTRAINT recovery_answers_verified_check

        CHECK (
            answers_verified_at IS NULL

            OR (
                otp_verified_at IS NOT NULL

                AND answers_verified_at >= otp_verified_at

                AND answers_verified_at < expires_at
            )
        ),

    CONSTRAINT recovery_completion_check

        CHECK (
            completed_at IS NULL

            OR (
                otp_verified_at IS NOT NULL

                AND answers_verified_at IS NOT NULL

                AND completed_at >= answers_verified_at

                AND completed_at < expires_at
            )
        ),

    CONSTRAINT recovery_invalidation_check

        CHECK (
            invalidated_at IS NULL

            OR invalidated_at >= created_at
        ),

    CONSTRAINT recovery_terminal_state_check

        CHECK (
            completed_at IS NULL

            OR invalidated_at IS NULL
        )

);


-- ==========================================
-- 3. ALLOW ONE PENDING RECOVERY PER ACCOUNT
-- ==========================================

CREATE UNIQUE INDEX
    password_recovery_pending_user_unique

ON public.password_recovery_challenges (
    user_id
)

WHERE completed_at IS NULL
    AND invalidated_at IS NULL;


-- ==========================================
-- 4. OPTIMIZE RECOVERY HISTORY LOOKUPS
-- ==========================================

CREATE INDEX idx_password_recovery_user_history

ON public.password_recovery_challenges (
    user_id,
    created_at DESC
);


CREATE INDEX idx_password_recovery_ip_history

ON public.password_recovery_challenges (
    ip_address,
    created_at DESC
);


-- ==========================================
-- 5. APPLICATION DATABASE PERMISSIONS
-- ==========================================

REVOKE ALL

ON TABLE public.password_recovery_challenges

FROM PUBLIC;


GRANT SELECT, INSERT, UPDATE

ON TABLE public.password_recovery_challenges

TO lifequest_app;


GRANT USAGE, SELECT

ON SEQUENCE
    public.password_recovery_challenges_recovery_id_seq

TO lifequest_app;


-- ==========================================
-- 6. DOCUMENT SECURITY DESIGN
-- ==========================================

COMMENT ON TABLE
    public.password_recovery_challenges

IS 'Temporary multi-stage password recovery and password change challenges.';


COMMENT ON COLUMN
    public.password_recovery_challenges.challenge_token_hash

IS 'SHA-256 hash of the recovery challenge token.';


COMMENT ON COLUMN
    public.password_recovery_challenges.otp_hash

IS 'HMAC-SHA256 hash of the password recovery OTP.';


COMMENT ON COLUMN
    public.password_recovery_challenges.expires_at

IS 'Absolute recovery challenge expiration that cannot be extended by OTP resends.';

-- ==========================================
-- ENFORCE LEAST PRIVILEGE
-- ==========================================

REVOKE CREATE ON SCHEMA public FROM lifequest_app;

GRANT USAGE ON SCHEMA public TO lifequest_app;

COMMIT;
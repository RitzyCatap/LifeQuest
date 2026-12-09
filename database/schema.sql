--
-- PostgreSQL database dump
--

\restrict lWEXUpTXDDvDhPOp8r95ULBBUNVngciWQB9874SnhcvjNHnA9iN4DGaKkcVoSlT

-- Dumped from database version 18.6
-- Dumped by pg_dump version 18.6

-- Started on 2026-11-25 11:29:30

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- TOC entry 226 (class 1259 OID 25228)
-- Name: account_lockouts; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.account_lockouts (
    user_id character varying(9) NOT NULL,
    failed_attempts integer DEFAULT 0 NOT NULL,
    lockout_tier smallint DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    last_failed_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT account_lockouts_failed_attempts_check CHECK ((failed_attempts >= 0)),
    CONSTRAINT account_lockouts_lockout_tier_check CHECK (((lockout_tier >= 0) AND (lockout_tier <= 3)))
);


ALTER TABLE public.account_lockouts OWNER TO postgres;

--
-- TOC entry 231 (class 1259 OID 25292)
-- Name: activity_logs; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.activity_logs (
    log_id bigint NOT NULL,
    user_id character varying(9),
    username_typed TEXT,
    event_type character varying(100) NOT NULL,
    event_description text NOT NULL,
    event_status character varying(20) NOT NULL,
    ip_address inet,
    user_agent text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT activity_logs_event_status_check CHECK (((event_status)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'warning'::character varying, 'blocked'::character varying])::text[])))
);


ALTER TABLE public.activity_logs OWNER TO postgres;

--
-- TOC entry 230 (class 1259 OID 25291)
-- Name: activity_logs_log_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
--

ALTER TABLE public.activity_logs ALTER COLUMN log_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.activity_logs_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- TOC entry 223 (class 1259 OID 25177)
-- Name: email_otps; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.email_otps (
    otp_id bigint NOT NULL,
    user_id character varying(9),
    email character varying(100) NOT NULL,
    purpose character varying(30) NOT NULL,
    otp_hash text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    attempt_count smallint DEFAULT 0 NOT NULL,
    resend_count smallint DEFAULT 0 NOT NULL,
    last_sent_at timestamp with time zone DEFAULT now() NOT NULL,
    used_at timestamp with time zone,
    challenge_token_hash character varying(64),
    challenge_expires_at timestamp with time zone,
    challenge_ip_address inet,
    CONSTRAINT email_otps_attempt_count_check CHECK (((attempt_count >= 0) AND (attempt_count <= 3))),
    CONSTRAINT email_otps_check CHECK ((expires_at > created_at)),
    CONSTRAINT email_otps_purpose_check CHECK (((purpose)::text = ANY ((ARRAY['registration'::character varying, 'password_reset'::character varying, 'login'::character varying])::text[]))),
    CONSTRAINT email_otps_resend_count_check CHECK (((resend_count >= 0) AND (resend_count <= 3))),

    CONSTRAINT email_otps_login_challenge_check CHECK (
        (
            purpose = 'login'
            AND user_id IS NOT NULL
            AND challenge_token_hash IS NOT NULL
            AND challenge_token_hash ~ '^[0-9a-f]{64}$'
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
    )
);


ALTER TABLE public.email_otps OWNER TO postgres;

--
-- TOC entry 222 (class 1259 OID 25176)
-- Name: email_otps_otp_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
--

ALTER TABLE public.email_otps ALTER COLUMN otp_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.email_otps_otp_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- TOC entry 227 (class 1259 OID 25247)
-- Name: ip_blocks; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.ip_blocks (
    ip_address inet NOT NULL,
    failed_attempts integer NOT NULL,
    blocked_at timestamp with time zone DEFAULT now() NOT NULL,
    blocked_until timestamp with time zone,
    block_reason character varying(255) NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    unblocked_at timestamp with time zone,
    CONSTRAINT ip_blocks_check CHECK (((blocked_until IS NULL) OR (blocked_until > blocked_at))),
    CONSTRAINT ip_blocks_failed_attempts_check CHECK ((failed_attempts >= 10))
);


ALTER TABLE public.ip_blocks OWNER TO postgres;

--
-- TOC entry 225 (class 1259 OID 25207)
-- Name: login_attempts; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.login_attempts (
    attempt_id bigint NOT NULL,
    user_id character varying(9),
    attempted_username character varying(255) NOT NULL,
    ip_address inet NOT NULL,
    is_successful boolean DEFAULT false NOT NULL,
    failure_reason character varying(100),
    attempted_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.login_attempts OWNER TO postgres;

--
-- TOC entry 224 (class 1259 OID 25206)
-- Name: login_attempts_attempt_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
--

ALTER TABLE public.login_attempts ALTER COLUMN attempt_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.login_attempts_attempt_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- TOC entry 235 (class 1259 OID 25344)
-- Name: password_history; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.password_history (
    history_id bigint NOT NULL,
    user_id character varying(9) NOT NULL,
    password_hash text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.password_history OWNER TO postgres;

--
-- TOC entry 234 (class 1259 OID 25343)
-- Name: password_history_history_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
--

ALTER TABLE public.password_history ALTER COLUMN history_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.password_history_history_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- TOC entry 233 (class 1259 OID 25315)
-- Name: security_flags; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.security_flags (
    flag_id bigint NOT NULL,
    user_id character varying(9),
    ip_address inet,
    flag_type character varying(100) NOT NULL,
    description text NOT NULL,
    severity character varying(10) NOT NULL,
    status character varying(20) DEFAULT 'open'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    resolved_by character varying(9),
    CONSTRAINT security_flags_severity_check CHECK (((severity)::text = ANY ((ARRAY['low'::character varying, 'medium'::character varying, 'high'::character varying, 'critical'::character varying])::text[]))),
    CONSTRAINT security_flags_status_check CHECK (((status)::text = ANY ((ARRAY['open'::character varying, 'under_review'::character varying, 'resolved'::character varying])::text[])))
);


ALTER TABLE public.security_flags OWNER TO postgres;

--
-- TOC entry 232 (class 1259 OID 25314)
-- Name: security_flags_flag_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
--

ALTER TABLE public.security_flags ALTER COLUMN flag_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.security_flags_flag_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- TOC entry 220 (class 1259 OID 25146)
-- Name: security_questions; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.security_questions (
    question_id smallint NOT NULL,
    question_text character varying(255) NOT NULL,
    CONSTRAINT security_questions_question_id_check CHECK (((question_id >= 1) AND (question_id <= 8)))
);


ALTER TABLE public.security_questions OWNER TO postgres;

--
-- TOC entry 221 (class 1259 OID 25156)
-- Name: user_security_answers; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.user_security_answers (
    user_id character varying(9) NOT NULL,
    question_id smallint NOT NULL,
    answer_hash text NOT NULL
);


ALTER TABLE public.user_security_answers OWNER TO postgres;

--
-- TOC entry 229 (class 1259 OID 25264)
-- Name: user_sessions; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.user_sessions (
    session_id bigint NOT NULL,
    user_id character varying(9) NOT NULL,
    session_token_hash character varying(64) NOT NULL,
    csrf_token_hash character varying(64) NOT NULL,
    ip_address inet NOT NULL,
    user_agent text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_activity_at timestamp with time zone DEFAULT now() NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT user_sessions_check CHECK ((last_activity_at >= created_at))
);


ALTER TABLE public.user_sessions OWNER TO postgres;

--
-- TOC entry 228 (class 1259 OID 25263)
-- Name: user_sessions_session_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
--

ALTER TABLE public.user_sessions ALTER COLUMN session_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.user_sessions_session_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- TOC entry 219 (class 1259 OID 25105)
-- Name: users; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.users (
    id_number character varying(9) NOT NULL,
    first_name character varying(50) NOT NULL,
    middle_name character varying(50),
    last_name character varying(50) NOT NULL,
    name_extension character varying(50),
    birth_date date NOT NULL,
    street character varying(150) NOT NULL,
    barangay character varying(100) NOT NULL,
    city character varying(100) NOT NULL,
    province character varying(100) NOT NULL,
    country character varying(100) NOT NULL,
    zip_code character varying(4) NOT NULL,
    email character varying(100) NOT NULL,
    username character varying(20) NOT NULL,
    password_hash text NOT NULL,
    primary_goal_category character varying(20) NOT NULL,
    monthly_income_encrypted bytea,
    savings_goal numeric(12,2) NOT NULL,
    target_savings_date date NOT NULL,
    main_motivation character varying(200),
    privacy_consent_at timestamp with time zone NOT NULL,
    is_verified boolean DEFAULT false NOT NULL,
    is_admin boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT users_id_number_check CHECK (((id_number)::text ~ '^[0-9]{4}-[0-9]{4}$'::text)),
    CONSTRAINT users_primary_goal_category_check CHECK (((primary_goal_category)::text = ANY ((ARRAY['Academic'::character varying, 'Personal'::character varying, 'Financial'::character varying, 'Balanced'::character varying])::text[]))),
    CONSTRAINT users_savings_goal_check CHECK (((savings_goal > (0)::numeric) AND (savings_goal <= (10000000)::numeric))),
    CONSTRAINT users_username_check CHECK (((username)::text ~ '^[A-Za-z][A-Za-z0-9]{5,19}$'::text)),
    CONSTRAINT users_zip_code_check CHECK (((zip_code)::text ~ '^[0-9]{4}$'::text))
);


ALTER TABLE public.users OWNER TO postgres;

--
-- TOC entry 4960 (class 2606 OID 25241)
-- Name: account_lockouts account_lockouts_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.account_lockouts
    ADD CONSTRAINT account_lockouts_pkey PRIMARY KEY (user_id);


--
-- TOC entry 4969 (class 2606 OID 25305)
-- Name: activity_logs activity_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.activity_logs
    ADD CONSTRAINT activity_logs_pkey PRIMARY KEY (log_id);


--
-- TOC entry 4954 (class 2606 OID 25200)
-- Name: email_otps email_otps_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.email_otps
    ADD CONSTRAINT email_otps_pkey PRIMARY KEY (otp_id);


--
-- TOC entry 4962 (class 2606 OID 25262)
-- Name: ip_blocks ip_blocks_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.ip_blocks
    ADD CONSTRAINT ip_blocks_pkey PRIMARY KEY (ip_address);


--
-- TOC entry 4958 (class 2606 OID 25220)
-- Name: login_attempts login_attempts_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.login_attempts
    ADD CONSTRAINT login_attempts_pkey PRIMARY KEY (attempt_id);


--
-- TOC entry 4978 (class 2606 OID 25355)
-- Name: password_history password_history_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.password_history
    ADD CONSTRAINT password_history_pkey PRIMARY KEY (history_id);


--
-- TOC entry 4975 (class 2606 OID 25331)
-- Name: security_flags security_flags_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.security_flags
    ADD CONSTRAINT security_flags_pkey PRIMARY KEY (flag_id);


--
-- TOC entry 4948 (class 2606 OID 25153)
-- Name: security_questions security_questions_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.security_questions
    ADD CONSTRAINT security_questions_pkey PRIMARY KEY (question_id);


--
-- TOC entry 4950 (class 2606 OID 25155)
-- Name: security_questions security_questions_question_text_key; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.security_questions
    ADD CONSTRAINT security_questions_question_text_key UNIQUE (question_text);


--
-- TOC entry 4952 (class 2606 OID 25165)
-- Name: user_security_answers user_security_answers_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.user_security_answers
    ADD CONSTRAINT user_security_answers_pkey PRIMARY KEY (user_id, question_id);


--
-- TOC entry 4965 (class 2606 OID 25282)
-- Name: user_sessions user_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.user_sessions
    ADD CONSTRAINT user_sessions_pkey PRIMARY KEY (session_id);


--
-- TOC entry 4967 (class 2606 OID 25284)
-- Name: user_sessions user_sessions_session_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.user_sessions
    ADD CONSTRAINT user_sessions_session_token_hash_key UNIQUE (session_token_hash);


--
-- TOC entry 4942 (class 2606 OID 25143)
-- Name: users users_email_key; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_email_key UNIQUE (email);


--
-- TOC entry 4944 (class 2606 OID 25141)
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id_number);


--
-- TOC entry 4946 (class 2606 OID 25145)
-- Name: users users_username_key; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_username_key UNIQUE (username);


--
-- TOC entry 4970 (class 1259 OID 25311)
-- Name: idx_activity_logs_created; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_activity_logs_created ON public.activity_logs USING btree (created_at DESC);


--
-- TOC entry 4971 (class 1259 OID 25313)
-- Name: idx_activity_logs_event; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_activity_logs_event ON public.activity_logs USING btree (event_type, created_at DESC);


--
-- TOC entry 4972 (class 1259 OID 25312)
-- Name: idx_activity_logs_user; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_activity_logs_user ON public.activity_logs USING btree (user_id, created_at DESC);


--
-- TOC entry 4955 (class 1259 OID 25227)
-- Name: idx_login_attempts_ip; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_login_attempts_ip ON public.login_attempts USING btree (ip_address, attempted_at DESC) WHERE (is_successful = false);


--
-- TOC entry 4956 (class 1259 OID 25226)
-- Name: idx_login_attempts_user; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_login_attempts_user ON public.login_attempts USING btree (user_id, attempted_at DESC);


--
-- TOC entry 4976 (class 1259 OID 25361)
-- Name: idx_password_history_user; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_password_history_user ON public.password_history USING btree (user_id, created_at DESC);


--
-- TOC entry 4973 (class 1259 OID 25342)
-- Name: idx_security_flags_status; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_security_flags_status ON public.security_flags USING btree (status, created_at DESC);


--
-- TOC entry 4963 (class 1259 OID 25290)
-- Name: idx_user_sessions_user; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX idx_user_sessions_user ON public.user_sessions USING btree (user_id, is_active);


--
-- TOC entry 4983 (class 2606 OID 25242)
-- Name: account_lockouts account_lockouts_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.account_lockouts
    ADD CONSTRAINT account_lockouts_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE CASCADE;


--
-- TOC entry 4985 (class 2606 OID 25306)
-- Name: activity_logs activity_logs_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.activity_logs
    ADD CONSTRAINT activity_logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE SET NULL;


--
-- TOC entry 4981 (class 2606 OID 25201)
-- Name: email_otps email_otps_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.email_otps
    ADD CONSTRAINT email_otps_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE CASCADE;


--
-- TOC entry 4982 (class 2606 OID 25221)
-- Name: login_attempts login_attempts_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.login_attempts
    ADD CONSTRAINT login_attempts_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE SET NULL;


--
-- TOC entry 4988 (class 2606 OID 25356)
-- Name: password_history password_history_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.password_history
    ADD CONSTRAINT password_history_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE CASCADE;


--
-- TOC entry 4986 (class 2606 OID 25337)
-- Name: security_flags security_flags_resolved_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.security_flags
    ADD CONSTRAINT security_flags_resolved_by_fkey FOREIGN KEY (resolved_by) REFERENCES public.users(id_number) ON DELETE SET NULL;


--
-- TOC entry 4987 (class 2606 OID 25332)
-- Name: security_flags security_flags_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.security_flags
    ADD CONSTRAINT security_flags_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE SET NULL;


--
-- TOC entry 4979 (class 2606 OID 25171)
-- Name: user_security_answers user_security_answers_question_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.user_security_answers
    ADD CONSTRAINT user_security_answers_question_id_fkey FOREIGN KEY (question_id) REFERENCES public.security_questions(question_id);


--
-- TOC entry 4980 (class 2606 OID 25166)
-- Name: user_security_answers user_security_answers_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.user_security_answers
    ADD CONSTRAINT user_security_answers_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE CASCADE;


--
-- TOC entry 4984 (class 2606 OID 25285)
-- Name: user_sessions user_sessions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.user_sessions
    ADD CONSTRAINT user_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id_number) ON DELETE CASCADE;


--
-- TOC entry 5141 (class 0 OID 0)
-- Dependencies: 5
-- Name: SCHEMA public; Type: ACL; Schema: -; Owner: pg_database_owner
--

REVOKE CREATE ON SCHEMA public FROM lifequest_app;

GRANT USAGE ON SCHEMA public TO lifequest_app;


--
-- TOC entry 5142 (class 0 OID 0)
-- Dependencies: 226
-- Name: TABLE account_lockouts; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT,UPDATE ON TABLE public.account_lockouts TO lifequest_app;


--
-- TOC entry 5143 (class 0 OID 0)
-- Dependencies: 231
-- Name: TABLE activity_logs; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT ON TABLE public.activity_logs TO lifequest_app;


--
-- TOC entry 5144 (class 0 OID 0)
-- Dependencies: 230
-- Name: SEQUENCE activity_logs_log_id_seq; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE public.activity_logs_log_id_seq TO lifequest_app;


--
-- TOC entry 5145 (class 0 OID 0)
-- Dependencies: 223
-- Name: TABLE email_otps; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.email_otps TO lifequest_app;


--
-- TOC entry 5146 (class 0 OID 0)
-- Dependencies: 222
-- Name: SEQUENCE email_otps_otp_id_seq; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE public.email_otps_otp_id_seq TO lifequest_app;


--
-- TOC entry 5147 (class 0 OID 0)
-- Dependencies: 227
-- Name: TABLE ip_blocks; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT,UPDATE ON TABLE public.ip_blocks TO lifequest_app;


--
-- TOC entry 5148 (class 0 OID 0)
-- Dependencies: 225
-- Name: TABLE login_attempts; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT ON TABLE public.login_attempts TO lifequest_app;


--
-- TOC entry 5149 (class 0 OID 0)
-- Dependencies: 224
-- Name: SEQUENCE login_attempts_attempt_id_seq; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE public.login_attempts_attempt_id_seq TO lifequest_app;


--
-- TOC entry 5150 (class 0 OID 0)
-- Dependencies: 235
-- Name: TABLE password_history; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT ON TABLE public.password_history TO lifequest_app;


--
-- TOC entry 5151 (class 0 OID 0)
-- Dependencies: 234
-- Name: SEQUENCE password_history_history_id_seq; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE public.password_history_history_id_seq TO lifequest_app;


--
-- TOC entry 5152 (class 0 OID 0)
-- Dependencies: 233
-- Name: TABLE security_flags; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT,UPDATE ON TABLE public.security_flags TO lifequest_app;


--
-- TOC entry 5153 (class 0 OID 0)
-- Dependencies: 232
-- Name: SEQUENCE security_flags_flag_id_seq; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE public.security_flags_flag_id_seq TO lifequest_app;


--
-- TOC entry 5154 (class 0 OID 0)
-- Dependencies: 220
-- Name: TABLE security_questions; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT ON TABLE public.security_questions TO lifequest_app;


--
-- TOC entry 5155 (class 0 OID 0)
-- Dependencies: 221
-- Name: TABLE user_security_answers; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.user_security_answers TO lifequest_app;


--
-- TOC entry 5156 (class 0 OID 0)
-- Dependencies: 229
-- Name: TABLE user_sessions; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT,UPDATE ON TABLE public.user_sessions TO lifequest_app;


--
-- TOC entry 5157 (class 0 OID 0)
-- Dependencies: 228
-- Name: SEQUENCE user_sessions_session_id_seq; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,USAGE ON SEQUENCE public.user_sessions_session_id_seq TO lifequest_app;


--
-- TOC entry 5158 (class 0 OID 0)
-- Dependencies: 219
-- Name: TABLE users; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.users TO lifequest_app;


-- Completed on 2026-11-25 11:29:31

--
-- PostgreSQL database dump complete
--

\unrestrict lWEXUpTXDDvDhPOp8r95ULBBUNVngciWQB9874SnhcvjNHnA9iN4DGaKkcVoSlT


-- Case-insensitive registration uniqueness

CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_unique
ON public.users (LOWER(email));

CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique
ON public.users (LOWER(username));


-- ==========================================
-- SECURE LOGIN CHALLENGE INDEXES
-- Migration 003
-- ==========================================

CREATE UNIQUE INDEX email_otps_active_challenge_unique
ON public.email_otps (
    challenge_token_hash
)
WHERE purpose = 'login'
    AND used_at IS NULL;


CREATE UNIQUE INDEX email_otps_pending_login_unique
ON public.email_otps (
    user_id
)
WHERE purpose = 'login'
    AND used_at IS NULL;


CREATE INDEX idx_email_otps_login_history
ON public.email_otps (
    user_id,
    created_at DESC
)
WHERE purpose = 'login';


-- ==========================================
-- LOGIN CHALLENGE COLUMN DOCUMENTATION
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


BEGIN;

ALTER TABLE public.users
    ALTER COLUMN primary_goal_category DROP NOT NULL,
    ALTER COLUMN savings_goal DROP NOT NULL,
    ALTER COLUMN target_savings_date DROP NOT NULL;

COMMIT;

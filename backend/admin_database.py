from sqlalchemy import text

from database import (
    engine,
    _validate_session,
    normalize_ip_address,
    acquire_ip_transaction_lock,
    unblock_ip_address,
)


# ==========================================
# ADMIN AUTHORIZATION
# ==========================================

def authorize_admin(
    connection,
    session_token,
    ip_address,
    csrf_token=None,
    require_csrf=False,
):

    session = _validate_session(
        connection=connection,
        session_token=session_token,
        ip_address=ip_address,
        csrf_token=csrf_token,
        require_csrf=require_csrf,
        refresh_activity=False,
    )

    if session["result"] != "session_valid":
        return session

    if not session["is_admin"]:
        return {"result": "admin_required"}

    return session


# ==========================================
# ADMIN DASHBOARD STATISTICS
# ==========================================

def get_admin_dashboard(session_token, ip_address):

    with engine.begin() as connection:

        session = authorize_admin(
            connection,
            session_token,
            ip_address,
        )

        if session["result"] != "session_valid":
            return session

        statistics = connection.execute(
            text("""
                SELECT
                    (SELECT COUNT(*)
                     FROM public.users)
                        AS total_users,

                    (SELECT COUNT(*)
                     FROM public.users
                     WHERE is_verified = TRUE)
                        AS verified_users,

                    (SELECT COUNT(*)
                     FROM public.users
                     WHERE is_verified = FALSE)
                        AS unverified_users,

                    (SELECT COUNT(*)
                     FROM public.users
                     WHERE is_admin = TRUE)
                        AS total_admins,

                    (SELECT COUNT(*)
                     FROM public.account_lockouts
                     WHERE locked_until > clock_timestamp())
                        AS locked_accounts,

                    (SELECT COUNT(*)
                     FROM public.ip_blocks
                     WHERE is_active = TRUE
                     AND (
                         blocked_until IS NULL
                         OR blocked_until > clock_timestamp()
                     ))
                        AS blocked_ips,

                    (SELECT COUNT(*)
                     FROM public.security_flags
                     WHERE status = 'open')
                        AS open_security_flags,

                    (SELECT COUNT(*)
                     FROM public.activity_logs)
                        AS total_activity_logs
            """)
        ).mappings().one()

        return {
            "result": "success",
            "statistics": dict(statistics),
        }


# ==========================================
# ADMIN READ-ONLY DATA QUERIES
# ==========================================

ADMIN_QUERIES = {

    "users": """
        SELECT
            id_number,
            first_name,
            middle_name,
            last_name,
            name_extension,
            username,
            email,
            is_verified,
            is_admin,
            created_at
        FROM public.users
        ORDER BY created_at DESC, id_number
    """,

    "activity-logs": """
        SELECT
            log_id,
            user_id,
            username_typed,
            event_type,
            event_description,
            event_status,
            HOST(ip_address) AS ip_address,
            created_at
        FROM public.activity_logs
        ORDER BY log_id DESC
    """,

    "security-flags": """
        SELECT
            flag_id,
            user_id,
            HOST(ip_address) AS ip_address,
            flag_type,
            description,
            severity,
            status,
            created_at,
            resolved_at,
            resolved_by
        FROM public.security_flags
        ORDER BY created_at DESC, flag_id DESC
    """,

    "account-lockouts": """
        SELECT
            a.user_id,
            u.username,
            a.failed_attempts,
            a.lockout_tier,
            a.locked_until,
            a.last_failed_at,
            COALESCE(
                a.locked_until > clock_timestamp(),
                FALSE
            ) AS is_locked
        FROM public.account_lockouts AS a
        JOIN public.users AS u
            ON u.id_number = a.user_id
        ORDER BY a.last_failed_at DESC NULLS LAST
    """,

    "ip-blocks": """
        SELECT
            HOST(ip_address) AS ip_address,
            failed_attempts,
            blocked_at,
            blocked_until,
            block_reason,
            unblocked_at,
            (
                is_active = TRUE
                AND (
                    blocked_until IS NULL
                    OR blocked_until > clock_timestamp()
                )
            ) AS is_blocked
        FROM public.ip_blocks
        ORDER BY blocked_at DESC
    """,
}


def get_admin_records(
    resource,
    session_token,
    ip_address,
    limit=50,
    offset=0,
):

    if resource not in ADMIN_QUERIES:
        return {"result": "invalid_resource"}

    if not 1 <= limit <= 100 or offset < 0:
        return {"result": "invalid_pagination"}

    with engine.begin() as connection:

        session = authorize_admin(
            connection,
            session_token,
            ip_address,
        )

        if session["result"] != "session_valid":
            return session

        query = ADMIN_QUERIES[resource]

        records = connection.execute(
            text(query + " LIMIT :limit OFFSET :offset"),
            {
                "limit": limit,
                "offset": offset,
            },
        ).mappings().all()

        return {
            "result": "success",
            "records": [
                dict(record)
                for record in records
            ],
            "limit": limit,
            "offset": offset,
        }


# ==========================================
# ADMIN IP UNBLOCKING
# ==========================================

def admin_unblock_ip(
    session_token,
    csrf_token,
    admin_ip,
    target_ip,
    reason,
    user_agent=None,
):

    admin_ip = normalize_ip_address(admin_ip)
    target_ip = normalize_ip_address(target_ip)

    with engine.begin() as connection:

        # Acquire IP locks in consistent order.

        for address in sorted({admin_ip, target_ip}):

            acquire_ip_transaction_lock(
                connection,
                address,
            )

        session = authorize_admin(
            connection,
            session_token,
            admin_ip,
            csrf_token=csrf_token,
            require_csrf=True,
        )

        if session["result"] != "session_valid":
            return session

        unblocked = unblock_ip_address(
            connection=connection,
            ip_address=target_ip,
            admin_user_id=session["user_id"],
            reason=reason,
            admin_ip_address=admin_ip,
            user_agent=user_agent,
        )

        if not unblocked:
            return {"result": "block_not_found"}

        return {
            "result": "success",
            "message": "IP address unblocked successfully.",
        }


# ==========================================
# SECURITY FLAG RESOLUTION
# ==========================================

def admin_resolve_flag(
    session_token,
    csrf_token,
    admin_ip,
    flag_id,
    reason,
):

    with engine.begin() as connection:

        session = authorize_admin(
            connection,
            session_token,
            admin_ip,
            csrf_token=csrf_token,
            require_csrf=True,
        )

        if session["result"] != "session_valid":
            return session

        resolved = connection.execute(
            text("""
                UPDATE public.security_flags
                SET
                    status = 'resolved',
                    resolved_at = clock_timestamp(),
                    resolved_by = :admin_id
                WHERE flag_id = :flag_id
                    AND status <> 'resolved'
                RETURNING flag_id
            """),
            {
                "admin_id": session["user_id"],
                "flag_id": flag_id,
            },
        ).scalar_one_or_none()

        if resolved is None:
            return {"result": "flag_not_found"}

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address
                )
                VALUES (
                    :admin_id,
                    'SECURITY_FLAG_RESOLVED',
                    :description,
                    'success',
                    CAST(:ip_address AS inet)
                )
            """),
            {
                "admin_id": session["user_id"],
                "description": (
                    f"Security flag {flag_id} resolved. "
                    f"Reason: {reason}"
                ),
                "ip_address": admin_ip,
            },
        )

        return {
            "result": "success",
            "message": "Security flag resolved successfully.",
        }
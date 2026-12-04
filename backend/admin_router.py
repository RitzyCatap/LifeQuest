from fastapi import APIRouter, Request, Query
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from sqlalchemy.exc import SQLAlchemyError

from authentication_router import (
    get_request_ip,
    get_session_token,
    authentication_error,
    session_error,
    CSRF_HEADER_NAME,
)

from admin_database import (
    get_admin_dashboard,
    get_admin_records,
    admin_unblock_ip,
    admin_resolve_flag,
)

from admin_schemas import (
    AdminUnblockIPSchema,
    AdminResolveFlagSchema,
)


router = APIRouter(
    prefix="/admin",
    tags=["Administration"],
)


# ==========================================
# ADMIN RESPONSE HANDLER
# ==========================================

def admin_response(result):

    status = result["result"]

    if status == "success":

        return JSONResponse(
            status_code=200,
            content=jsonable_encoder(result),
            headers={
                "Cache-Control": "no-store",
            },
        )

    if status == "admin_required":

        return authentication_error(
            403,
            "Administrator access required.",
            status,
        )

    if status in (
        "invalid_session",
        "session_expired",
        "invalid_csrf",
        "ip_blocked",
    ):
        return session_error(status)

    if status in (
        "block_not_found",
        "flag_not_found",
        "invalid_resource",
    ):
        return authentication_error(
            404,
            "The requested record was not found.",
            status,
        )

    if status == "invalid_pagination":

        return authentication_error(
            400,
            "Invalid pagination parameters.",
            status,
        )

    return admin_database_error()


def admin_database_error():

    return authentication_error(
        500,
        "Unable to process the request.",
        "server_error",
    )


# ==========================================
# DASHBOARD
# ==========================================

@router.get("/dashboard")
def dashboard(request: Request):

    try:

        result = get_admin_dashboard(
            session_token=get_session_token(request),
            ip_address=get_request_ip(request),
        )

        return admin_response(result)

    except SQLAlchemyError:

        return admin_database_error()


# ==========================================
# ADMIN RECORDS
# ==========================================

def read_records(
    request,
    resource,
    limit,
    offset,
):

    try:

        result = get_admin_records(
            resource=resource,
            session_token=get_session_token(request),
            ip_address=get_request_ip(request),
            limit=limit,
            offset=offset,
        )

        return admin_response(result)

    except SQLAlchemyError:

        return admin_database_error()


@router.get("/users")
def users(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):

    return read_records(
        request, "users", limit, offset
    )


@router.get("/activity-logs")
def activity_logs(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):

    return read_records(
        request, "activity-logs", limit, offset
    )


@router.get("/security-flags")
def security_flags(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):

    return read_records(
        request, "security-flags", limit, offset
    )


@router.get("/account-lockouts")
def account_lockouts(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):

    return read_records(
        request, "account-lockouts", limit, offset
    )


@router.get("/ip-blocks")
def ip_blocks(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):

    return read_records(
        request, "ip-blocks", limit, offset
    )


# ==========================================
# IP UNBLOCKING
# ==========================================

@router.post("/ip-blocks/unblock")
def unblock_ip(
    payload: AdminUnblockIPSchema,
    request: Request,
):

    try:

        result = admin_unblock_ip(
            session_token=get_session_token(request),
            csrf_token=request.headers.get(
                CSRF_HEADER_NAME, ""
            ),
            admin_ip=get_request_ip(request),
            target_ip=payload.ip_address,
            reason=payload.reason,
            user_agent=request.headers.get(
                "user-agent"
            ),
        )

        return admin_response(result)

    except PermissionError:

        return authentication_error(
            403,
            "Administrator access required.",
            "admin_required",
        )

    except SQLAlchemyError:

        return admin_database_error()


# ==========================================
# SECURITY FLAG RESOLUTION
# ==========================================

@router.post("/security-flags/resolve")
def resolve_flag(
    payload: AdminResolveFlagSchema,
    request: Request,
):

    try:

        result = admin_resolve_flag(
            session_token=get_session_token(request),
            csrf_token=request.headers.get(
                CSRF_HEADER_NAME, ""
            ),
            admin_ip=get_request_ip(request),
            flag_id=payload.flag_id,
            reason=payload.reason,
        )

        return admin_response(result)

    except SQLAlchemyError:

        return admin_database_error()
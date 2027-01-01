"""
CyberShield AI — Authentication API Router

Implements user registration, credential login with bcrypt validation,
session termination / token revocation logout, and active identity verification (/me).
Logs all authentication outcomes to the cryptographic audit trail without exposing secrets.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import AuditLog, RevokedToken, User
from app.schemas import (
    AcceptInviteRequest,
    ActionTokenMessageResponse,
    ForgotPasswordRequest,
    LoginRequest,
    LogoutResponse,
    ResetPasswordWithTokenRequest,
    TokenResponse,
    UserRegisterRequest,
    UserResponse,
)
from app.services.auth import (
    ROLE_ADMIN,
    bearer_scheme,
    create_access_token,
    decode_access_token,
    get_current_user,
    get_valid_action_token,
    hash_password,
    issue_account_action_token,
    normalize_role,
    verify_password,
)
from app.services.mailer import (
    DEMO_EMAIL_NOTICE,
    EmailDeliveryError,
    EmailDeliveryUnavailableError,
    build_password_reset_email,
    send_password_reset_email,
)
from app.services.rate_limit import (
    forgot_password_rate_limiter,
    login_rate_limiter,
)

from app.services.detection import compute_audit_hash
from app.utils import get_client_ip

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new security analyst or operator",
)
def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Safely creates a new user account with bcrypt password hashing.
    Disabled by default unless ALLOW_PUBLIC_REGISTRATION=true is configured.
    Rejects duplicate usernames and emails.
    Records creation event in audit trail without logging credentials.
    """
    if not settings.ALLOW_PUBLIC_REGISTRATION:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public self-registration is disabled. Please contact your administrator for an invitation.",
        )

    normalized_email = payload.email.strip().lower()
    existing_user = (
        db.execute(
            select(User).where(
                or_(
                    User.username == payload.username,
                    func.lower(User.email) == normalized_email,
                )
            )
        )
        .scalars()
        .first()
    )

    if existing_user:
        if existing_user.username == payload.username:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Username '{payload.username}' is already taken.",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Email '{normalized_email}' is already registered.",
        )

    now = datetime.now(timezone.utc)
    user_id = str(uuid.uuid4())
    hashed_pwd = hash_password(payload.password)

    # Prevent self-promotion to administrator via public registration
    requested_role = payload.role or "security_analyst"
    if normalize_role(requested_role) == ROLE_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-registration as administrator is not permitted. Only an existing administrator can assign admin privileges.",
        )

    new_user = User(
        id=user_id,
        username=payload.username,
        email=normalized_email,
        hashed_password=hashed_pwd,
        full_name=payload.full_name or "Security Analyst",
        role=requested_role,
        is_active=True,
        created_at=now,
    )
    db.add(new_user)


    # Record registration in immutable audit trail
    audit_id = str(uuid.uuid4())
    action = f"USER_REGISTERED:{payload.username}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=payload.username,
        role=new_user.role,
        action=action,
        target=f"User:{user_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, payload.username, action, f"User:{user_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(new_user)
    return new_user


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate credentials and issue JWT bearer token",
)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Validates username/email and password against stored bcrypt hashes.
    Returns signed JWT access token and user metadata.
    Logs authentication success or failure to the audit trail.
    """
    identifier = payload.username.strip().lower()
    ip = get_client_ip(request)
    if settings.RATE_LIMIT_ENABLED:
        login_rate_limiter.max_requests = settings.LOGIN_RATE_LIMIT_MAX
        login_rate_limiter.window_seconds = settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS
        login_rate_limiter.check(
            f"login:{ip}:{identifier}",
            detail="Too many login attempts. Please wait before trying again.",
        )

    user = (
        db.execute(
            select(User).where(
                or_(
                    User.username == identifier,
                    User.email == identifier,
                )
            )
        )
        .scalars()
        .first()
    )

    now = datetime.now(timezone.utc)

    # Verify password safely
    is_valid = user is not None and verify_password(payload.password, user.hashed_password)

    if not is_valid:
        # Audit log failed authentication attempt (never log submitted password)
        audit_id = str(uuid.uuid4())
        action = f"AUTH_LOGIN_FAILED:{identifier}"
        audit_entry = AuditLog(
            id=audit_id,
            operator="System",
            role="Authentication Gateway",
            action=action,
            target=f"Identity:{identifier}",
            ip_address=ip,
            status="FLAGGED",
            timestamp=now,
            verification_hash=compute_audit_hash(
                audit_id, "System", action, f"Identity:{identifier}", now.isoformat()
            ),
        )
        db.add(audit_entry)
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled. Please contact SOC administrator.",
        )

    # Update last login timestamp
    user.last_login_at = now
    db.add(user)

    # Issue JWT token
    token, jti, expire_seconds = create_access_token(user)

    # Audit log successful authentication
    audit_id = str(uuid.uuid4())
    action = f"AUTH_LOGIN_SUCCESS:{user.username}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=user.username,
        role=user.role,
        action=action,
        target=f"Session:{jti[:8]}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, user.username, action, f"Session:{jti[:8]}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(user)

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expire_seconds,
        user=user,
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Revoke active JWT bearer token and terminate session",
)
def logout(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Terminates the active session by recording the token's JTI in the revocation blacklist.
    Subsequent requests with this token will be rejected immediately.
    """
    if credentials and credentials.credentials:
        try:
            payload = decode_access_token(credentials.credentials)
            jti = payload.get("jti")
            exp_timestamp = payload.get("exp")

            if jti and exp_timestamp:
                expires_at = datetime.fromtimestamp(exp_timestamp, tz=timezone.utc)
                revoked = RevokedToken(
                    id=str(uuid.uuid4()),
                    jti=jti,
                    revoked_at=datetime.now(timezone.utc),
                    expires_at=expires_at,
                )
                db.add(revoked)
        except Exception:
            pass

    now = datetime.now(timezone.utc)
    ip = get_client_ip(request)

    # Record logout in audit trail
    audit_id = str(uuid.uuid4())
    action = f"AUTH_LOGOUT:{current_user.username}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=current_user.username,
        role=current_user.role,
        action=action,
        target="Session:Terminated",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, current_user.username, action, "Session:Terminated", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    return LogoutResponse(
        status="logged_out",
        message="Session terminated and token invalidated successfully.",
    )


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Retrieve current authenticated analyst identity",
)
def get_me(current_user: User = Depends(get_current_user)):
    """Return active profile and permissions for the authenticated session."""
    return current_user


@router.post(
    "/forgot-password",
    response_model=ActionTokenMessageResponse,
    summary="Request a password reset link via email",
)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Initiates a self-service password reset using SMTP email delivery.
    Returns a generic 200 message whether or not the email exists to prevent
    account enumeration. Fails explicitly with 503 if SMTP is not configured.
    """
    normalized_email = payload.email.strip().lower()
    ip = get_client_ip(request)
    if settings.RATE_LIMIT_ENABLED:
        forgot_password_rate_limiter.max_requests = settings.FORGOT_PASSWORD_RATE_LIMIT_MAX
        forgot_password_rate_limiter.window_seconds = settings.FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS
        forgot_password_rate_limiter.check(
            f"forgot:{ip}:{normalized_email}",
            detail="Too many password reset requests. Please wait before trying again.",
        )

    if not settings.is_demo_email_mode and not settings.is_smtp_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Email delivery is unavailable because SMTP is not configured on the server.",
        )

    generic_msg = (
        DEMO_EMAIL_NOTICE
        if settings.is_demo_email_mode
        else "If an active account matches that email address, a password reset link has been sent."
    )
    user = (
        db.execute(select(User).where(func.lower(User.email) == normalized_email))
        .scalars()
        .first()
    )

    if user is None or not user.is_active:
        return ActionTokenMessageResponse(
            status="demo_mode" if settings.is_demo_email_mode else "ok",
            message=generic_msg,
            demo_mode=settings.is_demo_email_mode,
        )

    raw_token, _record = issue_account_action_token(
        db=db,
        user_id=user.id,
        purpose="password_reset",
        expires_delta=timedelta(minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES),
        requested_by="self_service",
    )
    db.commit()

    base_url = settings.FRONTEND_BASE_URL.rstrip("/")
    reset_url = f"{base_url}/?mode=reset-password&token={raw_token}"

    demo_preview = None
    if settings.is_demo_email_mode:
        demo_preview = build_password_reset_email(
            to_email=user.email,
            full_name=user.full_name,
            reset_url=reset_url,
            expires_minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES,
        )
    else:
        try:
            send_password_reset_email(
                to_email=user.email,
                full_name=user.full_name,
                reset_url=reset_url,
                expires_minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES,
            )
        except EmailDeliveryUnavailableError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            )
        except EmailDeliveryError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=str(exc),
            )

    now = datetime.now(timezone.utc)
    audit_id = str(uuid.uuid4())
    action = (
        f"AUTH_PASSWORD_RESET_DEMO_GENERATED:{user.username}"
        if settings.is_demo_email_mode
        else f"AUTH_PASSWORD_RESET_REQUESTED:{user.username}"
    )
    audit_entry = AuditLog(
        id=audit_id,
        operator=user.username,
        role=user.role,
        action=action,
        target=f"User:{user.id}",
        ip_address=get_client_ip(request),
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, user.username, action, f"User:{user.id}", now.isoformat()
        ),
    )
    db.add(audit_entry)
    db.commit()

    return ActionTokenMessageResponse(
        status="demo_generated" if settings.is_demo_email_mode else "ok",
        message=generic_msg,
        demo_mode=settings.is_demo_email_mode,
        demo_email=demo_preview,
    )


@router.post(
    "/reset-password",
    response_model=ActionTokenMessageResponse,
    summary="Reset password using a single-use reset token",
)
def reset_password_with_token(
    payload: ResetPasswordWithTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Validates a single-use password reset token, updates the bcrypt hash,
    marks the token used (revoking prior JWT sessions), and logs to audit trail.
    """
    token_record, user = get_valid_action_token(
        db=db,
        raw_token=payload.token,
        expected_purpose="password_reset",
    )

    now = datetime.now(timezone.utc)
    user.hashed_password = hash_password(payload.new_password)
    token_record.used_at = now
    db.add(user)
    db.add(token_record)

    audit_id = str(uuid.uuid4())
    action = f"AUTH_PASSWORD_RESET_COMPLETED:{user.username}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=user.username,
        role=user.role,
        action=action,
        target=f"User:{user.id}",
        ip_address=get_client_ip(request),
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, user.username, action, f"User:{user.id}", now.isoformat()
        ),
    )
    db.add(audit_entry)
    db.commit()

    return ActionTokenMessageResponse(
        status="ok",
        message="Password updated successfully. Please sign in with your new password.",
    )


@router.post(
    "/accept-invite",
    response_model=ActionTokenMessageResponse,
    summary="Accept an account invitation and set password",
)
def accept_invite(
    payload: AcceptInviteRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Validates a single-use invitation token, sets the user's password (bcrypt),
    optionally updates display name, marks the token used (invalidating prior sessions),
    and logs completion to the audit trail.
    """
    token_record, user = get_valid_action_token(
        db=db,
        raw_token=payload.token,
        expected_purpose="invite",
    )

    now = datetime.now(timezone.utc)
    user.hashed_password = hash_password(payload.password)
    if payload.full_name and payload.full_name.strip():
        user.full_name = payload.full_name.strip()
    user.is_active = True
    token_record.used_at = now
    db.add(user)
    db.add(token_record)

    audit_id = str(uuid.uuid4())
    action = f"USER_INVITE_ACCEPTED:{user.username}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=user.username,
        role=user.role,
        action=action,
        target=f"User:{user.id}",
        ip_address=get_client_ip(request),
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, user.username, action, f"User:{user.id}", now.isoformat()
        ),
    )
    db.add(audit_entry)
    db.commit()

    return ActionTokenMessageResponse(
        status="ok",
        message="Invitation accepted and password set. You can now sign in.",
    )

"""
CyberShield AI — Authentication API Router

Implements user registration, credential login with bcrypt validation,
session termination / token revocation logout, and active identity verification (/me).
Logs all authentication outcomes to the cryptographic audit trail without exposing secrets.
"""

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, RevokedToken, User
from app.schemas import (
    LoginRequest,
    LogoutResponse,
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
    hash_password,
    normalize_role,
    verify_password,
)

from app.services.detection import compute_audit_hash

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _client_ip(request: Request) -> str:
    """Extract client IP address safely from request metadata."""
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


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
    Rejects duplicate usernames and emails.
    Records creation event in audit trail without logging credentials.
    """
    existing_user = (
        db.execute(
            select(User).where(
                or_(
                    User.username == payload.username,
                    User.email == payload.email,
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
            detail=f"Email '{payload.email}' is already registered.",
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
        email=payload.email,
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
    ip = _client_ip(request)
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
    ip = _client_ip(request)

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
    ip = _client_ip(request)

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

"""
CyberShield AI — Authentication Service

Handles bcrypt password hashing, JWT token lifecycle issuance,
revocation checking against SQLite blacklist, and FastAPI dependency authentication.
"""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import AccountActionToken, RevokedToken, User

# HTTPBearer security scheme (auto_error=False gives custom control over 401 details)
bearer_scheme = HTTPBearer(auto_error=False)

# ---------------------------------------------------------------------------
# Role-Based Access Control (RBAC) Constants & Utilities
# ---------------------------------------------------------------------------

ROLE_ADMIN = "admin"
ROLE_SECURITY_ANALYST = "security_analyst"
ROLE_VIEWER = "viewer"

VALID_ROLES = {ROLE_ADMIN, ROLE_SECURITY_ANALYST, ROLE_VIEWER}


def normalize_role(role: Optional[str]) -> str:
    """
    Normalizes any role variant into canonical CyberShield AI roles:
    'admin', 'security_analyst', or 'viewer'.
    Preserves backward compatibility for 'Project Owner', 'Incident Commander', and 'SOC Analyst'.
    """
    if not role:
        return ROLE_VIEWER
    clean = role.strip().lower().replace("-", "_").replace(" ", "_")
    if clean in ("admin", "administrator", "project_owner", "owner"):
        return ROLE_ADMIN
    if clean in (
        "security_analyst",
        "analyst",
        "soc_analyst",
        "soc_lead",
        "soc_operator",
        "incident_commander",
        "commander",
        "investigator",
        "responder",
    ):
        return ROLE_SECURITY_ANALYST
    if clean in ("viewer", "read_only", "auditor", "guest"):
        return ROLE_VIEWER
    # Default any other authenticated role to least-privilege viewer
    return ROLE_VIEWER



def hash_password(password: str) -> str:
    """Hash plaintext password using bcrypt with random salt (rounds=12)."""
    pwd_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(pwd_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against stored bcrypt hash safely."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except Exception:
        return False


def create_access_token(user: User) -> Tuple[str, str, int]:
    """
    Generate signed JWT token.
    Returns: (access_token_string, jti_identifier, expire_seconds)
    """
    now = datetime.now(timezone.utc)
    expire_minutes = settings.ACCESS_TOKEN_EXPIRE_MINUTES
    expires_at = now + timedelta(minutes=expire_minutes)
    jti = str(uuid.uuid4())

    payload = {
        "sub": user.id,
        "username": user.username,
        "email": user.email,
        "role": normalize_role(user.role),
        "full_name": user.full_name,
        "jti": jti,
        "iat": int(now.timestamp()),
        "iat_us": int(now.timestamp() * 1_000_000),
        "exp": int(expires_at.timestamp()),
    }


    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    expire_seconds = expire_minutes * 60
    return token, jti, expire_seconds


def decode_access_token(token: str) -> dict:
    """
    Decode and cryptographically verify JWT token signature and expiration.
    Raises HTTPException 401 on invalid or expired token.
    """
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except (jwt.InvalidTokenError, jwt.PyJWTError, Exception):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """
    FastAPI dependency to enforce authentication on protected endpoints.
    Validates token signature, expiration, and ensures token is not revoked.
    """
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    payload = decode_access_token(token)

    user_id: Optional[str] = payload.get("sub")
    jti: Optional[str] = payload.get("jti")

    if not user_id or not jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token payload is invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check if token is in blacklist
    revoked = (
        db.execute(select(RevokedToken).where(RevokedToken.jti == jti))
        .scalars()
        .first()
    )
    if revoked is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been terminated. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account does not exist or has been disabled.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Invalidate tokens issued before the most recent password reset / invite acceptance
    iat_us = payload.get("iat_us")
    if iat_us is None and payload.get("iat") is not None:
        iat_us = int(payload["iat"]) * 1_000_000
    if iat_us is not None:
        used_tokens = (
            db.execute(
                select(AccountActionToken.used_at).where(
                    AccountActionToken.user_id == user_id,
                    AccountActionToken.used_at.is_not(None),
                    AccountActionToken.purpose.in_(("password_reset", "invite", "session_revocation")),
                )
            )
            .scalars()
            .all()
        )
        for used_at in used_tokens:
            used_utc = (
                used_at.replace(tzinfo=timezone.utc)
                if used_at.tzinfo is None
                else used_at.astimezone(timezone.utc)
            )
            if int(used_utc.timestamp() * 1_000_000) > int(iat_us):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session has been invalidated due to a password reset. Please log in again.",
                    headers={"WWW-Authenticate": "Bearer"},
                )

    return user

class RoleChecker:

    """
    FastAPI reusable dependency class that enforces role permissions on endpoints.
    Extracts the authenticated database user via get_current_user and verifies
    that the user's normalized role is among the permitted roles.
    Raises 403 Forbidden if the user does not have an approved role.
    """

    def __init__(self, allowed_roles: list[str]):
        self.allowed_roles = {normalize_role(r) for r in allowed_roles}

    def __call__(self, current_user: User = Depends(get_current_user)) -> User:
        user_role = normalize_role(current_user.role)
        if user_role not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access forbidden: role '{user_role}' does not have sufficient permissions for this operation.",
            )
        return current_user


def require_roles(*roles: str):
    """
    Factory function returning a FastAPI dependency enforcing any of the specified roles.
    Example: Depends(require_roles("admin", "security_analyst"))
    """
    return RoleChecker(list(roles))


# Common role dependencies
require_admin = require_roles(ROLE_ADMIN)
require_analyst_or_admin = require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)
require_authenticated_user = require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST, ROLE_VIEWER)


def is_last_active_admin(db: Session, user_id: str) -> bool:
    """
    Checks whether the target user is the sole active administrator in the database.
    Used to prevent accidental removal, deactivation, or role demotion of the last admin.
    """
    user = db.get(User, user_id)
    if not user or normalize_role(user.role) != ROLE_ADMIN or not user.is_active:
        return False

    active_users = db.execute(select(User).where(User.is_active == True)).scalars().all()
    active_admins = [u for u in active_users if normalize_role(u.role) == ROLE_ADMIN]
    return len(active_admins) <= 1 and any(u.id == user_id for u in active_admins)


# ---------------------------------------------------------------------------
# Single-use Account Action Tokens (Invitations, Password Resets, Revocation)
# ---------------------------------------------------------------------------

def hash_action_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a raw invitation/reset token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def issue_account_action_token(
    db: Session,
    user_id: str,
    purpose: str,
    expires_delta: timedelta,
    requested_by: Optional[str] = None,
) -> Tuple[str, AccountActionToken]:
    """
    Create a cryptographically secure, single-use, expiring token.
    Invalidates any prior unused tokens for the same user and purpose.
    Returns (raw_token, token_record). Raw token is never stored in DB.
    """
    now = datetime.now(timezone.utc)

    # Expire previous unused tokens for the same user & purpose
    prior_tokens = (
        db.execute(
            select(AccountActionToken).where(
                AccountActionToken.user_id == user_id,
                AccountActionToken.purpose == purpose,
                AccountActionToken.used_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for tok in prior_tokens:
        tok.used_at = now
        db.add(tok)

    raw_token = secrets.token_urlsafe(32)
    record = AccountActionToken(
        id=str(uuid.uuid4()),
        user_id=user_id,
        purpose=purpose,
        token_hash=hash_action_token(raw_token),
        created_at=now,
        expires_at=now + expires_delta,
        used_at=None,
        requested_by=requested_by,
    )
    db.add(record)
    return raw_token, record


def get_valid_action_token(
    db: Session,
    raw_token: str,
    expected_purpose: str,
) -> Tuple[AccountActionToken, User]:
    """
    Validate a raw token against SHA-256 hash, purpose, single-use state, and expiry.
    Raises HTTP 400 on invalid, expired, mismatched, or already-used tokens.
    """
    token_hash = hash_action_token(raw_token.strip())
    record = (
        db.execute(
            select(AccountActionToken).where(AccountActionToken.token_hash == token_hash)
        )
        .scalars()
        .first()
    )
    if record is None or record.purpose != expected_purpose:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired token.",
        )

    if record.used_at is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This token has already been used.",
        )

    now = datetime.now(timezone.utc)
    expires_utc = (
        record.expires_at.replace(tzinfo=timezone.utc)
        if record.expires_at.tzinfo is None
        else record.expires_at.astimezone(timezone.utc)
    )
    if now > expires_utc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This token has expired.",
        )

    user = db.get(User, record.user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Associated account was not found.",
        )

    return record, user


def record_session_revocation(
    db: Session,
    user_id: str,
    requested_by: Optional[str] = None,
) -> None:
    """Record a session cutoff marker so all previously issued JWTs are rejected."""
    now = datetime.now(timezone.utc)
    marker = AccountActionToken(
        id=str(uuid.uuid4()),
        user_id=user_id,
        purpose="session_revocation",
        token_hash=hash_action_token(secrets.token_urlsafe(32)),
        created_at=now,
        expires_at=now,
        used_at=now,
        requested_by=requested_by,
    )
    db.add(marker)


"""
CyberShield AI — User Administration API Router (RBAC Phase 05B)

Provides administrator-only controls to manage SOC personnel accounts:
- List all users
- Create new user accounts with designated roles
- Retrieve user profile
- Update roles (admin, security_analyst, viewer)
- Activate and deactivate accounts
- Prevent demotion or deactivation of the last active administrator
- Safely reset credentials without leaking secrets
- Maintain immutable cryptographic audit trails for all administrative actions
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import AuditLog, User
from app.schemas import (
    InvitationDispatchResponse,
    UserCreateRequest,
    UserPasswordResetRequest,
    UserResponse,
    UserUpdateRequest,
)
from app.services.auth import (
    ROLE_ADMIN,
    ROLE_SECURITY_ANALYST,
    ROLE_VIEWER,
    hash_password,
    is_last_active_admin,
    issue_account_action_token,
    normalize_role,
    record_session_revocation,
    require_admin,
)
from app.services.mailer import (
    DEMO_EMAIL_NOTICE,
    EmailDeliveryError,
    EmailDeliveryUnavailableError,
    build_invitation_email,
    send_invitation_email,
)
from app.services.detection import compute_audit_hash
from app.utils import get_client_ip

router = APIRouter(prefix="/api/users", tags=["User Administration"])


@router.get("", response_model=List[UserResponse])
def list_users(
    role: Optional[str] = Query(None, max_length=64, description="Filter by role: admin, security_analyst, viewer"),
    is_active: Optional[bool] = Query(None, description="Filter by active status"),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    List all user accounts in CyberShield AI.
    Strictly restricted to users with the 'admin' role.
    Passwords and sensitive tokens are never exposed.
    """
    query = select(User)

    if role:
        normalized = normalize_role(role)
        query = query.where(User.role.ilike(f"%{normalized}%"))

    if is_active is not None:
        query = query.where(User.is_active == is_active)

    query = query.order_by(User.created_at.desc())
    users = db.execute(query).scalars().all()
    return list(users)


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Administrator provisions a new user account with designated role tier.
    Enforces uniqueness, hashes password with bcrypt, and logs to audit trail.
    """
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
    target_role = normalize_role(payload.role)

    new_user = User(
        id=user_id,
        username=payload.username,
        email=normalized_email,
        hashed_password=hashed_pwd,
        full_name=payload.full_name or "SOC User",
        role=target_role,
        is_active=payload.is_active,
        created_at=now,
    )
    db.add(new_user)

    # Immutable Audit Log
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"USER_CREATED:{payload.username}:{target_role}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=f"User:{user_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, f"User:{user_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(new_user)
    return new_user


@router.get("/{user_id}", response_model=UserResponse)
def get_user(
    user_id: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Retrieve details for a single user account by ID."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID '{user_id}' not found.",
        )
    return user


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: str,
    payload: UserUpdateRequest,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Update a user's role, name, or active status.
    Protects against demoting or deactivating the last active administrator.
    """
    target_user = db.get(User, user_id)
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID '{user_id}' not found.",
        )

    # Check last active admin protections
    if is_last_active_admin(db, user_id):
        # Prevent deactivation
        if payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot deactivate the last active administrator.",
            )
        # Prevent demotion away from admin
        if payload.role and normalize_role(payload.role) != ROLE_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot remove administrator role from the last active administrator.",
            )

    now = datetime.now(timezone.utc)
    changes = []

    if payload.full_name is not None:
        target_user.full_name = payload.full_name.strip()
        changes.append("name")

    if payload.email is not None:
        normalized_email = payload.email.strip().lower()
        conflict = (
            db.execute(
                select(User).where(
                    func.lower(User.email) == normalized_email,
                    User.id != user_id,
                )
            )
            .scalars()
            .first()
        )
        if conflict is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Email '{normalized_email}' is already registered.",
            )
        target_user.email = normalized_email
        changes.append("email")

    if payload.role is not None:
        new_role = normalize_role(payload.role)
        target_user.role = new_role
        changes.append(f"role={new_role}")

    if payload.is_active is not None:
        target_user.is_active = payload.is_active
        changes.append(f"active={payload.is_active}")

    db.add(target_user)

    # Audit log entry
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"USER_UPDATED:{target_user.username}:{','.join(changes)}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=f"User:{user_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, f"User:{user_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(target_user)
    return target_user


@router.post("/{user_id}/reset-password")
def reset_password(
    user_id: str,
    payload: UserPasswordResetRequest,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Administrator resets a user's password securely.
    Never stores plaintext password or logs credential data.
    """
    target_user = db.get(User, user_id)
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID '{user_id}' not found.",
        )

    target_user.hashed_password = hash_password(payload.new_password)
    db.add(target_user)
    record_session_revocation(db, target_user.id, requested_by=current_user.username)

    now = datetime.now(timezone.utc)
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"USER_PASSWORD_RESET:{target_user.username}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=f"User:{user_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, f"User:{user_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    return {
        "status": "success",
        "message": f"Password for user '{target_user.username}' reset successfully.",
    }


@router.delete("/{user_id}")
def delete_user(
    user_id: str,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Delete a user account.
    Enforces that the last active administrator cannot be deleted.
    """
    target_user = db.get(User, user_id)
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID '{user_id}' not found.",
        )

    if is_last_active_admin(db, user_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete the last active administrator.",
        )

    username = target_user.username
    db.delete(target_user)

    now = datetime.now(timezone.utc)
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"USER_DELETED:{username}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=f"User:{user_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, f"User:{user_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    return {
        "status": "deleted",
        "message": f"User '{username}' deleted successfully.",
    }


@router.post("/{user_id}/send-invite", response_model=InvitationDispatchResponse)
def send_user_invitation(
    user_id: str,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Administrator sends a single-use invitation email to an existing user's email address
    so they can set their own password. Fails explicitly with 503 if SMTP is unconfigured.
    """
    target_user = db.get(User, user_id)
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID '{user_id}' not found.",
        )

    if not settings.is_demo_email_mode and not settings.is_smtp_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Email delivery is unavailable because SMTP is not configured. Configure SMTP settings in backend/.env before sending invitations.",
        )

    raw_token, token_record = issue_account_action_token(
        db=db,
        user_id=target_user.id,
        purpose="invite",
        expires_delta=timedelta(hours=settings.INVITE_TOKEN_EXPIRE_HOURS),
        requested_by=current_user.username,
    )
    db.commit()

    base_url = settings.FRONTEND_BASE_URL.rstrip("/")
    invite_url = f"{base_url}/?mode=accept-invite&token={raw_token}"

    demo_preview = None
    if settings.is_demo_email_mode:
        demo_preview = build_invitation_email(
            to_email=target_user.email,
            full_name=target_user.full_name,
            role=normalize_role(target_user.role),
            invite_url=invite_url,
            expires_hours=settings.INVITE_TOKEN_EXPIRE_HOURS,
        )
    else:
        try:
            send_invitation_email(
                to_email=target_user.email,
                full_name=target_user.full_name,
                role=normalize_role(target_user.role),
                invite_url=invite_url,
                expires_hours=settings.INVITE_TOKEN_EXPIRE_HOURS,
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
        f"USER_INVITE_DEMO_GENERATED:{target_user.username}"
        if settings.is_demo_email_mode
        else f"USER_INVITE_SENT:{target_user.username}"
    )
    audit_entry = AuditLog(
        id=audit_id,
        operator=current_user.username,
        role=current_user.role,
        action=action,
        target=f"User:{target_user.id}",
        ip_address=get_client_ip(request),
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, current_user.username, action, f"User:{target_user.id}", now.isoformat()
        ),
    )
    db.add(audit_entry)
    db.commit()

    return InvitationDispatchResponse(
        status="demo_generated" if settings.is_demo_email_mode else "sent",
        message=(
            DEMO_EMAIL_NOTICE
            if settings.is_demo_email_mode
            else f"Invitation email sent to {target_user.email}."
        ),
        email=target_user.email,
        expires_at=token_record.expires_at,
        demo_mode=settings.is_demo_email_mode,
        demo_email=demo_preview,
    )

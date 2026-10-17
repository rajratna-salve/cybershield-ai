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
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas import (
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
    normalize_role,
    require_admin,
)
from app.services.detection import compute_audit_hash

router = APIRouter(prefix="/api/users", tags=["User Administration"])


def _client_ip(request: Request) -> str:
    """Extract client IP address safely from request metadata."""
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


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
    target_role = normalize_role(payload.role)

    new_user = User(
        id=user_id,
        username=payload.username,
        email=payload.email,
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
    ip = _client_ip(request)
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
    ip = _client_ip(request)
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

    now = datetime.now(timezone.utc)
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"USER_PASSWORD_RESET:{target_user.username}"
    ip = _client_ip(request)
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
    ip = _client_ip(request)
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

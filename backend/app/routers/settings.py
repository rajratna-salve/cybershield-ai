"""
CyberShield AI — User Settings & Preferences API Router

Provides authenticated endpoints for persisting per-user workspace preferences
in SQLite. Strictly enforces user isolation using current_user.id from the
verified JWT session and records changes in the immutable audit log.
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User, UserPreference
from app.schemas import UserPreferencesResponse, UserPreferencesUpdateRequest
from app.services.auth import require_authenticated_user
from app.services.detection import compute_audit_hash
from app.utils import get_client_ip

router = APIRouter(prefix="/api/settings", tags=["User Settings"])


def _get_or_create_preferences(db: Session, user_id: str) -> UserPreference:
    """Return the persisted UserPreference row for user_id, creating defaults if absent."""
    pref = (
        db.execute(select(UserPreference).where(UserPreference.user_id == user_id))
        .scalars()
        .first()
    )
    if pref is None:
        now = datetime.now(timezone.utc)
        pref = UserPreference(
            id=str(uuid.uuid4()),
            user_id=user_id,
            default_landing_page="overview",
            events_page_size=25,
            timezone="UTC",
            default_report_format="json",
            alert_min_severity="low",
            compact_tables=False,
            auto_refresh_events=True,
            created_at=now,
            updated_at=now,
        )
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


@router.get(
    "/preferences",
    response_model=UserPreferencesResponse,
    summary="Retrieve authenticated user's persisted workspace preferences",
)
def get_user_preferences(
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Return the workspace preferences strictly belonging to the authenticated user.
    No user_id parameter is accepted; isolation is enforced from the verified JWT.
    """
    return _get_or_create_preferences(db, current_user.id)


@router.put(
    "/preferences",
    response_model=UserPreferencesResponse,
    summary="Update authenticated user's persisted workspace preferences",
)
def update_user_preferences(
    payload: UserPreferencesUpdateRequest,
    request: Request,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Validate and persist workspace preferences for the authenticated user only.
    Logs updated keys to the cryptographic audit trail without storing any secrets.
    """
    pref = _get_or_create_preferences(db, current_user.id)
    updates = payload.model_dump(exclude_unset=True)
    now = datetime.now(timezone.utc)

    changed_fields = []
    for field_name, value in updates.items():
        if value is not None and getattr(pref, field_name) != value:
            setattr(pref, field_name, value)
            changed_fields.append(f"{field_name}={value}")

    pref.updated_at = now
    db.add(pref)

    if changed_fields:
        audit_id = str(uuid.uuid4())
        action = f"PREFERENCES_UPDATED:{','.join(changed_fields)}"[:128]
        target = f"UserPreference:{current_user.username}"
        audit_entry = AuditLog(
            id=audit_id,
            operator=current_user.username,
            role=current_user.role,
            action=action,
            target=target,
            ip_address=get_client_ip(request),
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(
                audit_id,
                current_user.username,
                action,
                target,
                now.isoformat(),
            ),
        )
        db.add(audit_entry)

    db.commit()
    db.refresh(pref)
    return pref

"""
CyberShield AI — MITRE ATT&CK Enterprise Matrix API Router

Provides defensive coverage analysis against the standard MITRE ATT&CK Enterprise Matrix:
  GET /api/mitre/matrix — Defensive technique coverage, active rules, and observed incident counts

Requires JWT authentication. Mapped coverage is distinguished from empirical detection efficacy.
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas import MitreMatrixResponse
from app.services.auth import require_authenticated_user
from app.services.detection import compute_audit_hash
from app.services.mitre import MitreService

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK"])


@router.get(
    "/matrix",
    response_model=MitreMatrixResponse,
    summary="Get MITRE ATT&CK Enterprise defensive coverage matrix",
)
def get_mitre_matrix(
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve the comprehensive MITRE ATT&CK Enterprise coverage matrix.

    Aggregates active detection rules and observed incidents across all 14 core
    Enterprise tactics. Distinguishes mapped defensive coverage from empirical detection.
    Records access in the immutable audit trail.
    """
    service = MitreService(db)
    matrix = service.get_matrix()

    # Log audit entry for matrix query
    now = datetime.now(timezone.utc)
    audit_id = str(uuid.uuid4())
    operator = current_user.full_name or current_user.username
    action = "MITRE_MATRIX_VIEW"
    target = "MITRE_ATTACK_ENTERPRISE"

    audit_entry = AuditLog(
        id=audit_id,
        operator=operator,
        role=current_user.role,
        action=action,
        target=target,
        ip_address="127.0.0.1",
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator, action, target, now.isoformat()
        ),
    )
    db.add(audit_entry)
    db.commit()

    return matrix

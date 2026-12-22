import uuid
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.database import get_db
from app.models import AuditLog, DetectionRule, User
from app.schemas import (
    DetectionRuleCreateRequest,
    DetectionRuleResponse,
    DetectionRuleUpdateRequest,
    SigmaExportResponse,
    SimulationResult,
)
from app.services.auth import (
    get_current_user,
    require_admin,
    require_analyst_or_admin,
    require_authenticated_user,
)
from app.services.detection import compute_audit_hash
from app.services.simulation import SigmaExporter, SimulationEngine
from app.utils import get_client_ip

router = APIRouter(prefix="/api/detection-rules", tags=["Detection Rules"])


@router.get("", response_model=List[DetectionRuleResponse])
def list_rules(
    severity: Optional[str] = Query(None, max_length=32, description="Filter by severity"),
    status: Optional[str] = Query(None, max_length=32, description="Filter by status: active, disabled, testing"),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Return all detection rules, optionally filtered by severity or status.
    Results are ordered by severity (critical first) then by name.
    """
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    query = select(DetectionRule)

    if severity:
        query = query.where(DetectionRule.severity == severity.lower())

    if status:
        query = query.where(DetectionRule.status == status.lower())

    rules = db.execute(query).scalars().all()

    rules_sorted = sorted(
        rules,
        key=lambda r: (severity_order.get(r.severity, 99), r.name),
    )
    return rules_sorted


@router.get("/{rule_id}", response_model=DetectionRuleResponse)
def get_rule(
    rule_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve a single detection rule by ID.
    Returns 404 if the rule does not exist.
    """
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found.")
    return rule


@router.post("", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: DetectionRuleCreateRequest,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Provision a new deterministic threat detection rule.
    Strictly restricted to users with the 'admin' role.
    """
    # Check duplicate rule code
    existing = db.execute(
        select(DetectionRule).where(DetectionRule.code == payload.code)
    ).scalars().first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Detection rule with code '{payload.code}' already exists.",
        )

    rule_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    rule = DetectionRule(
        id=rule_id,
        code=payload.code,
        name=payload.name,
        category=payload.category,
        mitre_id=payload.mitre_id,
        mitre_name=payload.mitre_name,
        severity=payload.severity.lower(),
        status=payload.status.lower() if payload.status else "active",
        threshold=payload.threshold,
        description=payload.description,
        triggers_count=0,
        created_at=now,
    )
    db.add(rule)

    # Record administrative action in immutable audit log
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"RULE_CREATED:{rule.code}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=f"Rule:{rule_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, f"Rule:{rule_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(rule)
    return rule


@router.patch("/{rule_id}", response_model=DetectionRuleResponse)
def update_rule(
    rule_id: str,
    payload: DetectionRuleUpdateRequest,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Update or toggle status of a deterministic threat detection rule.
    Strictly restricted to users with the 'admin' role.
    """
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found.")

    changes = []
    if payload.name is not None:
        rule.name = payload.name
        changes.append("name")
    if payload.category is not None:
        rule.category = payload.category
        changes.append("category")
    if payload.mitre_id is not None:
        rule.mitre_id = payload.mitre_id
        changes.append("mitre_id")
    if payload.mitre_name is not None:
        rule.mitre_name = payload.mitre_name
        changes.append("mitre_name")
    if payload.severity is not None:
        rule.severity = payload.severity.lower()
        changes.append(f"severity={rule.severity}")
    if payload.status is not None:
        rule.status = payload.status.lower()
        changes.append(f"status={rule.status}")
    if payload.threshold is not None:
        rule.threshold = payload.threshold
        changes.append("threshold")
    if payload.description is not None:
        rule.description = payload.description
        changes.append("description")

    db.add(rule)

    now = datetime.now(timezone.utc)
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"RULE_UPDATED:{rule.code}:{','.join(changes)}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=f"Rule:{rule_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, f"Rule:{rule_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}")
def delete_rule(
    rule_id: str,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Delete a detection rule.
    Strictly restricted to users with the 'admin' role.
    """
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found.")

    rule_code = rule.code
    db.delete(rule)

    now = datetime.now(timezone.utc)
    operator_name = current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"RULE_DELETED:{rule_code}"
    ip = get_client_ip(request)
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=f"Rule:{rule_id}",
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, f"Rule:{rule_id}", now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    return {"status": "deleted", "message": f"Detection rule '{rule_code}' deleted successfully."}


@router.post(
    "/{rule_id}/simulate",
    response_model=SimulationResult,
    summary="Simulate a detection rule against stored security events",
)
def simulate_rule(
    rule_id: str,
    request: Request,
    limit: Optional[int] = Query(
        None,
        ge=1,
        le=10000,
        description="Maximum number of most recent stored events to scan (1-10000)",
    ),
    days_back: Optional[int] = Query(
        None,
        ge=1,
        le=3650,
        description="Restrict event scan to the last N UTC days (1-3650)",
    ),
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Run a read-only simulation of the selected detection rule against
    stored security events. Returns match counts, matched event IDs,
    evaluated conditions, and known limitations.

    - Optional `limit` bounds the newest N events scanned (up to MAX_EVENTS_SCAN).
    - Optional `days_back` restricts the scan to events within the last N UTC days.
    - Signature-based rules are fully evaluated.
    - Velocity/threshold rules are partially evaluated with documented limitations.
    - Custom or unrecognized rules report unsupported conditions.
    - No operational records are created, modified, or deleted.
    """
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found.")

    engine = SimulationEngine(db)
    result = engine.simulate(rule, limit=limit, days_back=days_back)

    # Record simulation request in audit log
    now = datetime.now(timezone.utc)
    operator_name = current_user.full_name or current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"RULE_SIMULATION:{rule.code}"
    ip = get_client_ip(request)
    audit_target = f"Rule:{rule_id}"

    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=audit_target,
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, audit_target, now.isoformat()
        ),
    )
    db.add(audit_entry)
    db.commit()

    return result


@router.get(
    "/{rule_id}/sigma",
    response_model=SigmaExportResponse,
    summary="Export a detection rule as Sigma-compatible YAML",
)
def export_sigma(
    rule_id: str,
    request: Request,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Convert a detection rule into a valid Sigma-compatible YAML representation.

    - Signature-based rules with keyword matching are fully supported.
    - Velocity/threshold rules cannot be faithfully represented and return 422.
    - All special characters are safely escaped during serialization.
    - Uses a deterministic UUID5 for the Sigma rule identifier.
    """
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found.")

    try:
        result = SigmaExporter.export(rule)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    # Record export in audit log
    now = datetime.now(timezone.utc)
    operator_name = current_user.full_name or current_user.username
    operator_role = current_user.role
    audit_id = str(uuid.uuid4())
    action = f"SIGMA_EXPORT:{rule.code}"
    ip = get_client_ip(request)
    audit_target = f"Rule:{rule_id}"

    audit_entry = AuditLog(
        id=audit_id,
        operator=operator_name,
        role=operator_role,
        action=action,
        target=audit_target,
        ip_address=ip,
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator_name, action, audit_target, now.isoformat()
        ),
    )
    db.add(audit_entry)
    db.commit()

    return result


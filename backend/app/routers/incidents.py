"""
Incidents API router.
Provides paginated listing, detail retrieval, lifecycle status transitions,
forensic analyst notes, and immutable audit tracking for cybersecurity incidents.
"""

import uuid
from datetime import datetime, timezone
from typing import List, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import AuditLog, Incident, IncidentNote, User
from app.schemas import (
    ForensicEvidencePacket,
    IncidentNoteCreateRequest,
    IncidentNoteResponse,
    IncidentResponse,
    IncidentStatusUpdateRequest,
    PaginatedIncidentsResponse,
    PlaybookStepActor,
    PlaybookStepCompletionRequest,
    PlaybookStepCompletionResponse,
)
from app.services.auth import (
    get_current_user,
    require_analyst_or_admin,
    require_authenticated_user,
)
from app.services.detection import compute_audit_hash
from app.services.evidence_packet import EvidencePacketGenerator



router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


@router.get("", response_model=Union[PaginatedIncidentsResponse, List[IncidentResponse]])
def list_incidents(
    severity: Optional[str] = Query(None, max_length=32, description="Filter by severity: critical, high, medium, low"),
    status: Optional[str] = Query(
        None,
        max_length=32,
        description="Filter by status: new, investigating, contained, resolved, false_positive",
    ),
    search: Optional[str] = Query(
        None, max_length=128, description="Search by title, affected asset, ID, or MITRE tactic"
    ),
    sort_by: Optional[str] = Query(
        "created_at",
        max_length=32,
        description="Field to sort by: created_at, updated_at, events_count, severity, title",
    ),
    sort_order: Optional[str] = Query(
        "desc",
        max_length=4,
        description="Sort direction: asc or desc",
    ),
    page: Optional[int] = Query(None, ge=1, description="1-based page number for pagination"),
    page_size: Optional[int] = Query(
        None, ge=1, le=100, description="Page size limit (1-100)"
    ),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Return incidents ordered by specified sort column (default newest first).
    Supports optional filtering by severity, status, search keyword, sorting, and pagination.
    When page or page_size is provided, returns a PaginatedIncidentsResponse.
    Otherwise, returns a backward-compatible List[IncidentResponse].
    """
    query = select(Incident).options(selectinload(Incident.notes))

    if severity and severity.lower() != "all":
        query = query.where(Incident.severity == severity.lower())

    if status and status.lower() != "all":
        normalized_status = status.lower().replace("-", "_")
        if normalized_status == "false_positive":
            query = query.where(Incident.status.in_(["false_positive", "false-positive"]))
        else:
            query = query.where(Incident.status == normalized_status)

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        query = query.where(
            or_(
                Incident.title.ilike(term),
                Incident.affected_asset.ilike(term),
                Incident.id.ilike(term),
                Incident.summary.ilike(term),
                Incident.mitre_tactic.ilike(term),
            )
        )

    # Safe server-side whitelisted sorting
    sort_field = (sort_by or "created_at").strip().lower()
    order_direction = (sort_order or "desc").strip().lower()
    if order_direction not in ("asc", "desc"):
        order_direction = "desc"

    if sort_field == "severity":
        # Rank severity logically: critical (4) > high (3) > medium (2) > low (1)
        severity_rank = case(
            (Incident.severity == "critical", 4),
            (Incident.severity == "high", 3),
            (Incident.severity == "medium", 2),
            (Incident.severity == "low", 1),
            else_=0,
        )
        if order_direction == "asc":
            query = query.order_by(severity_rank.asc(), Incident.created_at.desc())
        else:
            query = query.order_by(severity_rank.desc(), Incident.created_at.desc())
    else:
        sort_whitelist = {
            "created_at": Incident.created_at,
            "updated_at": Incident.updated_at,
            "events_count": Incident.events_count,
            "title": Incident.title,
            "affected_asset": Incident.affected_asset,
        }
        col = sort_whitelist.get(sort_field, Incident.created_at)
        if order_direction == "asc":
            query = query.order_by(col.asc(), Incident.created_at.desc())
        else:
            query = query.order_by(col.desc(), Incident.created_at.desc())

    # If pagination query parameters are supplied, return structured pagination
    if page is not None or page_size is not None:
        p = page or 1
        ps = page_size or 10

        count_query = select(func.count()).select_from(query.subquery())
        total = db.execute(count_query).scalar_one()
        total_pages = (total + ps - 1) // ps if total > 0 else 1

        paginated_query = query.offset((p - 1) * ps).limit(ps)
        items = db.execute(paginated_query).scalars().all()

        return PaginatedIncidentsResponse(
            items=list(items),
            total=total,
            page=p,
            page_size=ps,
            total_pages=total_pages,
        )

    # Backward-compatible list return
    incidents = db.execute(query).scalars().all()
    return list(incidents)


@router.get("/stats/summary")
def get_incident_stats(
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Return a quick summary of incident counts grouped by status.
    Useful for the Overview Dashboard metric cards and Incident filter counts.
    """
    rows = (
        db.execute(
            select(Incident.status, func.count(Incident.id).label("count"))
            .group_by(Incident.status)
        )
        .all()
    )
    # Normalize 'false-positive' to 'false_positive' for frontend consistency
    stats: dict = {}
    for row in rows:
        st = row.status.replace("-", "_")
        stats[st] = stats.get(st, 0) + row.count
    return stats


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(
    incident_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve a single incident by ID including its investigation notes history.
    Returns 404 if the incident does not exist.
    """
    incident = (
        db.execute(
            select(Incident)
            .options(selectinload(Incident.notes))
            .where(Incident.id == incident_id)
        )
        .scalars()
        .first()
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return incident


@router.patch("/{incident_id}/status", response_model=IncidentResponse)
@router.patch("/{incident_id}", response_model=IncidentResponse)
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Transition incident triage lifecycle status.
    Uses authenticated operator identity rather than unverified client values.
    Validates target status, records a forensic status-change note,
    and commits a tamper-evident SHA-256 audit log entry.
    """
    incident = (
        db.execute(
            select(Incident)
            .options(selectinload(Incident.notes))
            .where(Incident.id == incident_id)
        )
        .scalars()
        .first()
    )

    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    old_status = incident.status
    new_status = payload.status
    now = datetime.now(timezone.utc)
    operator = current_user.full_name or current_user.username
    role = current_user.role

    incident.status = new_status
    incident.updated_at = now

    # Record historical status change note
    status_content = f"Status changed from {old_status.upper()} to {new_status.upper()}"
    if payload.reason and payload.reason.strip():
        status_content += f": {payload.reason.strip()}"

    status_note = IncidentNote(
        id=str(uuid.uuid4()),
        incident_id=incident.id,
        author_name=operator,
        author_role=role,
        content=status_content,
        note_type="status_change",
        created_at=now,
    )
    db.add(status_note)

    # Record cryptographic audit entry
    audit_id = str(uuid.uuid4())
    action = f"INCIDENT_STATUS_UPDATE:{incident.id}:{new_status}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator,
        role=role,
        action=action,
        target=incident.affected_asset,
        ip_address="127.0.0.1",
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator, action, incident.affected_asset, now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(incident)
    return incident


@router.post(
    "/{incident_id}/notes",
    response_model=IncidentNoteResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_incident_note(
    incident_id: str,
    payload: IncidentNoteCreateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Add a forensic analyst investigation note to an incident.
    Persists note with authenticated operator attribution and records an immutable audit log entry.
    """
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    content = payload.content.strip()
    if not content:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Investigation note content cannot be empty.",
        )

    now = datetime.now(timezone.utc)
    operator = current_user.full_name or current_user.username
    role = current_user.role

    note = IncidentNote(
        id=str(uuid.uuid4()),
        incident_id=incident.id,
        author_name=operator,
        author_role=role,
        content=content,
        note_type="investigation_note",
        created_at=now,
    )
    db.add(note)

    # Touch incident updated_at
    incident.updated_at = now
    db.add(incident)

    # Record audit entry for investigation note
    audit_id = str(uuid.uuid4())
    action = f"INCIDENT_NOTE_ADDED:{incident.id}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator,
        role=role,
        action=action,
        target=incident.affected_asset,
        ip_address="127.0.0.1",
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id, operator, action, incident.affected_asset, now.isoformat()
        ),
    )
    db.add(audit_entry)

    db.commit()
    db.refresh(note)
    return note


@router.get("/{incident_id}/notes", response_model=List[IncidentNoteResponse])
def list_incident_notes(
    incident_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve all forensic notes for a specific incident, ordered newest first.
    """
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    notes = (
        db.execute(
            select(IncidentNote)
            .where(IncidentNote.incident_id == incident_id)
            .order_by(IncidentNote.created_at.desc())
        )
        .scalars()
        .all()
    )
    return list(notes)


@router.get(
    "/{incident_id}/evidence-packet",
    response_model=ForensicEvidencePacket,
    summary="Export deterministic forensic evidence packet for an incident",
)
def get_evidence_packet(
    incident_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Generate and return a structured forensic evidence packet for the specified incident.
    Assembles stored incident details, correlated telemetry, detection rules,
    threat intelligence, analyst notes, and relevant audit logs.
    Computes a deterministic SHA-256 canonical package integrity digest
    and records an immutable export event in the audit trail.
    """
    generator = EvidencePacketGenerator(db=db, exporter=current_user)
    packet = generator.generate(incident_id=incident_id)
    if packet is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return packet


@router.post(
    "/{incident_id}/playbook-step",
    response_model=PlaybookStepCompletionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Record structured playbook step completion for an incident",
)
def record_playbook_step_completion(
    incident_id: str,
    payload: PlaybookStepCompletionRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Record an authorized analyst's manual completion and verification attestation
    for a structured playbook step against an incident.

    - Validates category against supported playbook categories:
      containment, investigation, eradication, recovery.
    - Enforces step-level deduplication per incident to prevent ambiguous or duplicate completions.
    - Records completion as an IncidentNote (type 'playbook_step').
    - Records an immutable AuditLog entry with SHA-256 integrity verification hash.
    - Does NOT execute automated containment, process kills, or host isolation.
    """
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    # Check for duplicate completion of this step for this incident
    existing_notes = (
        db.execute(
            select(IncidentNote)
            .where(
                IncidentNote.incident_id == incident.id,
                IncidentNote.note_type == "playbook_step",
            )
        )
        .scalars()
        .all()
    )
    step_tag = f"[PLAYBOOK_STEP:{payload.step_id}]"
    for note in existing_notes:
        if note.content.startswith(step_tag) or step_tag in note.content:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Playbook step '{payload.step_id}' has already been completed for incident '{incident_id}'. "
                    f"Original completion recorded at {note.created_at.isoformat()} by {note.author_name}."
                ),
            )

    now = datetime.now(timezone.utc)
    operator = current_user.full_name or current_user.username
    role = current_user.role

    # Create IncidentNote with structured content
    note_id = str(uuid.uuid4())
    content = (
        f"[PLAYBOOK_STEP:{payload.step_id}] [{payload.category.upper()}] {payload.step_description}\n\n"
        f"Verification Notes: {payload.verification_notes}\n\n"
        f"Attestation: Manual analyst sign-off recorded by {operator} ({role}). "
        f"No automated containment action was executed."
    )
    note = IncidentNote(
        id=note_id,
        incident_id=incident.id,
        author_name=operator,
        author_role=role,
        content=content,
        note_type="playbook_step",
        created_at=now,
    )
    db.add(note)

    # Touch incident updated_at
    incident.updated_at = now
    db.add(incident)

    # Create immutable AuditLog entry with SHA-256 hash
    audit_id = str(uuid.uuid4())
    action = f"PLAYBOOK_STEP_COMPLETED:{incident.id}:{payload.step_id}"
    target = incident.affected_asset
    audit_entry = AuditLog(
        id=audit_id,
        operator=operator,
        role=role,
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

    return PlaybookStepCompletionResponse(
        incident_id=incident.id,
        step_id=payload.step_id,
        category=payload.category,
        step_description=payload.step_description,
        verification_notes=payload.verification_notes,
        note_id=note_id,
        completed_at=now.isoformat(),
        actor=PlaybookStepActor(
            username=current_user.username,
            full_name=operator,
            role=role,
        ),
        remediation_status="analyst_attestation",
        is_automated=False,
    )

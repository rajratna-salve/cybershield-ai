"""
Security Events API router.
Provides ingestion, paginated listing, and detail retrieval for security telemetry.
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import SecurityEvent, User
from app.schemas import (
    EventIngestRequest,
    EventIngestResponse,
    PaginatedEventsResponse,
    SecurityEventResponse,
)
from app.services.auth import get_current_user, require_authenticated_user
from app.services.detection import DetectionEngine

router = APIRouter(prefix="/api/events", tags=["Security Events"])


@router.post(
    "/ingest",
    response_model=EventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a security event log and run deterministic detection",
)
def ingest_event(
    payload: EventIngestRequest,
    db: Session = Depends(get_db),
):
    """
    Ingest a security event into CyberShield AI.

    1. Validates network coordinates, IP syntax, and protocol types.
    2. Normalizes timestamps and serializes raw JSON payloads.
    3. Persists the event to the SQLite database.
    4. Evaluates the event against active deterministic threat detection rules.
    5. Creates or updates an incident if a rule velocity or signature threshold is breached.
    6. Logs an immutable audit trail entry with SHA-256 integrity digest.
    7. Returns the saved event, detection matches, and incident reference.
    """
    # Normalize payload string
    raw_payload_str: Optional[str] = None
    if payload.raw_payload is not None:
        if isinstance(payload.raw_payload, str):
            raw_payload_str = payload.raw_payload
        else:
            try:
                raw_payload_str = json.dumps(payload.raw_payload)
            except Exception:
                raw_payload_str = str(payload.raw_payload)

    event_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    event_timestamp = payload.timestamp or now

    # Initial severity and status defaults
    initial_severity = payload.severity or "medium"
    initial_status = payload.status or "flagged"

    event = SecurityEvent(
        id=event_id,
        timestamp=event_timestamp,
        source_ip=payload.source_ip,
        source_location=payload.source_location,
        destination_ip=payload.destination_ip,
        port=payload.port,
        protocol=payload.protocol,
        event_type=payload.event_type,
        severity=initial_severity,
        status=initial_status,
        mitre_tactic=payload.mitre_tactic,
        raw_payload=raw_payload_str,
        created_at=now,
    )

    try:
        db.add(event)
        db.flush()

        # Run deterministic threat detection engine
        engine = DetectionEngine(db)
        matches = engine.evaluate_event(event)

        # If a critical or higher severity rule matched, escalate event severity
        if matches:
            top_severity = matches[0].severity
            sev_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
            if sev_rank.get(top_severity, 0) > sev_rank.get(event.severity, 0):
                event.severity = top_severity

            # If mitre tactic was unassigned on the event, enrich it from rule
            if not event.mitre_tactic and matches[0].mitre_id:
                event.mitre_tactic = f"{matches[0].mitre_id} - {matches[0].mitre_name}"

        # Correlate incident and audit log
        incident, audit_logged = engine.process_incident_and_audit(event, matches)

        db.commit()
        db.refresh(event)
        if incident:
            db.refresh(incident)

        return EventIngestResponse(
            status="ingested",
            event=event,
            matched_rules=matches,
            incident_created=incident,
            audit_logged=audit_logged,
        )

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to ingest event into database. Telemetry processing error.",
        )


@router.get("", response_model=PaginatedEventsResponse)
def list_events(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(25, ge=1, le=200, description="Results per page"),
    severity: Optional[str] = Query(None, max_length=32, description="Filter by severity: critical, high, medium, low"),
    status: Optional[str] = Query(None, max_length=32, description="Filter by status: blocked, flagged, allowed"),
    search: Optional[str] = Query(None, max_length=128, description="Search source IP, destination IP, or event type"),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Return a paginated list of security events.

    Supports filtering by severity, status, and free-text search across
    source IP, destination IP, and event type fields.
    """
    query = select(SecurityEvent)

    if severity:
        query = query.where(SecurityEvent.severity == severity.lower())

    if status:
        query = query.where(SecurityEvent.status == status.lower())

    if search:
        term = f"%{search}%"
        query = query.where(
            or_(
                SecurityEvent.source_ip.ilike(term),
                SecurityEvent.destination_ip.ilike(term),
                SecurityEvent.event_type.ilike(term),
            )
        )

    count_query = select(func.count()).select_from(query.subquery())
    total: int = db.execute(count_query).scalar_one()

    query = (
        query.order_by(SecurityEvent.timestamp.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = db.execute(query).scalars().all()

    total_pages = max(1, -(-total // page_size))

    return PaginatedEventsResponse(
        items=list(items),
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{event_id}", response_model=SecurityEventResponse)
def get_event(
    event_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve a single security event by its ID.
    Returns 404 if the event does not exist.
    """
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail=f"Event '{event_id}' not found.")
    return event

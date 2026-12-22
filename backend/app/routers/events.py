"""
Security Events API router.
Provides ingestion, paginated listing, and detail retrieval for security telemetry.
"""

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import Integer, case, cast, func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import SecurityEvent, User
from app.schemas import (
    EventIngestRequest,
    EventIngestResponse,
    EventTrendBucket,
    EventTrendResponse,
    PaginatedEventsResponse,
    SecurityEventResponse,
)
from app.services.auth import require_analyst_or_admin, require_authenticated_user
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
    current_user: User = Depends(require_analyst_or_admin),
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


def _utc_now() -> datetime:
    """Return current UTC timestamp (isolated helper for deterministic testing)."""
    return datetime.now(timezone.utc)


@router.get(
    "/trend",
    response_model=EventTrendResponse,
    summary="Get two-hour UTC aggregated security event trend counts",
)
def get_event_trend(
    hours: int = Query(
        24,
        ge=2,
        le=168,
        description="Lookback window in hours (even integer between 2 and 168)",
    ),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Aggregate stored SecurityEvent counts across ordered 2-hour UTC buckets.
    Uses database-side grouping and counts strictly from stored `status` values
    ('flagged', 'blocked') without exposing payloads or fabricating baselines.
    """
    if hours % 2 != 0:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Query parameter 'hours' must be an even integer (multiple of 2) between 2 and 168.",
        )

    bucket_hours = 2
    bucket_seconds = bucket_hours * 3600
    num_buckets = hours // bucket_hours

    # Anchor UTC window end to the current second + 1s slack for events written in this second
    now_utc = _utc_now()
    window_end = now_utc.replace(microsecond=0) + timedelta(seconds=1)
    window_start = window_end - timedelta(hours=hours)
    start_epoch = int(window_start.timestamp())

    # SQLite stores naive UTC timestamps; compare using naive UTC datetimes
    dialect_name = db.bind.dialect.name if db.bind is not None else "sqlite"
    filter_start = window_start.replace(tzinfo=None) if dialect_name == "sqlite" else window_start
    filter_end = window_end.replace(tzinfo=None) if dialect_name == "sqlite" else window_end

    if dialect_name == "sqlite":
        epoch_expr = cast(func.strftime("%s", SecurityEvent.timestamp), Integer)
    else:
        epoch_expr = cast(func.extract("epoch", SecurityEvent.timestamp), Integer)

    bucket_idx_expr = (epoch_expr - start_epoch) / bucket_seconds

    rows = db.execute(
        select(
            bucket_idx_expr.label("bucket_idx"),
            func.count(SecurityEvent.id).label("total_events"),
            func.sum(case((SecurityEvent.status == "flagged", 1), else_=0)).label("flagged_events"),
            func.sum(case((SecurityEvent.status == "blocked", 1), else_=0)).label("blocked_events"),
        )
        .where(
            SecurityEvent.timestamp >= filter_start,
            SecurityEvent.timestamp <= filter_end,
        )
        .group_by(bucket_idx_expr)
    ).all()

    counts_by_bucket: dict[int, tuple[int, int, int]] = {}
    for row in rows:
        raw_idx = int(row.bucket_idx) if row.bucket_idx is not None else 0
        clamped_idx = max(0, min(num_buckets - 1, raw_idx))
        prev_total, prev_flagged, prev_blocked = counts_by_bucket.get(clamped_idx, (0, 0, 0))
        counts_by_bucket[clamped_idx] = (
            prev_total + int(row.total_events or 0),
            prev_flagged + int(row.flagged_events or 0),
            prev_blocked + int(row.blocked_events or 0),
        )

    buckets: list[EventTrendBucket] = []
    grand_total = 0
    grand_flagged = 0
    grand_blocked = 0

    for idx in range(num_buckets):
        b_start = window_start + timedelta(hours=idx * bucket_hours)
        b_end = b_start + timedelta(hours=bucket_hours)
        t_count, f_count, b_count = counts_by_bucket.get(idx, (0, 0, 0))
        grand_total += t_count
        grand_flagged += f_count
        grand_blocked += b_count
        buckets.append(
            EventTrendBucket(
                bucket_start=b_start,
                bucket_end=b_end,
                total_events=t_count,
                flagged_events=f_count,
                blocked_events=b_count,
            )
        )

    return EventTrendResponse(
        hours=hours,
        bucket_hours=bucket_hours,
        window_start=window_start,
        window_end=window_end,
        total_events=grand_total,
        flagged_events=grand_flagged,
        blocked_events=grand_blocked,
        buckets=buckets,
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

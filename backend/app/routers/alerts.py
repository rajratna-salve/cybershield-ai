"""
CyberShield AI — Alert Notification Management API Router

Provides:
  - Paginated listing and filtering of dispatched security alerts.
  - Real-time alert summary statistics for SOC dashboard widgets.
  - Analyst acknowledgment and recurrence muting workflows.
  - Tamper-evident audit logging for all alert state transitions.
"""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AlertNotification, User
from app.schemas import (
    AlertAcknowledgeRequest,
    AlertNotificationResponse,
    AlertSilenceRequest,
    AlertSummaryResponse,
    BulkAlertAcknowledgeRequest,
    ChannelSummary,
    PaginatedAlertsResponse,
)
from app.services.alerting import (
    CHANNEL_EMAIL,
    CHANNEL_PAGERDUTY,
    CHANNEL_SLACK,
    CHANNEL_WEBHOOK,
    AlertDispatcher,
)
from app.services.auth import (
    require_analyst_or_admin,
    require_authenticated_user,
)

router = APIRouter(prefix="/api/alerts", tags=["Alert Notifications"])


@router.get(
    "",
    response_model=PaginatedAlertsResponse,
    summary="Get paginated list of security alerts with filtering",
)
def list_alerts(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(25, ge=1, le=200, description="Items per page"),
    status: Optional[str] = Query(None, description="Filter by status: dispatched, acknowledged, muted, resolved"),
    channel: Optional[str] = Query(None, description="Filter by channel: PagerDuty, Slack, Email, Webhook"),
    severity: Optional[str] = Query(None, description="Filter by severity: critical, high, medium, low"),
    search: Optional[str] = Query(None, description="Search alert title, summary, or target asset"),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve dispatched alert notifications with optional filtering by status,
    channel, severity, or text search.
    """
    dispatcher = AlertDispatcher(db)
    dispatcher.ensure_seeded_alerts()

    query = select(AlertNotification)

    if status:
        query = query.where(AlertNotification.status == status.lower())

    if channel and channel.lower() != "all":
        query = query.where(AlertNotification.channel.ilike(f"%{channel}%"))

    if severity and severity.lower() != "all":
        query = query.where(AlertNotification.severity == severity.lower())

    if search:
        term = f"%{search.strip()}%"
        query = query.where(
            or_(
                AlertNotification.title.ilike(term),
                AlertNotification.summary.ilike(term),
                AlertNotification.target_asset.ilike(term),
                AlertNotification.rule_code.ilike(term),
            )
        )

    # Compute total matching records
    count_query = select(func.count()).select_from(query.subquery())
    total: int = db.execute(count_query).scalar_one()

    # Apply ordering and pagination
    query = (
        query.order_by(AlertNotification.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = db.execute(query).scalars().all()
    total_pages = max(1, -(-total // page_size))

    return PaginatedAlertsResponse(
        items=list(items),
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/summary",
    response_model=AlertSummaryResponse,
    summary="Get alert triage counts and channel distribution statistics",
)
def get_alert_summary(
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Aggregate real-time alert triage statistics for SOC overview widgets:
    active counts, channel distribution, and severity breakdown.
    """
    dispatcher = AlertDispatcher(db)
    dispatcher.ensure_seeded_alerts()

    all_alerts = db.execute(select(AlertNotification)).scalars().all()

    total_alerts = len(all_alerts)
    active_alerts = sum(1 for a in all_alerts if a.status in ("dispatched", "pending"))
    acknowledged_alerts = sum(1 for a in all_alerts if a.status == "acknowledged")
    muted_alerts = sum(1 for a in all_alerts if a.status == "muted")
    resolved_alerts = sum(1 for a in all_alerts if a.status == "resolved")

    # Severity distribution
    by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for a in all_alerts:
        sev = (a.severity or "medium").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1

    # Channel distribution
    known_channels = [CHANNEL_PAGERDUTY, CHANNEL_SLACK, CHANNEL_EMAIL, CHANNEL_WEBHOOK]
    channel_counts: dict[str, dict[str, int]] = {
        ch: {"total": 0, "active": 0} for ch in known_channels
    }
    for a in all_alerts:
        ch = a.channel
        if ch not in channel_counts:
            channel_counts[ch] = {"total": 0, "active": 0}
        channel_counts[ch]["total"] += 1
        if a.status in ("dispatched", "pending"):
            channel_counts[ch]["active"] += 1

    by_channel = [
        ChannelSummary(
            channel=ch,
            total_count=counts["total"],
            active_count=counts["active"],
        )
        for ch, counts in channel_counts.items()
    ]

    return AlertSummaryResponse(
        total_alerts=total_alerts,
        active_alerts=active_alerts,
        acknowledged_alerts=acknowledged_alerts,
        muted_alerts=muted_alerts,
        resolved_alerts=resolved_alerts,
        by_channel=by_channel,
        by_severity=by_severity,
        rate_limiter_active=True,
    )


@router.get(
    "/{alert_id}",
    response_model=AlertNotificationResponse,
    summary="Get single alert notification details",
)
def get_alert(
    alert_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """Retrieve details and delivery payload for a specific alert."""
    alert = db.get(AlertNotification, alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )
    return alert


@router.post(
    "/{alert_id}/acknowledge",
    response_model=AlertNotificationResponse,
    summary="Acknowledge an active alert notification",
)
def acknowledge_alert(
    alert_id: str,
    payload: Optional[AlertAcknowledgeRequest] = None,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Mark an alert as acknowledged by an authenticated analyst.
    Records operator attribution and generates an immutable audit entry.
    """
    dispatcher = AlertDispatcher(db)
    operator = current_user.full_name or current_user.username
    note = payload.note if payload else None

    try:
        updated = dispatcher.acknowledge_alert(
            alert_id=alert_id,
            operator=operator,
            role=current_user.role,
            note=note,
        )
        return updated
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.post(
    "/{alert_id}/silence",
    response_model=AlertNotificationResponse,
    summary="Silence an alert notification to suppress recurrences",
)
def silence_alert(
    alert_id: str,
    payload: AlertSilenceRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Silence an alert for a specified duration (minutes) with analyst justification.
    Records operator attribution and generates an immutable audit entry.
    """
    dispatcher = AlertDispatcher(db)
    operator = current_user.full_name or current_user.username

    try:
        updated = dispatcher.silence_alert(
            alert_id=alert_id,
            operator=operator,
            role=current_user.role,
            duration_minutes=payload.silence_duration_minutes,
            reason=payload.reason,
        )
        return updated
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.post(
    "/{alert_id}/resolve",
    response_model=AlertNotificationResponse,
    summary="Mark an alert as resolved",
)
def resolve_alert(
    alert_id: str,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Mark an alert as resolved and record an audit entry."""
    dispatcher = AlertDispatcher(db)
    operator = current_user.full_name or current_user.username

    try:
        updated = dispatcher.resolve_alert(
            alert_id=alert_id,
            operator=operator,
            role=current_user.role,
        )
        return updated
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.post(
    "/bulk-acknowledge",
    response_model=List[AlertNotificationResponse],
    summary="Acknowledge multiple alerts in a single operation",
)
def bulk_acknowledge_alerts(
    payload: BulkAlertAcknowledgeRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Acknowledge multiple alert IDs simultaneously."""
    dispatcher = AlertDispatcher(db)
    operator = current_user.full_name or current_user.username
    results = []

    for alert_id in payload.alert_ids:
        try:
            ack = dispatcher.acknowledge_alert(
                alert_id=alert_id,
                operator=operator,
                role=current_user.role,
            )
            results.append(ack)
        except ValueError:
            continue

    return results

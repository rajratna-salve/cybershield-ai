"""
CyberShield AI — Global Search API Router

Provides authenticated, RBAC-protected keyword search across core SOC entities:
  - Incidents
  - Security Events
  - Alert Notifications
  - Detection Rules
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AlertNotification,
    DetectionRule,
    Incident,
    SecurityEvent,
    User,
)
from app.schemas import GlobalSearchItem, GlobalSearchResponse
from app.services.auth import require_authenticated_user

router = APIRouter(prefix="/api/search", tags=["Global Search"])


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters to prevent wildcard injection."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get(
    "",
    response_model=GlobalSearchResponse,
    summary="Search incidents, security events, alerts, and detection rules",
)
def global_search(
    q: str = Query(
        ...,
        min_length=2,
        max_length=128,
        description="Search keyword (minimum 2 non-whitespace characters)",
    ),
    limit: int = Query(
        5,
        ge=1,
        le=20,
        description="Maximum number of matches returned per entity category",
    ),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Execute a deterministic database query across Incidents, Security Events,
    Alerts, and Detection Rules. Accessible to all authenticated SOC roles.
    """
    cleaned = q.strip()
    if len(cleaned) < 2:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Search query must contain at least 2 non-whitespace characters.",
        )

    pattern = f"%{_escape_like(cleaned)}%"

    # 1. Incidents
    incident_rows = (
        db.execute(
            select(Incident)
            .where(
                or_(
                    Incident.id.ilike(pattern, escape="\\"),
                    Incident.title.ilike(pattern, escape="\\"),
                    Incident.affected_asset.ilike(pattern, escape="\\"),
                    Incident.summary.ilike(pattern, escape="\\"),
                    Incident.mitre_tactic.ilike(pattern, escape="\\"),
                )
            )
            .order_by(Incident.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    incidents = [
        GlobalSearchItem(
            entity_type="incident",
            id=inc.id,
            title=inc.title,
            subtitle=f"{inc.affected_asset} · {inc.mitre_tactic or 'Unmapped'}",
            severity=inc.severity,
            status=inc.status,
            target_page="incidents",
            timestamp=inc.created_at,
            metadata={"affected_asset": inc.affected_asset, "events_count": inc.events_count},
        )
        for inc in incident_rows
    ]

    # 2. Security Events
    event_rows = (
        db.execute(
            select(SecurityEvent)
            .where(
                or_(
                    SecurityEvent.id.ilike(pattern, escape="\\"),
                    SecurityEvent.source_ip.ilike(pattern, escape="\\"),
                    SecurityEvent.destination_ip.ilike(pattern, escape="\\"),
                    SecurityEvent.event_type.ilike(pattern, escape="\\"),
                    SecurityEvent.mitre_tactic.ilike(pattern, escape="\\"),
                    SecurityEvent.protocol.ilike(pattern, escape="\\"),
                )
            )
            .order_by(SecurityEvent.timestamp.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    events = [
        GlobalSearchItem(
            entity_type="event",
            id=evt.id,
            title=evt.event_type,
            subtitle=f"{evt.source_ip} -> {evt.destination_ip}:{evt.port} ({evt.protocol})",
            severity=evt.severity,
            status=evt.status,
            target_page="events",
            timestamp=evt.timestamp,
            metadata={
                "source_ip": evt.source_ip,
                "destination_ip": evt.destination_ip,
                "port": evt.port,
                "protocol": evt.protocol,
            },
        )
        for evt in event_rows
    ]

    # 3. Alert Notifications
    alert_rows = (
        db.execute(
            select(AlertNotification)
            .where(
                or_(
                    AlertNotification.id.ilike(pattern, escape="\\"),
                    AlertNotification.title.ilike(pattern, escape="\\"),
                    AlertNotification.summary.ilike(pattern, escape="\\"),
                    AlertNotification.target_asset.ilike(pattern, escape="\\"),
                    AlertNotification.rule_code.ilike(pattern, escape="\\"),
                    AlertNotification.channel.ilike(pattern, escape="\\"),
                )
            )
            .order_by(AlertNotification.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    alerts = [
        GlobalSearchItem(
            entity_type="alert",
            id=al.id,
            title=al.title,
            subtitle=f"{al.channel} · {al.target_asset}",
            severity=al.severity,
            status=al.status,
            target_page="alerts",
            timestamp=al.created_at,
            metadata={
                "channel": al.channel,
                "target_asset": al.target_asset,
                "rule_code": al.rule_code,
            },
        )
        for al in alert_rows
    ]

    # 4. Detection Rules
    rule_rows = (
        db.execute(
            select(DetectionRule)
            .where(
                or_(
                    DetectionRule.id.ilike(pattern, escape="\\"),
                    DetectionRule.code.ilike(pattern, escape="\\"),
                    DetectionRule.name.ilike(pattern, escape="\\"),
                    DetectionRule.category.ilike(pattern, escape="\\"),
                    DetectionRule.mitre_id.ilike(pattern, escape="\\"),
                    DetectionRule.mitre_name.ilike(pattern, escape="\\"),
                    DetectionRule.description.ilike(pattern, escape="\\"),
                )
            )
            .order_by(DetectionRule.triggers_count.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    detection_rules = [
        GlobalSearchItem(
            entity_type="rule",
            id=r.id,
            title=f"[{r.code}] {r.name}",
            subtitle=f"{r.category} · {r.mitre_id} ({r.mitre_name})",
            severity=r.severity,
            status=r.status,
            target_page="detection",
            timestamp=r.created_at,
            metadata={"code": r.code, "mitre_id": r.mitre_id, "category": r.category},
        )
        for r in rule_rows
    ]

    counts = {
        "incidents": len(incidents),
        "events": len(events),
        "alerts": len(alerts),
        "detection_rules": len(detection_rules),
    }
    total_results = sum(counts.values())

    return GlobalSearchResponse(
        query=cleaned,
        total_results=total_results,
        incidents=incidents,
        events=events,
        alerts=alerts,
        detection_rules=detection_rules,
        counts=counts,
    )

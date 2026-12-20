"""
CyberShield AI — Persistent Telemetry Connector Management API Router

Provides:
  - Persistent connector configuration and health telemetry for external streams:
    Syslog, Webhooks, AWS CloudTrail, Okta, CrowdStrike Falcon, Azure Sentinel, osquery, generic JSON.
  - Active handshake testing and latency measurement.
  - Telemetry event simulation with automated SecurityEvent ingestion and counter increment.
  - Strict RBAC: Viewers can monitor; Analysts/Admins can configure, test, and ingest; Admins can delete.
  - Cryptographic audit trail logging for all lifecycle actions.
"""

import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, IntegrationConnector, SecurityEvent, User
from app.schemas import (
    ConnectorCreateRequest,
    ConnectorIngestRequest,
    ConnectorIngestResponse,
    ConnectorResponse,
    ConnectorTestResponse,
    ConnectorUpdateRequest,
    ConnectorsSummaryResponse,
    VALID_CONNECTOR_CATEGORIES,
    VALID_CONNECTOR_STATUSES,
    VALID_CONNECTOR_TYPES,
)
from app.services.auth import (
    require_admin,
    require_analyst_or_admin,
    require_authenticated_user,
)
from app.services.detection import compute_audit_hash

router = APIRouter(prefix="/api/connectors", tags=["Telemetry Connectors"])


def _ensure_baseline_connectors(db: Session, current_user: User) -> None:
    """Ensure baseline connectors are seeded on first load."""
    count = db.execute(select(func.count(IntegrationConnector.id))).scalar_one()
    if count > 0:
        return

    now = datetime.now(timezone.utc)
    creator = current_user.full_name or current_user.username
    creator_role = current_user.role

    baseline_seeds = [
        IntegrationConnector(
            id="conn-cloudtrail",
            name="AWS CloudTrail Telemetry",
            connector_type="aws_cloudtrail",
            category="cloud",
            status="connected",
            description="Multi-account CloudTrail audit stream capturing management and IAM events across AWS regions.",
            config='{"endpoint": "arn:aws:iam::123456789012:role/CyberShieldIngestRole", "region": "us-east-1", "buffer_mode": "streaming", "tls_mode": "strict"}',
            events_ingested_count=145200,
            events_per_sec=1250,
            last_heartbeat_at=now,
            last_event_at=now,
            created_by=creator,
            created_role=creator_role,
            created_at=now,
            updated_at=now,
        ),
        IntegrationConnector(
            id="conn-okta",
            name="Okta Identity Cloud",
            connector_type="okta",
            category="identity",
            status="connected",
            description="SSO authentication, credential stuffing warnings, and MFA lifecycle telemetry.",
            config='{"endpoint": "https://company.okta.com/api/v1/logs", "poll_interval_sec": 10, "buffer_mode": "batch", "tls_mode": "strict"}',
            events_ingested_count=82400,
            events_per_sec=420,
            last_heartbeat_at=now,
            last_event_at=now,
            created_by=creator,
            created_role=creator_role,
            created_at=now,
            updated_at=now,
        ),
        IntegrationConnector(
            id="conn-crowdstrike",
            name="CrowdStrike Falcon EDR",
            connector_type="crowdstrike",
            category="edr",
            status="connected",
            description="Endpoint sensor detection events, process execution trees, and file integrity monitoring.",
            config='{"endpoint": "https://api.crowdstrike.com/sensors/stream/v1", "client_id": "cs-sensor-ingest-01", "buffer_mode": "streaming", "tls_mode": "strict"}',
            events_ingested_count=521800,
            events_per_sec=3800,
            last_heartbeat_at=now,
            last_event_at=now,
            created_by=creator,
            created_role=creator_role,
            created_at=now,
            updated_at=now,
        ),
        IntegrationConnector(
            id="conn-syslog",
            name="Enterprise Syslog / Zeek",
            connector_type="syslog",
            category="network",
            status="connected",
            description="High-throughput firewall, IDS/IPS, and core gateway connection logs via UDP/TLS syslog.",
            config='{"endpoint": "syslog+tls://10.0.0.1:6514", "protocol": "RFC5424", "buffer_mode": "streaming", "tls_mode": "strict"}',
            events_ingested_count=1204000,
            events_per_sec=8900,
            last_heartbeat_at=now,
            last_event_at=now,
            created_by=creator,
            created_role=creator_role,
            created_at=now,
            updated_at=now,
        ),
        IntegrationConnector(
            id="conn-sentinel",
            name="Azure Sentinel SIEM Forwarder",
            connector_type="azure_sentinel",
            category="siem",
            status="connected",
            description="Normalized Microsoft 365 Defender, Entra ID, and Azure Resource Manager incident stream.",
            config='{"endpoint": "https://sentinel.azure.com/workspaces/sec-ops/ingest", "workspace_id": "ws-sec-azure-99", "buffer_mode": "batch", "tls_mode": "strict"}',
            events_ingested_count=95000,
            events_per_sec=1100,
            last_heartbeat_at=now,
            last_event_at=now,
            created_by=creator,
            created_role=creator_role,
            created_at=now,
            updated_at=now,
        ),
    ]

    for conn in baseline_seeds:
        db.add(conn)

    try:
        db.commit()
    except Exception:
        db.rollback()


@router.get(
    "",
    response_model=ConnectorsSummaryResponse,
    summary="List all telemetry connectors with aggregate health summary",
)
def list_connectors(
    category: Optional[str] = Query(None, description="Filter by category"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """Retrieve all configured telemetry ingestion connectors and summary operational metrics."""
    _ensure_baseline_connectors(db, current_user)

    query = select(IntegrationConnector).order_by(IntegrationConnector.created_at.asc())
    if category and category.lower() != "all":
        query = query.where(IntegrationConnector.category == category.lower())
    if status_filter and status_filter.lower() != "all":
        query = query.where(IntegrationConnector.status == status_filter.lower())

    items = list(db.execute(query).scalars().all())

    # Summary metrics across all connectors in DB
    all_connectors = list(db.execute(select(IntegrationConnector)).scalars().all())
    connected_count = sum(1 for c in all_connectors if c.status == "connected")
    degraded_count = sum(1 for c in all_connectors if c.status == "degraded")
    disconnected_count = sum(1 for c in all_connectors if c.status == "disconnected")
    error_count = sum(1 for c in all_connectors if c.status == "error")
    total_events_ingested = sum(c.events_ingested_count for c in all_connectors)
    total_events_per_sec = sum(c.events_per_sec for c in all_connectors if c.status == "connected")

    return ConnectorsSummaryResponse(
        items=items,
        total=len(items),
        connected_count=connected_count,
        degraded_count=degraded_count,
        disconnected_count=disconnected_count,
        error_count=error_count,
        total_events_ingested=total_events_ingested,
        total_events_per_sec=total_events_per_sec,
    )


@router.post(
    "",
    response_model=ConnectorResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new telemetry ingestion connector (Analyst or Admin)",
)
def create_connector(
    payload: ConnectorCreateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Provision a persistent telemetry connector and record an audit log."""
    # Check for name conflict
    existing = db.execute(
        select(IntegrationConnector).where(
            func.lower(IntegrationConnector.name) == payload.name.lower()
        )
    ).scalars().first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A connector named '{payload.name}' already exists.",
        )

    now = datetime.now(timezone.utc)
    connector_id = f"conn-{uuid.uuid4().hex[:8]}"
    creator = current_user.full_name or current_user.username

    connector = IntegrationConnector(
        id=connector_id,
        name=payload.name,
        connector_type=payload.connector_type,
        category=payload.category or "network",
        status="connected",
        description=payload.description,
        config=payload.config,
        events_ingested_count=0,
        events_per_sec=payload.events_per_sec or 0,
        last_heartbeat_at=now,
        last_event_at=None,
        created_by=creator,
        created_role=current_user.role,
        created_at=now,
        updated_at=now,
    )
    db.add(connector)

    # Cryptographic Audit Log
    audit_id = str(uuid.uuid4())
    action = f"CONNECTOR_CREATED:{connector_id}:{payload.connector_type}"
    target = f"Connector:{payload.name}"
    db.add(
        AuditLog(
            id=audit_id,
            operator=creator,
            role=current_user.role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(audit_id, creator, action, target, now.isoformat()),
        )
    )

    db.commit()
    db.refresh(connector)
    return connector


@router.get(
    "/{connector_id}",
    response_model=ConnectorResponse,
    summary="Get details of a specific telemetry connector",
)
def get_connector(
    connector_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """Retrieve full configuration and operational metrics for a connector."""
    conn = db.get(IntegrationConnector, connector_id)
    if not conn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_id}' not found.",
        )
    return conn


@router.put(
    "/{connector_id}",
    response_model=ConnectorResponse,
    summary="Update a telemetry connector configuration or status (Analyst or Admin)",
)
@router.patch(
    "/{connector_id}",
    response_model=ConnectorResponse,
    summary="Partially update a telemetry connector (Analyst or Admin)",
)
def update_connector(
    connector_id: str,
    payload: ConnectorUpdateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Update settings, status, throughput, or description of an existing connector."""
    conn = db.get(IntegrationConnector, connector_id)
    if not conn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_id}' not found.",
        )

    # Check name collision if name changed
    if payload.name and payload.name.lower() != conn.name.lower():
        clash = db.execute(
            select(IntegrationConnector).where(
                func.lower(IntegrationConnector.name) == payload.name.lower(),
                IntegrationConnector.id != connector_id,
            )
        ).scalars().first()
        if clash:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"A connector named '{payload.name}' already exists.",
            )
        conn.name = payload.name

    if payload.status is not None:
        conn.status = payload.status
    if payload.category is not None:
        conn.category = payload.category
    if payload.description is not None:
        conn.description = payload.description
    if payload.config is not None:
        conn.config = payload.config
    if payload.events_per_sec is not None:
        conn.events_per_sec = payload.events_per_sec
    if payload.error_message is not None:
        conn.error_message = payload.error_message

    now = datetime.now(timezone.utc)
    conn.updated_at = now

    # Audit Log
    operator = current_user.full_name or current_user.username
    audit_id = str(uuid.uuid4())
    action = f"CONNECTOR_UPDATED:{connector_id}:{conn.status}"
    target = f"Connector:{conn.name}"
    db.add(
        AuditLog(
            id=audit_id,
            operator=operator,
            role=current_user.role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(audit_id, operator, action, target, now.isoformat()),
        )
    )

    db.commit()
    db.refresh(conn)
    return conn


@router.delete(
    "/{connector_id}",
    summary="Delete a telemetry connector (Admin only)",
)
def delete_connector(
    connector_id: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Decommission and permanently remove a telemetry connector. Admin restricted."""
    conn = db.get(IntegrationConnector, connector_id)
    if not conn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_id}' not found.",
        )

    connector_name = conn.name
    db.delete(conn)

    # Audit Log
    operator = current_user.full_name or current_user.username
    now = datetime.now(timezone.utc)
    audit_id = str(uuid.uuid4())
    action = f"CONNECTOR_DELETED:{connector_id}"
    target = f"Connector:{connector_name}"
    db.add(
        AuditLog(
            id=audit_id,
            operator=operator,
            role=current_user.role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(audit_id, operator, action, target, now.isoformat()),
        )
    )

    db.commit()
    return {"status": "deleted", "id": connector_id, "name": connector_name}


@router.post(
    "/{connector_id}/test",
    response_model=ConnectorTestResponse,
    summary="Perform simulated connectivity handshake test (Analyst or Admin)",
)
def test_connector(
    connector_id: str,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Execute simulated handshake check for the connector and return synthetic timing metrics."""
    conn = db.get(IntegrationConnector, connector_id)
    if not conn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_id}' not found.",
        )

    t0 = time.perf_counter()
    # Simulated ping latency between 15ms and 35ms
    time.sleep(0.02)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    now = datetime.now(timezone.utc)
    conn.last_heartbeat_at = now
    test_status = "success" if conn.status != "error" else "failed"
    handshake_msg = (
        "Simulated connector handshake successful; no external connection performed."
        if test_status == "success"
        else "Simulated connector handshake failed (connector status is error); no external connection performed."
    )

    # Audit Log
    operator = current_user.full_name or current_user.username
    audit_id = str(uuid.uuid4())
    action = f"CONNECTOR_TESTED:{connector_id}:{test_status}"
    target = f"Connector:{conn.name}"
    db.add(
        AuditLog(
            id=audit_id,
            operator=operator,
            role=current_user.role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(audit_id, operator, action, target, now.isoformat()),
        )
    )

    db.commit()

    return ConnectorTestResponse(
        connector_id=connector_id,
        status=test_status,
        latency_ms=latency_ms,
        handshake_status=handshake_msg,
        tested_at=now,
        details={
            "connector_type": conn.connector_type,
            "category": conn.category,
            "events_per_sec": conn.events_per_sec,
            "handshake_protocol": "simulated_local_check",
            "simulated": True,
        },
    )


@router.post(
    "/{connector_id}/ingest",
    response_model=ConnectorIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Simulate telemetry event ingestion through connector (Analyst or Admin)",
)
def ingest_connector_telemetry(
    connector_id: str,
    payload: Optional[ConnectorIngestRequest] = None,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Simulate incoming telemetry ingestion through this connector.
    Creates a verified SecurityEvent record, increments connector event counters,
    and records an audit log.
    """
    conn = db.get(IntegrationConnector, connector_id)
    if not conn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_id}' not found.",
        )

    now = datetime.now(timezone.utc)
    p = payload or ConnectorIngestRequest()
    event_id = f"evt-conn-{uuid.uuid4().hex[:8]}"

    event = SecurityEvent(
        id=event_id,
        timestamp=now,
        source_ip=p.source_ip or "198.51.100.45",
        source_location="Edge Sensor Ingest",
        destination_ip=p.destination_ip or "10.0.0.1",
        port=p.port or 443,
        protocol=p.protocol or "TCP",
        event_type=p.event_type or f"Stream Telemetry ({conn.name})",
        severity=p.severity or "medium",
        status=p.status or "flagged",
        mitre_tactic=p.mitre_tactic or "Defense Evasion",
        raw_payload=p.raw_payload or f'{{"connector_id": "{connector_id}", "source": "{conn.connector_type}"}}',
        created_at=now,
    )
    db.add(event)

    # Update connector stats
    conn.events_ingested_count += 1
    conn.last_event_at = now
    conn.last_heartbeat_at = now
    conn.updated_at = now

    # Audit Log
    operator = current_user.full_name or current_user.username
    audit_id = str(uuid.uuid4())
    action = f"CONNECTOR_TELEMETRY_INGESTED:{connector_id}:{event_id}"
    target = f"Connector:{conn.name}"
    db.add(
        AuditLog(
            id=audit_id,
            operator=operator,
            role=current_user.role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(audit_id, operator, action, target, now.isoformat()),
        )
    )

    db.commit()

    return ConnectorIngestResponse(
        connector_id=connector_id,
        event_id=event_id,
        events_ingested_count=conn.events_ingested_count,
        ingested_at=now,
        status="success",
    )

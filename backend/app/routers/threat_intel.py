"""
CyberShield AI — Threat Intelligence API Router.
Provides authenticated endpoints for curated threat intelligence indicators,
reputation lookups, and analyst management with audit logging.
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, ThreatIndicator, User
from app.schemas import (
    PaginatedThreatIndicatorsResponse,
    ThreatIndicatorCreateRequest,
    ThreatIndicatorResponse,
    ThreatIndicatorUpdateRequest,
    ThreatIntelligenceLookupResponse,
)
from app.services.auth import (
    require_analyst_or_admin,
    require_authenticated_user,
)
from app.services.detection import compute_audit_hash

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence"])

# Default curated synthetic indicators for initial seeding if table is empty
DEFAULT_SIMULATED_IOCS = [
    {
        "id": "IOC-001",
        "indicator_type": "ip",
        "value": "185.220.101.42",
        "threat_score": 94,
        "adversary": "APT29 / Cozy Bear Affiliate",
        "confidence": "Confirmed",
        "status": "blocked",
        "source": "Simulated Threat Intelligence Feed (Synthetic)",
        "tags": "Tor Exit, Brute Force, Known Scanner",
        "description": "Observed in multiple high-velocity authentication brute-force scans.",
    },
    {
        "id": "IOC-002",
        "indicator_type": "domain",
        "value": "telemetry-cdn-updates.top",
        "threat_score": 98,
        "adversary": "Volt Typhoon Secondary Infrastructure",
        "confidence": "Confirmed",
        "status": "blocked",
        "source": "Simulated Threat Intelligence Feed (Synthetic)",
        "tags": "C2 Domain, Fast Flux DNS, DGA",
        "description": "Defanged C2 rendezvous domain observed in simulated APT telemetry.",
    },
    {
        "id": "IOC-003",
        "indicator_type": "hash",
        "value": "7c4a8d09ca3762af61e59520943dc26494f8941b",
        "threat_score": 88,
        "adversary": "Cobalt Strike 4.9 Beacon Loader",
        "confidence": "High",
        "status": "blocked",
        "source": "Simulated Threat Intelligence Feed (Synthetic)",
        "tags": "SHA-1, Staged Payload, Reflective DLL",
        "description": "Known malicious staging loader hash for Cobalt Strike beacon.",
    },
    {
        "id": "IOC-004",
        "indicator_type": "cve",
        "value": "cve-2024-3400",
        "threat_score": 100,
        "adversary": "UTA0218 Threat Cluster",
        "confidence": "Confirmed",
        "status": "active",
        "source": "Simulated Threat Intelligence Feed (Synthetic)",
        "tags": "Palo Alto PAN-OS, Command Injection, CVSS 10.0",
        "description": "Critical command injection vulnerability in security appliances.",
    },
    {
        "id": "IOC-005",
        "indicator_type": "ip",
        "value": "91.240.118.172",
        "threat_score": 82,
        "adversary": "Mirai Variant Botnet",
        "confidence": "High",
        "status": "monitoring",
        "source": "Simulated Threat Intelligence Feed (Synthetic)",
        "tags": "Log4j Scanner, IoT Exploiter",
        "description": "Known internet-wide port reconnaissance and scanner probe source.",
    },
]


def ensure_default_indicators(db: Session):
    """Seed default simulated indicators if table is empty."""
    count = db.execute(select(func.count(ThreatIndicator.id))).scalar_one() or 0
    if count == 0:
        now = datetime.now(timezone.utc)
        for item in DEFAULT_SIMULATED_IOCS:
            ioc = ThreatIndicator(
                id=item["id"],
                indicator_type=item["indicator_type"],
                value=item["value"],
                threat_score=item["threat_score"],
                adversary=item["adversary"],
                confidence=item["confidence"],
                status=item["status"],
                source=item["source"],
                tags=item["tags"],
                description=item["description"],
                created_at=now,
                last_seen_at=now,
            )
            db.add(ioc)
        db.commit()


@router.get("/indicators", response_model=PaginatedThreatIndicatorsResponse)
def list_indicators(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(25, ge=1, le=200, description="Items per page"),
    indicator_type: Optional[str] = Query(None, max_length=32, description="Filter: ip, domain, hash, cve"),
    status: Optional[str] = Query(None, max_length=32, description="Filter: active, monitoring, blocked, retired"),
    search: Optional[str] = Query(None, max_length=128, description="Search indicator value, adversary, or tags"),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Return a paginated list of curated/simulated threat intelligence indicators.
    All data is clearly labelled as simulated synthetic feed records.
    """
    ensure_default_indicators(db)

    query = select(ThreatIndicator)

    if indicator_type:
        query = query.where(ThreatIndicator.indicator_type == indicator_type.lower().strip())

    if status:
        query = query.where(ThreatIndicator.status == status.lower().strip())

    if search:
        clean_search = f"%{search.strip().lower()}%"
        query = query.where(
            or_(
                ThreatIndicator.value.ilike(clean_search),
                ThreatIndicator.adversary.ilike(clean_search),
                ThreatIndicator.tags.ilike(clean_search),
            )
        )

    count_query = select(func.count()).select_from(query.subquery())
    total: int = db.execute(count_query).scalar_one() or 0

    query = (
        query.order_by(ThreatIndicator.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = list(db.execute(query).scalars().all())
    total_pages = max(1, -(-total // page_size))

    return PaginatedThreatIndicatorsResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        is_simulated=True,
    )


@router.get("/lookup", response_model=ThreatIntelligenceLookupResponse)
def lookup_indicator(
    query: str = Query(..., min_length=1, max_length=256, description="Indicator to inspect (IP, domain, hash, CVE)"),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Search curated threat intelligence indicators for an exact match.
    Normalizes defanged domains (e.g. telemetry-cdn-updates[.]top) and IP notations.
    Returns structured reputation evidence clearly marked as simulated data.
    """
    ensure_default_indicators(db)

    # Normalize query: strip whitespace, lowercase, defang brackets
    clean_query = query.strip().lower().replace("[.]", ".").replace(" ", "")

    # Query by value
    stmt = select(ThreatIndicator).where(ThreatIndicator.value == clean_query)
    match = db.execute(stmt).scalars().first()

    if match:
        summary = (
            f"Simulated Reputation for '{query}': Classified {match.status.upper()} "
            f"(Risk Score {match.threat_score}/100). "
            f"Adversary Cluster: {match.adversary or 'Unattributed'}. "
            f"Confidence: {match.confidence}. "
            f"Source: {match.source}."
        )
        return ThreatIntelligenceLookupResponse(
            query=query,
            found=True,
            indicator=match,
            reputation_summary=summary,
            is_simulated=True,
        )

    summary = (
        f"No matching malicious reputation records found in simulated threat intelligence "
        f"feed for '{query}'."
    )
    return ThreatIntelligenceLookupResponse(
        query=query,
        found=False,
        indicator=None,
        reputation_summary=summary,
        is_simulated=True,
    )


@router.post(
    "/indicators",
    response_model=ThreatIndicatorResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new curated threat intelligence indicator (Analyst or Admin only)",
)
def create_indicator(
    payload: ThreatIndicatorCreateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Provision a new curated threat intelligence indicator and log audit trail."""
    clean_val = payload.value.strip().lower().replace("[.]", ".").replace(" ", "")

    # Check for duplicate
    existing = db.execute(select(ThreatIndicator).where(ThreatIndicator.value == clean_val)).scalars().first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Indicator '{clean_val}' already exists with ID '{existing.id}'.",
        )

    now = datetime.now(timezone.utc)
    ioc_id = f"IOC-{uuid.uuid4().hex[:6].upper()}"

    indicator = ThreatIndicator(
        id=ioc_id,
        indicator_type=payload.indicator_type,
        value=clean_val,
        threat_score=payload.threat_score,
        adversary=payload.adversary,
        confidence=payload.confidence or "High",
        status=payload.status or "active",
        source=payload.source or "Simulated Threat Intelligence Feed",
        tags=payload.tags,
        description=payload.description,
        created_at=now,
        last_seen_at=now,
    )

    db.add(indicator)

    # Tamper-evident audit log
    audit_id = str(uuid.uuid4())
    action = f"IOC_CREATED:{ioc_id}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=current_user.full_name or current_user.username,
        role=current_user.role,
        action=action,
        target=clean_val,
        ip_address="127.0.0.1",
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id,
            current_user.full_name or current_user.username,
            action,
            clean_val,
            now.isoformat(),
        ),
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(indicator)

    return indicator


@router.patch(
    "/indicators/{indicator_id}/status",
    response_model=ThreatIndicatorResponse,
    summary="Update threat indicator status (Analyst or Admin only)",
)
def update_indicator_status(
    indicator_id: str,
    payload: ThreatIndicatorUpdateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Update status, threat score, or confidence of a threat indicator."""
    indicator = db.get(ThreatIndicator, indicator_id)
    if not indicator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Indicator '{indicator_id}' not found.",
        )

    now = datetime.now(timezone.utc)

    if payload.status:
        indicator.status = payload.status
    if payload.threat_score is not None:
        indicator.threat_score = payload.threat_score
    if payload.confidence:
        indicator.confidence = payload.confidence
    if payload.description is not None:
        indicator.description = payload.description

    indicator.last_seen_at = now

    audit_id = str(uuid.uuid4())
    action = f"IOC_STATUS_UPDATED:{indicator_id}:{indicator.status}"
    audit_entry = AuditLog(
        id=audit_id,
        operator=current_user.full_name or current_user.username,
        role=current_user.role,
        action=action,
        target=indicator.value,
        ip_address="127.0.0.1",
        status="SUCCESS",
        timestamp=now,
        verification_hash=compute_audit_hash(
            audit_id,
            current_user.full_name or current_user.username,
            action,
            indicator.value,
            now.isoformat(),
        ),
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(indicator)

    return indicator

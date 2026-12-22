"""
CyberShield AI — Rule-Based Security Analysis API Router

Provides three read-only analysis endpoints:
  POST /api/ai/analyze-incident/{id}  — Structured incident analysis report
  POST /api/ai/analyze-event/{id}     — Single event contextual analysis
  GET  /api/ai/investigation-playbook/{rule_code} — Investigation playbook

All endpoints require JWT authentication.
Analysis is deterministic and advisory only — no automated enforcement actions.
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas import (
    AIEventAnalysisResponse,
    AIIncidentAnalysisResponse,
    AIQuickQueryRequest,
    AIQuickQueryResponse,
    InvestigationPlaybookResponse,
)
from app.services.ai_analysis import AIAnalysisEngine
from app.services.auth import require_authenticated_user
from app.services.detection import compute_audit_hash

router = APIRouter(prefix="/api/ai", tags=["AI Analysis"])


@router.post(
    "/analyze-incident/{incident_id}",
    response_model=AIIncidentAnalysisResponse,
    summary="Generate rule-based analysis for an incident",
)
def analyze_incident(
    incident_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Generate a structured, evidence-based analysis report for the specified incident.

    The analysis is deterministic and uses only stored database records.
    No external AI provider is called. Recommendations are advisory only.
    """
    engine = AIAnalysisEngine(db)
    result = engine.analyze_incident(incident_id)

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    # Record audit log for analysis request
    _log_analysis_action(
        db,
        operator=current_user.full_name or current_user.username,
        role=current_user.role,
        action=f"AI_INCIDENT_ANALYSIS:{incident_id}",
        target=incident_id,
    )
    db.commit()

    return result


@router.post(
    "/analyze-event/{event_id}",
    response_model=AIEventAnalysisResponse,
    summary="Generate rule-based analysis for a security event",
)
def analyze_event(
    event_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Generate contextual analysis for a single security event.

    The analysis matches the event against detection rules and threat indicators,
    and identifies related incidents. All outputs cite real stored records.
    """
    engine = AIAnalysisEngine(db)
    result = engine.analyze_event(event_id)

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security event '{event_id}' not found.",
        )

    # Record audit log for analysis request
    _log_analysis_action(
        db,
        operator=current_user.full_name or current_user.username,
        role=current_user.role,
        action=f"AI_EVENT_ANALYSIS:{event_id}",
        target=event_id,
    )
    db.commit()

    return result


@router.get(
    "/investigation-playbook/{rule_code}",
    response_model=InvestigationPlaybookResponse,
    summary="Get investigation playbook for a detection rule",
)
def get_investigation_playbook(
    rule_code: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve a structured investigation playbook for the specified detection rule code.

    Playbooks include containment, investigation, eradication, and recovery steps.
    All recommendations are advisory and require analyst judgment before execution.
    """
    engine = AIAnalysisEngine(db)
    result = engine.get_playbook(rule_code)

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No investigation playbook found for rule code '{rule_code}'.",
        )

    # Record audit log for playbook access
    _log_analysis_action(
        db,
        operator=current_user.full_name or current_user.username,
        role=current_user.role,
        action=f"AI_PLAYBOOK_ACCESS:{rule_code}",
        target=rule_code,
    )
    db.commit()

    return result


@router.post(
    "/quick-query",
    response_model=AIQuickQueryResponse,
    summary="Answer a supported SOC question from stored database records",
)
def quick_query(
    payload: AIQuickQueryRequest,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Deterministic, database-backed Quick Copilot query endpoint.

    Answers supported SOC questions about incidents, security events,
    detection findings, and rule playbooks using stored records only.
    Unsupported questions return supported=False with no fabricated output.
    """
    engine = AIAnalysisEngine(db)
    result = engine.answer_quick_query(payload.query)

    _log_analysis_action(
        db,
        operator=current_user.full_name or current_user.username,
        role=current_user.role,
        action=f"AI_QUICK_QUERY:{result['intent']}",
        target=f"Query:{len(payload.query)}chars",
    )
    db.commit()

    return result


# ---------------------------------------------------------------------------
# Helper: audit logging for analysis requests
# ---------------------------------------------------------------------------
def _log_analysis_action(
    db: Session, operator: str, role: str, action: str, target: str
) -> None:
    """Record an audit log entry for an AI analysis request."""
    now = datetime.now(timezone.utc)
    audit_id = str(uuid.uuid4())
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

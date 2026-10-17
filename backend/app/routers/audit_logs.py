"""
Audit Logs API router.
Provides access to the immutable analyst action audit trail.
"""

from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import select, func

from app.database import get_db
from app.models import AuditLog, User
from app.schemas import AuditLogResponse, PaginatedEventsResponse
from app.services.auth import get_current_user, require_analyst_or_admin

# We'll reuse a generic paginated response; audit logs use a similar shape.
from typing import List
from pydantic import BaseModel


class PaginatedAuditResponse(BaseModel):
    """Paginated audit log response."""
    items: List[AuditLogResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


router = APIRouter(prefix="/api/audit-logs", tags=["Audit Logs"])


@router.get("", response_model=PaginatedAuditResponse)
def list_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    operator: Optional[str] = Query(None, max_length=128, description="Filter by operator name"),
    action: Optional[str] = Query(None, max_length=128, description="Filter by action keyword"),
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):

    """
    Return a paginated, chronologically ordered audit trail.

    Each record is tamper-evident via a SHA-256 verification hash stored
    at write time. Supports operator and action filtering.
    """
    query = select(AuditLog)

    if operator:
        query = query.where(AuditLog.operator.ilike(f"%{operator}%"))

    if action:
        query = query.where(AuditLog.action.ilike(f"%{action}%"))

    count_query = select(func.count()).select_from(query.subquery())
    total: int = db.execute(count_query).scalar_one()

    query = (
        query.order_by(AuditLog.timestamp.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = db.execute(query).scalars().all()
    total_pages = max(1, -(-total // page_size))

    return PaginatedAuditResponse(
        items=list(items),
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )

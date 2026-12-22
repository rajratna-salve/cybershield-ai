"""
Audit Logs API router.
Provides access to the immutable analyst action audit trail.
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas import AuditLogResponse
from app.services.auth import require_analyst_or_admin


class PaginatedAuditResponse(BaseModel):
    """Paginated audit log response."""
    items: List[AuditLogResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


router = APIRouter(prefix="/api/audit-logs", tags=["Audit Logs"])


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters to prevent wildcard injection."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("", response_model=PaginatedAuditResponse)
def list_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    operator: Optional[str] = Query(None, max_length=128, description="Filter by operator name"),
    action: Optional[str] = Query(None, max_length=128, description="Filter by action keyword"),
    target: Optional[str] = Query(None, max_length=128, description="Filter by target asset or subject"),
    search: Optional[str] = Query(
        None,
        max_length=128,
        description="Search across action, operator, and target fields",
    ),
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):

    """
    Return a paginated, chronologically ordered audit trail.

    Each record is tamper-evident via a SHA-256 verification hash stored
    at write time. Supports unified search across action, operator, and target
    as well as targeted operator, action, and target filters.
    """
    query = select(AuditLog)

    if operator and operator.strip():
        op_term = f"%{_escape_like(operator.strip())}%"
        query = query.where(AuditLog.operator.ilike(op_term, escape="\\"))

    if action and action.strip():
        act_term = f"%{_escape_like(action.strip())}%"
        query = query.where(AuditLog.action.ilike(act_term, escape="\\"))

    if target and target.strip():
        tgt_term = f"%{_escape_like(target.strip())}%"
        query = query.where(AuditLog.target.ilike(tgt_term, escape="\\"))

    if search and search.strip():
        search_term = f"%{_escape_like(search.strip())}%"
        query = query.where(
            or_(
                AuditLog.action.ilike(search_term, escape="\\"),
                AuditLog.operator.ilike(search_term, escape="\\"),
                AuditLog.target.ilike(search_term, escape="\\"),
            )
        )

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

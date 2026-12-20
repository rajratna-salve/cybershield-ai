"""
CyberShield AI — SOC Operational Metrics & Report Generation API Router

Provides:
  - Empirical SOC performance metrics (MTTD, MTTC, MTTR) computed from trustworthy timestamps.
  - Multi-format on-demand report generation (Executive Ops, Compliance Audit, MITRE, Post-Mortem).
  - Secure report download with safe Content-Disposition headers and format-specific media types.
  - Immutable audit logging for all report generation actions.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import GeneratedReport, Incident, User
from app.schemas import (
    GeneratedReportResponse,
    PaginatedReportsResponse,
    ReportGenerateRequest,
    SOCMetricsResponse,
)
from app.services.auth import (
    require_admin,
    require_analyst_or_admin,
    require_authenticated_user,
)
from app.services.metrics import MetricsEngine
from app.services.reporting import (
    REPORT_COMPLIANCE_AUDIT,
    REPORT_EXECUTIVE_OPS,
    REPORT_INCIDENT_POSTMORTEM,
    REPORT_MITRE_POSTURE,
    VALID_FORMATS,
    VALID_REPORT_TYPES,
    ReportGenerator,
    prune_expired_reports,
)

router = APIRouter(prefix="/api/reports", tags=["SOC Reports & Metrics"])


def _ensure_baseline_reports(db: Session, current_user: User) -> None:
    """Ensure initial baseline reports exist for first-time viewing."""
    count = db.execute(select(func.count(GeneratedReport.id))).scalar_one()
    if count > 0:
        return

    generator = ReportGenerator(db, current_user)
    # Generate baseline instances of each report type in HTML/JSON formats
    for r_type, r_fmt in [
        (REPORT_EXECUTIVE_OPS, "html"),
        (REPORT_COMPLIANCE_AUDIT, "html"),
        (REPORT_MITRE_POSTURE, "json"),
    ]:
        try:
            generator.generate(r_type, r_fmt)
        except Exception:
            db.rollback()

    # Generate post-mortem only if an incident exists
    has_inc = db.execute(select(func.count(Incident.id))).scalar_one() > 0
    if has_inc:
        try:
            generator.generate(REPORT_INCIDENT_POSTMORTEM, "html")
        except Exception:
            db.rollback()


@router.get(
    "/metrics",
    response_model=SOCMetricsResponse,
    summary="Get empirical SOC operational metrics (MTTD/MTTC/MTTR)",
)
def get_soc_metrics(
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve empirical SOC operational benchmarks derived from verified timestamps:
    MTTD (Mean Time to Detect), MTTC (Mean Time to Contain), MTTR (Mean Time to Resolve),
    severity breakdown, status counts, and top targeted assets.
    """
    engine = MetricsEngine(db)
    return engine.compute_soc_metrics()


@router.get(
    "",
    response_model=PaginatedReportsResponse,
    summary="List generated reports with pagination, type, and format filtering",
)
def list_reports(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(25, ge=1, le=100, description="Items per page"),
    report_type: Optional[str] = Query(None, description="Filter by report_type"),
    format: Optional[str] = Query(None, description="Filter by format: json, csv, html"),
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """List previously generated operational and compliance reports."""
    _ensure_baseline_reports(db, current_user)

    query = select(GeneratedReport)
    if report_type and report_type.strip().lower() != "all":
        rt = report_type.strip().lower()
        if rt not in VALID_REPORT_TYPES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid report_type '{report_type}'. Supported: {', '.join(sorted(VALID_REPORT_TYPES.keys()))}.",
            )
        query = query.where(GeneratedReport.report_type == rt)

    if format and format.strip().lower() != "all":
        fmt = format.strip().lower()
        if fmt not in VALID_FORMATS:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid format '{format}'. Supported: {', '.join(sorted(VALID_FORMATS))}.",
            )
        query = query.where(GeneratedReport.format == fmt)

    count_query = select(func.count()).select_from(query.subquery())
    total: int = db.execute(count_query).scalar_one()

    query = (
        query.order_by(GeneratedReport.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = db.execute(query).scalars().all()
    total_pages = max(1, -(-total // page_size))

    return PaginatedReportsResponse(
        items=list(items),
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.post(
    "/generate",
    response_model=GeneratedReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a new operational or compliance report",
)
def generate_report(
    payload: ReportGenerateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """
    Generate an on-demand SOC report from current database state.
    Supports executive operations, compliance audit evidence, MITRE ATT&CK posture,
    and incident post-mortems across JSON, CSV, and standalone HTML formats.
    Commits an immutable audit log entry upon generation.
    """
    generator = ReportGenerator(db, current_user)
    try:
        report = generator.generate(
            report_type=payload.report_type,
            fmt=payload.format,
            incident_id=payload.incident_id,
        )
        return report
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Report generation error: {str(exc)}",
        )


@router.get(
    "/{report_id}",
    response_model=GeneratedReportResponse,
    summary="Get metadata for a specific generated report",
)
def get_report_metadata(
    report_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """Retrieve metadata and summary for a single generated report."""
    report = db.get(GeneratedReport, report_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report '{report_id}' not found.",
        )
    return report


@router.get(
    "/{report_id}/download",
    summary="Download the raw content of a generated report",
)
def download_report(
    report_id: str,
    current_user: User = Depends(require_authenticated_user),
    db: Session = Depends(get_db),
):
    """
    Download the generated report file with safe Content-Disposition headers
    and format-specific media types.
    """
    report = db.get(GeneratedReport, report_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report '{report_id}' not found.",
        )

    # Determine media type and file extension
    ext_map = {
        "json": ("application/json", "json"),
        "csv": ("text/csv; charset=utf-8", "csv"),
        "html": ("text/html; charset=utf-8", "html"),
    }
    media_type, ext = ext_map.get(report.format.lower(), ("text/plain", "txt"))
    safe_filename = f"{report.id.lower()}_{report.report_type}.{ext}"

    return Response(
        content=report.content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete(
    "/retention",
    summary="Purge reports older than retention threshold (Admin only)",
)
def purge_reports_retention(
    retention_days: int = Query(90, ge=1, le=3650, description="Age in days to retain"),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Purge reports older than retention_days. Requires admin role and logs audit trail."""
    purged_count = prune_expired_reports(
        db, retention_days=retention_days, operator=current_user.full_name or current_user.username
    )
    return {
        "status": "success",
        "purged_count": purged_count,
        "retention_days": retention_days,
    }

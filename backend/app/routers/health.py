from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.config import settings
from app.database import get_db
from app.schemas import HealthResponse

router = APIRouter(prefix="/api", tags=["System Health"])


@router.get("/health", response_model=HealthResponse)
def get_system_health(db: Session = Depends(get_db)):
    """
    Check the health of the application and underlying database connection.
    Executes a heartbeat query against the configured database.
    """
    db_status = "healthy"
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        db_status = f"unhealthy: {str(exc)}"

    return HealthResponse(
        status="ok" if db_status == "healthy" else "degraded",
        app_name=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        database_status=db_status,
        timestamp=datetime.now(timezone.utc),
    )

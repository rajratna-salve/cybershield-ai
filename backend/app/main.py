"""
CyberShield AI — FastAPI Application Entry Point (Phase 02)

Starts the API server, configures CORS, registers all routers,
and initialises the SQLite database schema on first run.
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import engine, Base
from app.routers import (
    health,
    auth,
    events,
    detection_rules,
    incidents,
    audit_logs,
    users,
    threat_intel,
    ai_analysis,
    mitre,
    alerts,
    reports,
    connectors,
    search,
    settings as settings_router,
)


# ---------------------------------------------------------------------------
# Lifespan: runs once on startup and once on shutdown
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create all database tables if they don't already exist."""
    Base.metadata.create_all(bind=engine)
    yield
    # Teardown logic (if any) goes here


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------
_IS_PRODUCTION = settings.ENVIRONMENT.lower() == "production"

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "CyberShield AI backend — Security event ingestion, deterministic "
        "threat detection, incident management, and audit trail APIs."
    ),
    docs_url=None if _IS_PRODUCTION else "/docs",
    redoc_url=None if _IS_PRODUCTION else "/redoc",
    openapi_url=None if _IS_PRODUCTION else "/openapi.json",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# HTTP Security Response Headers
# ---------------------------------------------------------------------------
@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if settings.ENVIRONMENT.lower() == "production":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response

# ---------------------------------------------------------------------------
# CORS — allow the Vite dev server (port 5173) and production origins
# ---------------------------------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(events.router)
app.include_router(detection_rules.router)
app.include_router(incidents.router)
app.include_router(audit_logs.router)
app.include_router(users.router)
app.include_router(threat_intel.router)
app.include_router(ai_analysis.router)
app.include_router(mitre.router)
app.include_router(alerts.router)
app.include_router(reports.router)
app.include_router(connectors.router)
app.include_router(search.router)
app.include_router(settings_router.router)




# ---------------------------------------------------------------------------
# Security: Global unhandled exception handler (avoids leaking stack traces)
# ---------------------------------------------------------------------------
import logging
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse

logger = logging.getLogger("cybershield.api")

@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    if isinstance(exc, HTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None),
        )
    logger.error("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred. The incident has been logged."},
    )


# ---------------------------------------------------------------------------
# Root redirect
# ---------------------------------------------------------------------------
@app.get("/", tags=["Root"], include_in_schema=False)
def root():
    return {
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "docs": "/docs",
    }

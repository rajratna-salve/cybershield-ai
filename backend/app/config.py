from pathlib import Path
from typing import List
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent
DEFAULT_SQLITE_DB_PATH = BACKEND_DIR / "cybershield.db"
DEFAULT_DATABASE_URL = f"sqlite:///{DEFAULT_SQLITE_DB_PATH.as_posix()}"
ENV_FILES = (REPO_ROOT / ".env", BACKEND_DIR / ".env")


def resolve_database_url(database_url: str, base_dir: Path = BACKEND_DIR) -> str:
    """Resolve relative SQLite file URLs deterministically against base_dir.

    Preserves in-memory SQLite URLs, absolute SQLite paths, and non-SQLite URLs.
    """
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        return database_url

    remainder = database_url[len(prefix):]
    if "?" in remainder:
        path_part, query_part = remainder.split("?", 1)
        query_suffix = f"?{query_part}"
    else:
        path_part = remainder
        query_suffix = ""

    if not path_part or path_part == ":memory:":
        return database_url

    candidate = Path(path_part)
    if candidate.is_absolute():
        return database_url

    resolved = (base_dir / candidate).resolve()
    return f"{prefix}{resolved.as_posix()}{query_suffix}"


class Settings(BaseSettings):
    """Application configuration settings."""

    APP_NAME: str = "CyberShield AI API"
    APP_VERSION: str = "0.2.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # Database configuration (defaults to absolute backend/cybershield.db, swappable for PostgreSQL)
    DATABASE_URL: str = DEFAULT_DATABASE_URL

    # CORS origins permitted to communicate with backend
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
    ]

    # JWT Authentication configuration
    JWT_SECRET_KEY: str = "cybershield-insecure-dev-secret-key-change-in-prod-2026"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours

    model_config = SettingsConfigDict(
        env_file=ENV_FILES,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("DATABASE_URL", mode="after")
    @classmethod
    def normalize_database_url(cls, value: str) -> str:
        return resolve_database_url(value, BACKEND_DIR)

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        """Enforces that production deployments never run with default or low-entropy secrets."""
        if self.ENVIRONMENT.lower() == "production":
            if (
                self.JWT_SECRET_KEY == "cybershield-insecure-dev-secret-key-change-in-prod-2026"
                or len(self.JWT_SECRET_KEY) < 32
            ):
                raise ValueError(
                    "Insecure JWT_SECRET_KEY configured for production environment. "
                    "Production deployments must configure a distinct cryptographically random secret of at least 32 characters."
                )
        return self


settings = Settings()

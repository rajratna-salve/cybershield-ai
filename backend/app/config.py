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
    """Normalize SQLite relative paths and PostgreSQL URLs to psycopg 3 dialect.

    - Converts legacy `postgres://` and plain `postgresql://` URLs to `postgresql+psycopg://`.
    - Preserves `postgresql+psycopg://` URLs and other non-SQLite URLs.
    - Resolves relative SQLite file URLs deterministically against base_dir.
    - Preserves in-memory SQLite URLs and absolute SQLite paths.
    """
    if database_url.startswith("postgres://"):
        return "postgresql+psycopg://" + database_url[len("postgres://"):]
    if database_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + database_url[len("postgresql://"):]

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
    DB_POOL_SIZE: int = 5
    DB_MAX_OVERFLOW: int = 10
    DB_POOL_RECYCLE: int = 1800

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

    # Account provisioning & public registration security policy
    ALLOW_PUBLIC_REGISTRATION: bool = False
    FRONTEND_BASE_URL: str = "http://localhost:5173"
    INVITE_TOKEN_EXPIRE_HOURS: int = 72
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = 30

    # Authentication Rate Limiting (requests per sliding window)
    RATE_LIMIT_ENABLED: bool = True
    LOGIN_RATE_LIMIT_MAX: int = 10
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 60
    FORGOT_PASSWORD_RATE_LIMIT_MAX: int = 5
    FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS: int = 300

    # Gmail / SMTP Email Delivery Configuration (configure locally in untracked backend/.env)
    DEMO_EMAIL_MODE: bool = False
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = ""
    SMTP_USE_TLS: bool = True

    @property
    def is_demo_email_mode(self) -> bool:
        """Demo Email Mode is strictly forbidden in production environments."""
        return bool(self.DEMO_EMAIL_MODE and self.ENVIRONMENT.lower() != "production")

    @property
    def is_smtp_configured(self) -> bool:
        """Returns True only when required SMTP credentials and sender are configured."""
        return bool(
            self.SMTP_HOST.strip()
            and self.SMTP_USERNAME.strip()
            and self.SMTP_PASSWORD.strip()
            and (self.SMTP_FROM_EMAIL.strip() or self.SMTP_USERNAME.strip())
        )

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
        """Enforces strict security invariants when running in production."""
        if self.ENVIRONMENT.lower() == "production":
            if (
                self.JWT_SECRET_KEY == "cybershield-insecure-dev-secret-key-change-in-prod-2026"
                or len(self.JWT_SECRET_KEY) < 32
            ):
                raise ValueError(
                    "Insecure JWT_SECRET_KEY configured for production environment. "
                    "Production deployments must configure a distinct cryptographically random secret of at least 32 characters."
                )

            if self.DEMO_EMAIL_MODE:
                raise ValueError(
                    "DEMO_EMAIL_MODE cannot be enabled in production environment."
                )

            for origin in self.CORS_ORIGINS:
                cleaned = origin.strip()
                if not cleaned or "*" in cleaned:
                    raise ValueError(
                        "Unsafe wildcard or empty CORS_ORIGINS configured for production environment "
                        "with credentials enabled. Specify explicit HTTPS origin(s)."
                    )
        else:
            # Even outside production, wildcard origins with allow_credentials=True are unsafe
            if any("*" in origin for origin in self.CORS_ORIGINS):
                raise ValueError(
                    "Wildcard '*' is not allowed in CORS_ORIGINS when allow_credentials=True."
                )
        return self


settings = Settings()

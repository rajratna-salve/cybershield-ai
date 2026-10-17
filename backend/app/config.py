import os
from typing import List
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration settings."""

    APP_NAME: str = "CyberShield AI API"
    APP_VERSION: str = "0.2.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # Database configuration (defaults to local SQLite file, swappable for PostgreSQL)
    DATABASE_URL: str = "sqlite:///./cybershield.db"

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
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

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

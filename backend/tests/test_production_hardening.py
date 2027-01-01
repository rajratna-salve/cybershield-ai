"""
CyberShield AI — Phase 13 Step 1: Production Security Hardening Tests

Verifies:
1. Login and forgot-password sliding-window rate limiting (HTTP 429 + Retry-After).
2. HTTP security response headers (including HSTS in production).
3. OpenAPI /docs, /redoc, and /openapi.json disabled in production mode.
4. Wildcard CORS origins rejected when allow_credentials=True.
5. DEMO_EMAIL_MODE rejected at startup when ENVIRONMENT=production.
"""

import importlib

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, settings
from app.services.rate_limit import (
    forgot_password_rate_limiter,
    login_rate_limiter,
)

STRONG_PROD_SECRET = "a" * 48


@pytest.fixture(autouse=True)
def reset_rate_limiters():
    login_rate_limiter.reset()
    forgot_password_rate_limiter.reset()
    yield
    login_rate_limiter.reset()
    forgot_password_rate_limiter.reset()


class TestAuthRateLimiting:
    """Verify brute-force throttling on login and forgot-password endpoints."""

    def test_login_rate_limited_after_max_attempts(self, unauthenticated_client, monkeypatch):
        monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
        monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX", 3)
        monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_WINDOW_SECONDS", 60)

        for _ in range(3):
            resp = unauthenticated_client.post(
                "/api/auth/login",
                json={"username": "brute_target", "password": "wrong-password"},
            )
            assert resp.status_code == 401

        blocked = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "brute_target", "password": "wrong-password"},
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
        assert int(blocked.headers["Retry-After"]) >= 1

    def test_forgot_password_rate_limited_after_max_attempts(self, unauthenticated_client, monkeypatch):
        monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
        monkeypatch.setattr(settings, "FORGOT_PASSWORD_RATE_LIMIT_MAX", 2)
        monkeypatch.setattr(settings, "FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS", 300)
        monkeypatch.setattr(settings, "ENVIRONMENT", "development")
        monkeypatch.setattr(settings, "DEMO_EMAIL_MODE", True)

        for _ in range(2):
            resp = unauthenticated_client.post(
                "/api/auth/forgot-password",
                json={"email": "ratelimit@example.test"},
            )
            assert resp.status_code == 200

        blocked = unauthenticated_client.post(
            "/api/auth/forgot-password",
            json={"email": "ratelimit@example.test"},
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


class TestSecurityHeaders:
    """Verify baseline HTTP security response headers on API responses."""

    def test_security_headers_present_in_development(self, unauthenticated_client, monkeypatch):
        monkeypatch.setattr(settings, "ENVIRONMENT", "development")
        resp = unauthenticated_client.get("/api/health")
        assert resp.status_code == 200
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert "camera=()" in resp.headers["Permissions-Policy"]
        assert "Strict-Transport-Security" not in resp.headers

    def test_hsts_header_enabled_in_production(self, unauthenticated_client, monkeypatch):
        monkeypatch.setattr(settings, "ENVIRONMENT", "production")
        resp = unauthenticated_client.get("/api/health")
        assert resp.status_code == 200
        assert "max-age=31536000" in resp.headers["Strict-Transport-Security"]


class TestProductionConfigValidation:
    """Verify fail-closed environment validation for production deployments."""

    def test_production_rejects_demo_email_mode(self):
        with pytest.raises(ValueError, match="DEMO_EMAIL_MODE"):
            Settings(
                _env_file=None,
                ENVIRONMENT="production",
                JWT_SECRET_KEY=STRONG_PROD_SECRET,
                DEMO_EMAIL_MODE=True,
                CORS_ORIGINS=["https://cybershield.example.com"],
            )

    def test_wildcard_cors_rejected_in_production_and_development(self):
        with pytest.raises(ValueError, match="CORS_ORIGINS"):
            Settings(
                _env_file=None,
                ENVIRONMENT="production",
                JWT_SECRET_KEY=STRONG_PROD_SECRET,
                DEMO_EMAIL_MODE=False,
                CORS_ORIGINS=["*"],
            )

        with pytest.raises(ValueError, match="CORS_ORIGINS"):
            Settings(
                _env_file=None,
                ENVIRONMENT="development",
                CORS_ORIGINS=["https://*.example.com"],
            )

    def test_valid_production_settings_pass(self):
        cfg = Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET_KEY=STRONG_PROD_SECRET,
            DEMO_EMAIL_MODE=False,
            CORS_ORIGINS=["https://cybershield.example.com"],
        )
        assert cfg.is_demo_email_mode is False

    def test_docs_disabled_when_environment_is_production(self, monkeypatch):
        import app.main as main_module

        monkeypatch.setattr(settings, "ENVIRONMENT", "production")
        reloaded = importlib.reload(main_module)
        try:
            assert reloaded.app.docs_url is None
            assert reloaded.app.redoc_url is None
            assert reloaded.app.openapi_url is None
            client = TestClient(reloaded.app)
            assert client.get("/docs").status_code == 404
            assert client.get("/redoc").status_code == 404
            assert client.get("/openapi.json").status_code == 404
        finally:
            monkeypatch.setattr(settings, "ENVIRONMENT", "development")
            importlib.reload(main_module)

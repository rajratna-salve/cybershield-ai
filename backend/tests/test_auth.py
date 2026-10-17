"""
CyberShield AI — Phase 05A: Authentication & Security Tests

Tests:
1. Bcrypt password hashing integrity (salt randomness, verification, rejection).
2. User registration (happy path, uniqueness validation for username and email).
3. Credential login (username/email validation, JWT issuance, safe error messages).
4. Unauthenticated access denial (protected endpoint rejection with 401).
5. Public health endpoint accessibility without authentication.
6. Token signature validation and expired token handling.
7. Explicit logout and JTI blacklist revocation enforcement.
8. Audit trail logging for authentication outcomes without secret leakage.
"""

import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy import select

from app.config import settings
from app.models import AuditLog, RevokedToken, User
from app.services.auth import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


class TestPasswordHashing:
    """Test bcrypt hashing and verification behavior."""

    def test_hash_password_produces_bcrypt_hash(self):
        password = "CyberShield2026!Secure"
        hashed = hash_password(password)
        assert hashed.startswith("$2b$") or hashed.startswith("$2a$")
        assert hashed != password

    def test_same_password_generates_different_salts(self):
        password = "CyberShield2026!Secure"
        h1 = hash_password(password)
        h2 = hash_password(password)
        assert h1 != h2

    def test_verify_password_correct(self):
        password = "CyberShield2026!Secure"
        hashed = hash_password(password)
        assert verify_password(password, hashed) is True
        assert verify_password("WrongPassword123!", hashed) is False

    def test_verify_password_invalid_hash_handles_gracefully(self):
        assert verify_password("Secret", "invalid_hash_format") is False


class TestUserRegistration:
    """Test administrator / analyst account registration endpoint."""

    def test_successful_registration(self, unauthenticated_client, db_session):
        payload = {
            "username": "analyst_sarah",
            "email": "sarah@cybershield.local",
            "password": "SecurePassword2026!",
            "full_name": "Sarah Connor",
            "role": "SOC Analyst",
        }
        resp = unauthenticated_client.post("/api/auth/register", json=payload)
        assert resp.status_code == 201
        data = resp.json()
        assert data["username"] == "analyst_sarah"
        assert data["email"] == "sarah@cybershield.local"
        assert data["full_name"] == "Sarah Connor"
        assert data["role"] == "SOC Analyst"
        assert "password" not in data
        assert "hashed_password" not in data

        # Verify password in DB is hashed, not plaintext
        user = db_session.execute(
            select(User).where(User.username == "analyst_sarah")
        ).scalars().first()
        assert user is not None
        assert user.hashed_password != "SecurePassword2026!"
        assert verify_password("SecurePassword2026!", user.hashed_password) is True

        # Verify audit log created
        audit = db_session.execute(
            select(AuditLog).where(AuditLog.action == "USER_REGISTERED:analyst_sarah")
        ).scalars().first()
        assert audit is not None
        assert audit.operator == "analyst_sarah"
        assert len(audit.verification_hash) == 64

    def test_duplicate_username_rejected(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="existing_user",
            email="existing@cybershield.local",
            hashed_password=hash_password("Pass12345!"),
            full_name="Existing User",
            role="SOC Analyst",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        resp = unauthenticated_client.post(
            "/api/auth/register",
            json={
                "username": "existing_user",
                "email": "new_email@cybershield.local",
                "password": "NewPassword2026!",
            },
        )
        assert resp.status_code == 409
        assert "already taken" in resp.json()["detail"]

    def test_duplicate_email_rejected(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="user_one",
            email="duplicate@cybershield.local",
            hashed_password=hash_password("Pass12345!"),
            full_name="User One",
            role="SOC Analyst",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        resp = unauthenticated_client.post(
            "/api/auth/register",
            json={
                "username": "user_two",
                "email": "duplicate@cybershield.local",
                "password": "NewPassword2026!",
            },
        )
        assert resp.status_code == 409
        assert "already registered" in resp.json()["detail"]


class TestLoginAndJWT:
    """Test login authentication and token issuance."""

    def test_successful_login_with_username(self, unauthenticated_client, db_session):
        # Create test user
        user = User(
            id=str(uuid.uuid4()),
            username="john_doe",
            email="john@cybershield.local",
            hashed_password=hash_password("MySecretPass2026!"),
            full_name="John Doe",
            role="SOC Tier 2",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        resp = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "john_doe", "password": "MySecretPass2026!"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"
        assert data["expires_in"] > 0
        assert data["user"]["username"] == "john_doe"
        assert data["user"]["role"] == "SOC Tier 2"

        # Verify audit log created without leaking password
        audit = db_session.execute(
            select(AuditLog).where(AuditLog.action == "AUTH_LOGIN_SUCCESS:john_doe")
        ).scalars().first()
        assert audit is not None
        assert audit.operator == "john_doe"
        assert "MySecretPass2026!" not in audit.target
        assert "MySecretPass2026!" not in audit.action

    def test_successful_login_with_email(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="jane_doe",
            email="jane@cybershield.local",
            hashed_password=hash_password("JaneSecret2026!"),
            full_name="Jane Doe",
            role="Security Architect",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        resp = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "jane@cybershield.local", "password": "JaneSecret2026!"},
        )
        assert resp.status_code == 200
        assert resp.json()["user"]["username"] == "jane_doe"

    def test_failed_login_wrong_password_returns_safe_message(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="target_user",
            email="target@cybershield.local",
            hashed_password=hash_password("ValidPassword2026!"),
            full_name="Target User",
            role="Analyst",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        resp = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "target_user", "password": "WrongPassword!"},
        )
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid username or password."

        # Verify failed login is recorded in audit logs
        audit = db_session.execute(
            select(AuditLog).where(AuditLog.action == "AUTH_LOGIN_FAILED:target_user")
        ).scalars().first()
        assert audit is not None
        assert audit.status == "FLAGGED"

    def test_failed_login_unknown_user_returns_identical_safe_message(self, unauthenticated_client):
        resp = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "non_existent_user_999", "password": "AnyPassword123!"},
        )
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid username or password."


class TestProtectedEndpoints:
    """Test unauthenticated access denial and protected resource access."""

    def test_health_endpoint_is_public(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_unauthenticated_request_to_incidents_rejected_401(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/incidents")
        assert resp.status_code == 401
        assert "Authentication required" in resp.json()["detail"]

    def test_unauthenticated_request_to_events_rejected_401(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/events")
        assert resp.status_code == 401

    def test_unauthenticated_request_to_detection_rules_rejected_401(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/detection-rules")
        assert resp.status_code == 401

    def test_unauthenticated_request_to_audit_logs_rejected_401(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/audit-logs")
        assert resp.status_code == 401

    def test_unauthenticated_request_to_me_rejected_401(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/auth/me")
        assert resp.status_code == 401

    def test_authenticated_access_with_valid_bearer_token(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="authorized_analyst",
            email="auth@cybershield.local",
            hashed_password=hash_password("Pass12345!"),
            full_name="Authorized Analyst",
            role="Incident Commander",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        token, _, _ = create_access_token(user)
        headers = {"Authorization": f"Bearer {token}"}

        # Access /api/auth/me
        me_resp = unauthenticated_client.get("/api/auth/me", headers=headers)
        assert me_resp.status_code == 200
        assert me_resp.json()["username"] == "authorized_analyst"

        # Access protected incidents
        inc_resp = unauthenticated_client.get("/api/incidents", headers=headers)
        assert inc_resp.status_code == 200

    def test_invalid_bearer_token_rejected_401(self, unauthenticated_client):
        headers = {"Authorization": "Bearer not-a-valid-jwt-token"}
        resp = unauthenticated_client.get("/api/auth/me", headers=headers)
        assert resp.status_code == 401
        assert "Invalid authentication credentials" in resp.json()["detail"]

    def test_expired_token_rejected_401(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="expired_user",
            email="expired@cybershield.local",
            hashed_password=hash_password("Pass12345!"),
            full_name="Expired User",
            role="Analyst",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        # Generate already expired token (exp in past)
        past_time = datetime.now(timezone.utc) - timedelta(hours=2)
        payload = {
            "sub": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "jti": str(uuid.uuid4()),
            "iat": int((past_time - timedelta(minutes=5)).timestamp()),
            "exp": int(past_time.timestamp()),
        }
        expired_token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

        headers = {"Authorization": f"Bearer {expired_token}"}
        resp = unauthenticated_client.get("/api/auth/me", headers=headers)
        assert resp.status_code == 401
        assert "expired" in resp.json()["detail"].lower()


class TestLogoutAndRevocation:
    """Test session termination and blacklist revocation."""

    def test_logout_revokes_token_and_rejects_future_calls(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="session_user",
            email="session@cybershield.local",
            hashed_password=hash_password("Pass12345!"),
            full_name="Session User",
            role="SOC Lead",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        token, jti, _ = create_access_token(user)
        headers = {"Authorization": f"Bearer {token}"}

        # First request works
        res1 = unauthenticated_client.get("/api/auth/me", headers=headers)
        assert res1.status_code == 200

        # Logout
        logout_res = unauthenticated_client.post("/api/auth/logout", headers=headers)
        assert logout_res.status_code == 200
        assert logout_res.json()["status"] == "logged_out"

        # Verify JTI in RevokedToken table
        revoked = db_session.execute(
            select(RevokedToken).where(RevokedToken.jti == jti)
        ).scalars().first()
        assert revoked is not None

        # Verify subsequent request with same token is rejected with 401
        res2 = unauthenticated_client.get("/api/auth/me", headers=headers)
        assert res2.status_code == 401
        assert "terminated" in res2.json()["detail"].lower()

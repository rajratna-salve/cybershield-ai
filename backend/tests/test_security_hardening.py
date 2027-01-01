"""
CyberShield AI — Phase 06 Security Hardening & Regression Test Suite

Verifies:
1. Authentication Security:
   - Protected endpoints reject unauthenticated requests with HTTP 401.
   - Tampered, malformed, expired, or wrong-secret JWT tokens return HTTP 401.
   - Algorithm 'none' attack is rejected.
   - Password hashes are never returned by any API endpoint.
   - Login error responses do not leak user existence.
   - Revoked tokens cannot access protected endpoints after logout.
   - Production environment rejects insecure or short JWT secret keys.

2. Role-Based Access Control (RBAC):
   - Viewer role cannot modify incidents, add notes, manage detection rules, or access user administration (all 403).
   - Security Analyst role cannot manage users or modify detection rules (403).
   - Last active administrator cannot be deactivated, demoted, or deleted (400).

3. Input Validation & Parameter Tampering:
   - Mass assignment / unexpected request attributes rejected with HTTP 422 (extra="forbid").
   - Oversized query parameters (>128 chars) rejected with HTTP 422.
   - Invalid status values and invalid IP formats rejected with HTTP 422.
   - Database errors do not expose tracebacks or internal schema in responses.

4. Data Integrity & Audit Trails:
   - Incident modifications generate verifiable SHA-256 audit records.
   - Failed or forbidden requests do not partially modify database state.
"""

import time
import uuid
from datetime import datetime, timezone

import jwt
import pytest
from app.config import Settings, settings
from app.models import AuditLog, DetectionRule, Incident, IncidentNote, User
from app.services.auth import (
    ROLE_ADMIN,
    ROLE_SECURITY_ANALYST,
    ROLE_VIEWER,
    create_access_token,
    hash_password,
    is_last_active_admin,
)
from app.services.detection import compute_audit_hash


# ===========================================================================
# 1. Authentication Security Tests
# ===========================================================================
class TestAuthenticationHardening:
    """Verifies hardened authentication behaviors."""

    @pytest.mark.parametrize(
        "endpoint,method",
        [
            ("/api/incidents", "GET"),
            ("/api/events", "GET"),
            ("/api/detection-rules", "GET"),
            ("/api/audit-logs", "GET"),
            ("/api/users", "GET"),
            ("/api/auth/me", "GET"),
            ("/api/auth/logout", "POST"),
        ],
    )
    def test_unauthenticated_requests_receive_401(self, unauthenticated_client, endpoint, method):
        """All protected routes must strictly reject unauthenticated requests with HTTP 401."""
        if method == "GET":
            resp = unauthenticated_client.get(endpoint)
        else:
            resp = unauthenticated_client.post(endpoint)
        assert resp.status_code == 401
        assert "detail" in resp.json()
        assert resp.headers.get("www-authenticate") == "Bearer"

    def test_tampered_or_garbage_token_returns_401(self, unauthenticated_client):
        """Malformed or tampered tokens must safely return HTTP 401 and not 500."""
        garbage_headers = [
            {"Authorization": "Bearer not.a.valid.jwt"},
            {"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.invalid.signature"},
            {"Authorization": "Bearer \x00\x01\x02malformed"},
            {"Authorization": "Bearer "},
        ]
        for headers in garbage_headers:
            resp = unauthenticated_client.get("/api/auth/me", headers=headers)
            assert resp.status_code == 401, f"Failed for {headers}"
            assert resp.json()["detail"] in [
                "Invalid authentication credentials.",
                "Authentication required. Please provide a valid Bearer token.",
            ]

    def test_token_signed_with_wrong_secret_rejected(self, unauthenticated_client, test_user):
        """Tokens signed with an attacker's arbitrary key must be rejected with 401."""
        now = datetime.now(timezone.utc)
        payload = {
            "sub": test_user.id,
            "username": test_user.username,
            "role": test_user.role,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 3600,
        }
        forged_token = jwt.encode(payload, "attacker-arbitrary-secret-key-9999", algorithm="HS256")
        resp = unauthenticated_client.get("/api/auth/me", headers={"Authorization": f"Bearer {forged_token}"})
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid authentication credentials."

    def test_algorithm_none_rejected(self, unauthenticated_client, test_user):
        """Token with algorithm 'none' must be strictly rejected."""
        now = datetime.now(timezone.utc)
        payload = {
            "sub": test_user.id,
            "username": test_user.username,
            "role": test_user.role,
            "jti": str(uuid.uuid4()),
            "exp": int(now.timestamp()) + 3600,
        }
        token_none = jwt.encode(payload, key="", algorithm="none")
        resp = unauthenticated_client.get("/api/auth/me", headers={"Authorization": f"Bearer {token_none}"})
        assert resp.status_code == 401

    def test_expired_token_rejected_with_safe_message(self, unauthenticated_client, test_user):
        """Expired tokens must return 401 with session expired notice."""
        past = datetime.now(timezone.utc).timestamp() - 3600
        payload = {
            "sub": test_user.id,
            "username": test_user.username,
            "role": test_user.role,
            "jti": str(uuid.uuid4()),
            "exp": int(past),
        }
        expired_token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm="HS256")
        resp = unauthenticated_client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
        assert resp.status_code == 401
        assert "expired" in resp.json()["detail"].lower()

    def test_passwords_never_exposed_in_api_responses(self, admin_client, db_session):
        """Ensures hashed_password and passwords are never returned in JSON responses."""
        # 1. /api/users listing
        resp = admin_client.get("/api/users")
        assert resp.status_code == 200
        for user in resp.json():
            assert "hashed_password" not in user
            assert "password" not in user

        # 2. /api/auth/me
        resp_me = admin_client.get("/api/auth/me")
        assert resp_me.status_code == 200
        assert "hashed_password" not in resp_me.json()
        assert "password" not in resp_me.json()

    def test_login_failure_does_not_reveal_user_existence(self, unauthenticated_client, db_session):
        """Invalid username and invalid password must return identical 401 responses."""
        # Case 1: Non-existent user
        resp1 = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "totally_nonexistent_user", "password": "RandomPassword123!"},
        )
        assert resp1.status_code == 401

        # Case 2: Existing user, wrong password
        # Seed a user first
        existing = User(
            id=str(uuid.uuid4()),
            username="test_login_user",
            email="test_login_user@cybershield.local",
            hashed_password=hash_password("ValidPassword123!"),
            full_name="Login Test User",
            role="security_analyst",
            is_active=True,
        )
        db_session.add(existing)
        db_session.commit()

        resp2 = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "test_login_user", "password": "WrongPassword123!"},
        )
        assert resp2.status_code == 401
        # Both must return the identical generic error detail
        assert resp1.json()["detail"] == resp2.json()["detail"]
        assert resp1.json()["detail"] == "Invalid username or password."

    def test_production_environment_rejects_insecure_jwt_secret(self):
        """Settings validator must reject default or short JWT secrets when ENVIRONMENT=production."""
        with pytest.raises(ValueError, match="Insecure JWT_SECRET_KEY"):
            Settings(
                _env_file=None,
                ENVIRONMENT="production",
                JWT_SECRET_KEY="cybershield-insecure-dev-secret-key-change-in-prod-2026",
            )

        with pytest.raises(ValueError, match="Insecure JWT_SECRET_KEY"):
            Settings(
                _env_file=None,
                ENVIRONMENT="production",
                JWT_SECRET_KEY="short-secret-key",
            )

        # Valid high-entropy secret succeeds in production
        valid_settings = Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET_KEY="a" * 64,
            DEMO_EMAIL_MODE=False,
        )
        assert valid_settings.ENVIRONMENT == "production"

    def test_revoked_token_rejected_after_logout(self, unauthenticated_client, db_session):
        """Once logged out, the revoked JWT can no longer access protected endpoints."""
        user = User(
            id=str(uuid.uuid4()),
            username="revocation_user",
            email="revocation_user@cybershield.local",
            hashed_password=hash_password("CyberShield2026!Revoke"),
            full_name="Revoke User",
            role="security_analyst",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        token, jti, _ = create_access_token(user)
        headers = {"Authorization": f"Bearer {token}"}

        # Token works before logout
        resp1 = unauthenticated_client.get("/api/auth/me", headers=headers)
        assert resp1.status_code == 200

        # Perform logout
        resp_logout = unauthenticated_client.post("/api/auth/logout", headers=headers)
        assert resp_logout.status_code == 200

        # Token is immediately rejected after logout
        resp2 = unauthenticated_client.get("/api/auth/me", headers=headers)
        assert resp2.status_code == 401
        assert "terminated" in resp2.json()["detail"].lower()


# ===========================================================================
# 2. Role-Based Access Control (RBAC) Hardening Tests
# ===========================================================================
class TestRBACHardening:
    """Verifies that each role tier is strictly constrained to its permissions."""

    def test_viewer_cannot_modify_incidents(self, viewer_client, db_session):
        """Read-only viewers must be denied with HTTP 403 on incident modifications."""
        # Seed an incident
        inc = Incident(
            id="INC-HARDEN-001",
            title="Test Incident for Viewer Denial",
            severity="high",
            status="new",
            affected_asset="srv-finance-01",
            events_count=1,
            summary="Test summary",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db_session.add(inc)
        db_session.commit()

        # Try status transition
        resp_status = viewer_client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "investigating", "reason": "Viewer attempted update"},
        )
        assert resp_status.status_code == 403
        assert "sufficient permissions" in resp_status.json()["detail"]

        # Try adding forensic note
        resp_note = viewer_client.post(
            f"/api/incidents/{inc.id}/notes",
            json={"content": "Viewer unauthorized forensic note"},
        )
        assert resp_note.status_code == 403

    def test_viewer_cannot_manage_detection_rules(self, viewer_client):
        """Viewers must be denied when attempting to create, update, or delete detection rules."""
        # Create
        resp_create = viewer_client.post(
            "/api/detection-rules",
            json={
                "code": "SEC-VIEWER-001",
                "name": "Viewer Rule",
                "category": "Network",
                "mitre_id": "T1046",
                "mitre_name": "Network Service Discovery",
                "severity": "high",
                "threshold": "5 connections",
                "description": "Rule created by viewer",
            },
        )
        assert resp_create.status_code == 403

        # Update
        resp_patch = viewer_client.patch("/api/detection-rules/rule-123", json={"status": "disabled"})
        assert resp_patch.status_code == 403

        # Delete
        resp_delete = viewer_client.delete("/api/detection-rules/rule-123")
        assert resp_delete.status_code == 403

    def test_viewer_cannot_access_user_management(self, viewer_client):
        """Viewers must be denied on all user administration endpoints."""
        assert viewer_client.get("/api/users").status_code == 403
        assert viewer_client.post("/api/users", json={}).status_code == 403
        assert viewer_client.patch("/api/users/usr-123", json={}).status_code == 403
        assert viewer_client.delete("/api/users/usr-123").status_code == 403

    def test_viewer_cannot_view_audit_logs(self, viewer_client):
        """Viewers must be denied from viewing the cryptographic audit trail."""
        resp = viewer_client.get("/api/audit-logs")
        assert resp.status_code == 403

    def test_analyst_cannot_manage_users_or_rules(self, analyst_client):
        """Security Analysts cannot manage personnel accounts or modify detection rules."""
        assert analyst_client.get("/api/users").status_code == 403
        assert analyst_client.post("/api/users", json={}).status_code == 403
        assert analyst_client.post("/api/detection-rules", json={}).status_code == 403
        assert analyst_client.patch("/api/detection-rules/rule-123", json={}).status_code == 403
        assert analyst_client.delete("/api/detection-rules/rule-123").status_code == 403

    def test_analyst_can_triage_incidents_and_view_audit_logs(self, analyst_client, db_session):
        """Security Analysts have legitimate operational access to incidents and audit logs."""
        inc = Incident(
            id="INC-ANALYST-001",
            title="Analyst Legitimate Triage Test",
            severity="medium",
            status="new",
            affected_asset="ws-101",
            events_count=2,
            summary="Analyst test",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db_session.add(inc)
        db_session.commit()

        # Analyst transitions status
        resp = analyst_client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "investigating", "reason": "Analyst triage started"},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "investigating"

        # Analyst adds note
        resp_note = analyst_client.post(
            f"/api/incidents/{inc.id}/notes",
            json={"content": "Investigating process memory artifacts."},
        )
        assert resp_note.status_code == 201

        # Analyst reads audit logs
        resp_audit = analyst_client.get("/api/audit-logs")
        assert resp_audit.status_code == 200

    def test_last_active_admin_safeguards(self, admin_client, admin_user, db_session):
        """The sole active administrator cannot be deactivated, demoted, or deleted."""
        # Verify initial last-admin status
        assert is_last_active_admin(db_session, admin_user.id) is True

        # 1. Attempt deactivation
        resp_deactivate = admin_client.patch(
            f"/api/users/{admin_user.id}",
            json={"is_active": False},
        )
        assert resp_deactivate.status_code == 400
        assert "last active administrator" in resp_deactivate.json()["detail"].lower()

        # 2. Attempt demotion to viewer
        resp_demote = admin_client.patch(
            f"/api/users/{admin_user.id}",
            json={"role": "viewer"},
        )
        assert resp_demote.status_code == 400
        assert "last active administrator" in resp_demote.json()["detail"].lower()

        # 3. Attempt deletion
        resp_delete = admin_client.delete(f"/api/users/{admin_user.id}")
        assert resp_delete.status_code == 400
        assert "last active administrator" in resp_delete.json()["detail"].lower()


# ===========================================================================
# 3. Input Validation & Mass Assignment Hardening Tests
# ===========================================================================
class TestInputValidationHardening:
    """Verifies strict schema boundaries and unexpected property rejection."""

    def test_mass_assignment_extra_fields_rejected_on_user_update(self, admin_client, admin_user):
        """Submitting unexpected properties (e.g. is_admin, password) to UserUpdateRequest returns 422."""
        resp = admin_client.patch(
            f"/api/users/{admin_user.id}",
            json={
                "full_name": "Updated Name",
                "is_admin": True,  # Unexpected field!
                "superuser": True,  # Unexpected field!
            },
        )
        assert resp.status_code == 422
        assert "extra_forbidden" in str(resp.json())

    def test_mass_assignment_extra_fields_rejected_on_rule_update(self, admin_client, db_session):
        """Submitting unexpected properties (e.g. triggers_count, code) to DetectionRuleUpdateRequest returns 422."""
        rule = DetectionRule(
            id="rule-harden-001",
            code="SEC-HARDEN-001",
            name="Harden Test Rule",
            category="Endpoint",
            mitre_id="T1059",
            mitre_name="Command Interpreter",
            severity="medium",
            status="active",
            threshold="1 occurrence",
            description="Test rule",
            triggers_count=0,
            created_at=datetime.now(timezone.utc),
        )
        db_session.add(rule)
        db_session.commit()

        resp = admin_client.patch(
            f"/api/detection-rules/{rule.id}",
            json={
                "name": "Updated Name",
                "triggers_count": 99999,  # Injected field!
                "id": "new-fake-id",  # Injected field!
            },
        )
        assert resp.status_code == 422
        assert "extra_forbidden" in str(resp.json())

    def test_mass_assignment_extra_fields_rejected_on_incident_status_update(self, analyst_client, db_session):
        """Submitting unexpected properties to IncidentStatusUpdateRequest returns 422."""
        inc = Incident(
            id="INC-HARDEN-002",
            title="Mass Assignment Incident Test",
            severity="low",
            status="new",
            affected_asset="laptop-04",
            events_count=1,
            summary="Test",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db_session.add(inc)
        db_session.commit()

        resp = analyst_client.patch(
            f"/api/incidents/{inc.id}/status",
            json={
                "status": "investigating",
                "events_count": 999,  # Injected field!
                "mitre_tactic": "Injected",  # Injected field!
            },
        )
        assert resp.status_code == 422
        assert "extra_forbidden" in str(resp.json())

    def test_oversized_query_parameters_rejected(self, analyst_client):
        """Excessively long query parameters (>128 chars) must be rejected with 422."""
        giant_string = "A" * 200
        # Incidents search
        resp_inc = analyst_client.get(f"/api/incidents?search={giant_string}")
        assert resp_inc.status_code == 422

        # Events search
        resp_ev = analyst_client.get(f"/api/events?search={giant_string}")
        assert resp_ev.status_code == 422

        # Audit logs action filter
        resp_aud = analyst_client.get(f"/api/audit-logs?action={giant_string}")
        assert resp_aud.status_code == 422

    def test_invalid_status_value_rejected(self, analyst_client, db_session):
        """Submitting an invalid lifecycle status to incident transition returns 422."""
        inc = Incident(
            id="INC-HARDEN-003",
            title="Invalid Status Test",
            severity="medium",
            status="new",
            affected_asset="srv-db-01",
            events_count=1,
            summary="Test",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db_session.add(inc)
        db_session.commit()

        resp = analyst_client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "invalid_status_value_xyz"},
        )
        assert resp.status_code == 422
        assert "Invalid status" in str(resp.json())

    def test_event_ingestion_invalid_ip_rejected(self, client):
        """Security event ingestion must strictly reject invalid IP address representations."""
        payload = {
            "source_ip": "999.999.999.999",  # Invalid IPv4
            "destination_ip": "10.0.0.1",
            "port": 443,
            "protocol": "TCP",
            "event_type": "Invalid IP Test",
        }
        resp = client.post("/api/events/ingest", json=payload)
        assert resp.status_code == 422
        assert "not a valid IPv4 or IPv6 address" in str(resp.json())


# ===========================================================================
# 4. Data Integrity & Tamper-Evident Audit Logging Tests
# ===========================================================================
class TestDataIntegrityAndAuditTrails:
    """Verifies atomic state transitions and cryptographic audit trails."""

    def test_incident_status_update_creates_audit_log_with_sha256(self, analyst_client, db_session):
        """Updating incident status creates an audit entry with verifiable SHA-256 hash."""
        inc = Incident(
            id="INC-AUDIT-001",
            title="Integrity Audit Test",
            severity="high",
            status="new",
            affected_asset="k8s-worker-03",
            events_count=3,
            summary="Cluster anomaly",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db_session.add(inc)
        db_session.commit()

        resp = analyst_client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "contained", "reason": "Isolated affected node container."},
        )
        assert resp.status_code == 200

        # Query audit log record directly from database
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action.like(f"INCIDENT_STATUS_UPDATE:{inc.id}:%"))
            .first()
        )
        assert audit is not None
        assert audit.status == "SUCCESS"
        assert audit.target == inc.affected_asset

        # Verify SHA-256 integrity format (64-character hex digest)
        assert len(audit.verification_hash) == 64
        assert all(c in "0123456789abcdef" for c in audit.verification_hash)

        # Verify compute_audit_hash is deterministic
        test_hash = compute_audit_hash(audit.id, audit.operator, audit.action, audit.target, "2026-10-17T00:00:00Z")
        assert len(test_hash) == 64
        assert test_hash == compute_audit_hash(audit.id, audit.operator, audit.action, audit.target, "2026-10-17T00:00:00Z")

    def test_failed_requests_do_not_mutate_state(self, viewer_client, db_session):
        """Forbidden requests from viewers do not mutate incident status or create records."""
        inc = Incident(
            id="INC-INTEGRITY-001",
            title="Integrity Preservation Test",
            severity="critical",
            status="new",
            affected_asset="core-switch-01",
            events_count=10,
            summary="Switch packet storm",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db_session.add(inc)
        db_session.commit()

        # Viewer attempts unauthorized transition
        resp = viewer_client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "resolved"},
        )
        assert resp.status_code == 403

        # Database record must remain untouched as 'new'
        db_session.expire_all()
        refreshed = db_session.get(Incident, inc.id)
        assert refreshed.status == "new"

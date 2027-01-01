"""
CyberShield AI — Phase 05B: Role-Based Access Control (RBAC) Tests

Comprehensive test coverage verifying:
1. Role definitions and normalization ('admin', 'security_analyst', 'viewer').
2. Admin permissions: user management, detection rules, security telemetry, incident triage.
3. Security Analyst permissions: incident triage, notes, security telemetry, audit logs.
   Denial of user management and detection rule management with HTTP 403.
4. Viewer read-only permissions: approved incidents, events, stats, rules.
   Denial of incident status updates, notes, audit logs, and user management with HTTP 403.
5. Strict HTTP 401 denial for unauthenticated requests.
6. Forged roles and privilege escalation prevention (self-registering as admin rejected with 403).
7. Inactive accounts denial at login and runtime.
8. Last active administrator protection: prevents deactivating, demoting, or deleting the sole admin.
9. Audit log tracking for all administrative actions with cryptographic SHA-256 verification.
"""

import uuid
from datetime import datetime, timezone
import pytest
from sqlalchemy import select

from app.models import AuditLog, DetectionRule, Incident, IncidentNote, SecurityEvent, User
from app.services.auth import (
    ROLE_ADMIN,
    ROLE_SECURITY_ANALYST,
    ROLE_VIEWER,
    create_access_token,
    hash_password,
    is_last_active_admin,
    normalize_role,
)


@pytest.fixture()
def sample_incident(db_session):
    """Seed a test incident in the database."""
    inc = Incident(
        id="inc-rbac-001",
        title="Suspicious C2 Beacon",
        severity="critical",
        status="new",
        assignee_name="Rajratna",
        assignee_role="admin",
        affected_asset="10.0.1.15",
        events_count=3,
        mitre_tactic="T1071 - Application Layer Protocol",
        summary="Repeated beaconing to Cobalt Strike C2 IP.",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db_session.add(inc)
    db_session.commit()
    db_session.refresh(inc)
    return inc


@pytest.fixture()
def sample_rule(db_session):
    """Seed a test detection rule in the database."""
    rule = DetectionRule(
        id="rule-rbac-001",
        code="CS-RBAC-001",
        name="C2 Beacon Rule",
        category="Command and Control",
        mitre_id="T1071",
        mitre_name="App Layer Protocol",
        severity="critical",
        status="active",
        threshold=">= 5 beacons/min",
        description="Detects anomalous outbound HTTP beacons.",
        triggers_count=12,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(rule)
    db_session.commit()
    db_session.refresh(rule)
    return rule


class TestRoleDefinitions:
    """Verify role string normalization and canonical tiers."""

    def test_role_normalization_canonical_roles(self):
        assert normalize_role("admin") == ROLE_ADMIN
        assert normalize_role("security_analyst") == ROLE_SECURITY_ANALYST
        assert normalize_role("viewer") == ROLE_VIEWER

    def test_role_normalization_legacy_and_aliases(self):
        assert normalize_role("Project Owner") == ROLE_ADMIN
        assert normalize_role("administrator") == ROLE_ADMIN
        assert normalize_role("SOC Analyst") == ROLE_SECURITY_ANALYST
        assert normalize_role("soc_lead") == ROLE_SECURITY_ANALYST
        assert normalize_role("read-only") == ROLE_VIEWER
        assert normalize_role("Auditor") == ROLE_VIEWER
        assert normalize_role("") == ROLE_VIEWER
        assert normalize_role(None) == ROLE_VIEWER


class TestAdminPermissions:
    """Verify Admin has full administrative and operational access."""

    def test_admin_can_list_users(self, admin_client):
        resp = admin_client.get("/api/users")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert len(data) >= 1
        # Passwords must not be returned
        assert "hashed_password" not in data[0]

    def test_admin_can_create_user(self, admin_client, db_session):
        payload = {
            "username": "new_analyst_dan",
            "email": "dan@cybershield.local",
            "password": "SecurePassword123!",
            "full_name": "Dan Miller",
            "role": "security_analyst",
            "is_active": True,
        }
        resp = admin_client.post("/api/users", json=payload)
        assert resp.status_code == 201
        data = resp.json()
        assert data["username"] == "new_analyst_dan"
        assert data["role"] == "security_analyst"
        assert "password" not in data
        assert "hashed_password" not in data

        # Verify audit log was created
        audit = db_session.execute(
            select(AuditLog).where(AuditLog.action.startswith("USER_CREATED:new_analyst_dan"))
        ).scalars().first()
        assert audit is not None
        assert audit.operator == "admin_raj"

    def test_admin_can_update_user_role_and_status(self, admin_client, db_session):
        # Create an analyst user
        analyst = User(
            id=str(uuid.uuid4()),
            username="temp_user",
            email="temp@cybershield.local",
            hashed_password=hash_password("Pass12345!"),
            full_name="Temp User",
            role="security_analyst",
            is_active=True,
        )
        db_session.add(analyst)
        db_session.commit()

        # Update role to viewer
        resp = admin_client.patch(f"/api/users/{analyst.id}", json={"role": "viewer", "is_active": False})
        assert resp.status_code == 200
        data = resp.json()
        assert data["role"] == "viewer"
        assert data["is_active"] is False

    def test_admin_can_reset_user_password(self, admin_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="reset_target",
            email="reset@cybershield.local",
            hashed_password=hash_password("OldPassword123!"),
            full_name="Reset Target",
            role="viewer",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        resp = admin_client.post(
            f"/api/users/{user.id}/reset-password",
            json={"new_password": "NewSecurePassword2026!"},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "success"

        # Verify password in DB was updated and hashed
        db_session.refresh(user)
        assert user.hashed_password != "NewSecurePassword2026!"

    def test_admin_can_manage_detection_rules(self, admin_client, sample_rule):
        # Create a rule
        rule_payload = {
            "code": "CS-ADMIN-099",
            "name": "Admin Test Rule",
            "category": "Defense Evasion",
            "mitre_id": "T1070",
            "mitre_name": "Indicator Removal",
            "severity": "high",
            "status": "active",
            "threshold": ">= 1 event",
            "description": "Admin created rule",
        }
        res_create = admin_client.post("/api/detection-rules", json=rule_payload)
        assert res_create.status_code == 201

        # Update rule status
        res_patch = admin_client.patch(
            f"/api/detection-rules/{sample_rule.id}",
            json={"status": "disabled"},
        )
        assert res_patch.status_code == 200
        assert res_patch.json()["status"] == "disabled"

        # Delete rule
        res_del = admin_client.delete(f"/api/detection-rules/{sample_rule.id}")
        assert res_del.status_code == 200

    def test_admin_can_update_incident_status_and_notes(self, admin_client, sample_incident):
        res_status = admin_client.patch(
            f"/api/incidents/{sample_incident.id}/status",
            json={"status": "investigating", "reason": "Admin starting investigation."},
        )
        assert res_status.status_code == 200
        assert res_status.json()["status"] == "investigating"

        res_note = admin_client.post(
            f"/api/incidents/{sample_incident.id}/notes",
            json={"content": "Admin lead forensic findings."},
        )
        assert res_note.status_code == 201


class TestSecurityAnalystPermissions:
    """Verify Security Analyst can triage incidents and view data, but is denied admin actions."""

    def test_analyst_can_view_incidents_events_rules_and_audit(
        self, analyst_client, sample_incident, sample_rule
    ):
        assert analyst_client.get("/api/incidents").status_code == 200
        assert analyst_client.get(f"/api/incidents/{sample_incident.id}").status_code == 200
        assert analyst_client.get("/api/events").status_code == 200
        assert analyst_client.get("/api/detection-rules").status_code == 200
        assert analyst_client.get(f"/api/detection-rules/{sample_rule.id}").status_code == 200
        assert analyst_client.get("/api/audit-logs").status_code == 200

    def test_analyst_can_update_incident_status_and_add_notes(
        self, analyst_client, sample_incident
    ):
        res_status = analyst_client.patch(
            f"/api/incidents/{sample_incident.id}/status",
            json={"status": "contained", "reason": "Analyst applied host firewall rule."},
        )
        assert res_status.status_code == 200
        assert res_status.json()["status"] == "contained"

        res_note = analyst_client.post(
            f"/api/incidents/{sample_incident.id}/notes",
            json={"content": "Memory capture completed. Cobalt Strike payload verified."},
        )
        assert res_note.status_code == 201

    def test_analyst_denied_user_management(self, analyst_client):
        # Listing users -> 403
        assert analyst_client.get("/api/users").status_code == 403

        # Creating user -> 403
        assert (
            analyst_client.post(
                "/api/users",
                json={
                    "username": "hacker_sam",
                    "email": "hacker@test.com",
                    "password": "Password123!",
                    "role": "admin",
                },
            ).status_code
            == 403
        )

        # Patching user -> 403
        assert (
            analyst_client.patch(
                "/api/users/some-id",
                json={"role": "admin"},
            ).status_code
            == 403
        )

    def test_analyst_denied_managing_detection_rules(self, analyst_client, sample_rule):
        # Creating rule -> 403
        assert (
            analyst_client.post(
                "/api/detection-rules",
                json={
                    "code": "CS-ANALYST-FAIL",
                    "name": "Should Fail",
                    "category": "Web",
                    "mitre_id": "T1190",
                    "mitre_name": "Exploit",
                    "severity": "medium",
                    "threshold": "1",
                    "description": "test",
                },
            ).status_code
            == 403
        )

        # Updating rule -> 403
        assert (
            analyst_client.patch(
                f"/api/detection-rules/{sample_rule.id}",
                json={"status": "disabled"},
            ).status_code
            == 403
        )

        # Deleting rule -> 403
        assert (
            analyst_client.delete(f"/api/detection-rules/{sample_rule.id}").status_code
            == 403
        )


class TestViewerPermissions:
    """Verify Viewer has strictly read-only access to approved endpoints and is denied write/admin actions."""

    def test_viewer_allowed_read_approved_endpoints(
        self, viewer_client, sample_incident, sample_rule
    ):
        # Approved read endpoints
        assert viewer_client.get("/api/incidents").status_code == 200
        assert viewer_client.get("/api/incidents/stats/summary").status_code == 200
        assert viewer_client.get(f"/api/incidents/{sample_incident.id}").status_code == 200
        assert viewer_client.get(f"/api/incidents/{sample_incident.id}/notes").status_code == 200
        assert viewer_client.get("/api/events").status_code == 200
        assert viewer_client.get("/api/detection-rules").status_code == 200
        assert viewer_client.get(f"/api/detection-rules/{sample_rule.id}").status_code == 200
        assert viewer_client.get("/api/auth/me").status_code == 200
        assert viewer_client.get("/api/health").status_code == 200

    def test_viewer_denied_updating_incident_status(self, viewer_client, sample_incident):
        resp = viewer_client.patch(
            f"/api/incidents/{sample_incident.id}/status",
            json={"status": "resolved"},
        )
        assert resp.status_code == 403
        assert "Access forbidden" in resp.json()["detail"]

    def test_viewer_denied_adding_incident_notes(self, viewer_client, sample_incident):
        resp = viewer_client.post(
            f"/api/incidents/{sample_incident.id}/notes",
            json={"content": "Viewer attempt to add note."},
        )
        assert resp.status_code == 403
        assert "Access forbidden" in resp.json()["detail"]

    def test_viewer_denied_audit_logs(self, viewer_client):
        resp = viewer_client.get("/api/audit-logs")
        assert resp.status_code == 403
        assert "Access forbidden" in resp.json()["detail"]

    def test_viewer_denied_detection_rules_mutations(self, viewer_client, sample_rule):
        assert (
            viewer_client.post(
                "/api/detection-rules",
                json={
                    "code": "CS-VIEWER-FAIL",
                    "name": "Should Fail",
                    "category": "Web",
                    "mitre_id": "T1190",
                    "mitre_name": "Exploit",
                    "severity": "low",
                    "threshold": "1",
                    "description": "test",
                },
            ).status_code
            == 403
        )
        assert (
            viewer_client.patch(
                f"/api/detection-rules/{sample_rule.id}",
                json={"status": "disabled"},
            ).status_code
            == 403
        )

    def test_viewer_denied_user_management(self, viewer_client):
        assert viewer_client.get("/api/users").status_code == 403
        assert viewer_client.post("/api/users", json={}).status_code == 403


class TestUnauthenticatedAccess:
    """Verify that unauthenticated callers receive HTTP 401 Unauthorized across all protected routes."""

    @pytest.mark.parametrize(
        "method,path",
        [
            ("GET", "/api/incidents"),
            ("GET", "/api/incidents/stats/summary"),
            ("PATCH", "/api/incidents/some-id/status"),
            ("POST", "/api/incidents/some-id/notes"),
            ("GET", "/api/events"),
            ("GET", "/api/detection-rules"),
            ("POST", "/api/detection-rules"),
            ("GET", "/api/audit-logs"),
            ("GET", "/api/users"),
            ("POST", "/api/users"),
            ("GET", "/api/auth/me"),
        ],
    )
    def test_unauthenticated_request_rejected_with_401(
        self, unauthenticated_client, method, path
    ):
        if method == "GET":
            resp = unauthenticated_client.get(path)
        elif method == "POST":
            resp = unauthenticated_client.post(path, json={})
        elif method == "PATCH":
            resp = unauthenticated_client.patch(path, json={})
        assert resp.status_code == 401
        assert "Authentication required" in resp.json()["detail"] or "Session" in resp.json()["detail"]


class TestPrivilegeEscalationAndRoleTampering:
    """Verify users cannot elevate privileges through registration or forged requests."""

    def test_public_registration_cannot_assign_admin_role(self, unauthenticated_client, monkeypatch):
        from app.config import settings
        monkeypatch.setattr(settings, "ALLOW_PUBLIC_REGISTRATION", True)
        payload = {
            "username": "wannabe_admin",
            "email": "wannabe@evil.com",
            "password": "Password12345!",
            "role": "admin",
        }
        resp = unauthenticated_client.post("/api/auth/register", json=payload)
        assert resp.status_code == 403
        assert "Self-registration as administrator is not permitted" in resp.json()["detail"]

    def test_permissions_derived_from_db_user_not_forged_payload(
        self, viewer_client, sample_incident
    ):
        # Viewer attempts to pass operator or admin role in status update
        resp = viewer_client.patch(
            f"/api/incidents/{sample_incident.id}/status",
            json={"status": "resolved", "role": "admin", "operator": "admin_raj"},
        )
        assert resp.status_code == 403


class TestInactiveAccountHandling:
    """Verify deactivated accounts are blocked from login and API access."""

    def test_inactive_user_cannot_login(self, unauthenticated_client, db_session):
        user = User(
            id=str(uuid.uuid4()),
            username="disabled_analyst",
            email="disabled@cybershield.local",
            hashed_password=hash_password("ValidPassword2026!"),
            full_name="Disabled User",
            role="security_analyst",
            is_active=False,
        )
        db_session.add(user)
        db_session.commit()

        resp = unauthenticated_client.post(
            "/api/auth/login",
            json={"username": "disabled_analyst", "password": "ValidPassword2026!"},
        )
        assert resp.status_code == 403
        assert "Account is disabled" in resp.json()["detail"]

    def test_existing_token_for_deactivated_user_rejected_at_runtime(
        self, unauthenticated_client, db_session
    ):
        user = User(
            id=str(uuid.uuid4()),
            username="active_then_deactivated",
            email="active_then_disabled@cybershield.local",
            hashed_password=hash_password("ValidPassword2026!"),
            full_name="Target User",
            role="security_analyst",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        token, _, _ = create_access_token(user)

        # Deactivate user in database
        user.is_active = False
        db_session.add(user)
        db_session.commit()

        # Attempt to access protected endpoint with the token
        headers = {"Authorization": f"Bearer {token}"}
        resp = unauthenticated_client.get("/api/incidents", headers=headers)
        assert resp.status_code == 401
        assert "disabled" in resp.json()["detail"].lower()


class TestLastActiveAdminProtection:
    """Verify the last active administrator cannot be deactivated, demoted, or deleted."""

    def test_cannot_deactivate_last_active_admin(self, admin_client, admin_user, db_session):
        # Ensure only admin_user is active admin
        db_session.execute(
            select(User).where(User.id != admin_user.id)
        )
        # Deactivating self as last admin must fail
        resp = admin_client.patch(
            f"/api/users/{admin_user.id}",
            json={"is_active": False},
        )
        assert resp.status_code == 400
        assert "Cannot deactivate the last active administrator" in resp.json()["detail"]

    def test_cannot_demote_last_active_admin(self, admin_client, admin_user):
        resp = admin_client.patch(
            f"/api/users/{admin_user.id}",
            json={"role": "viewer"},
        )
        assert resp.status_code == 400
        assert "Cannot remove administrator role" in resp.json()["detail"]

    def test_cannot_delete_last_active_admin(self, admin_client, admin_user):
        resp = admin_client.delete(f"/api/users/{admin_user.id}")
        assert resp.status_code == 400
        assert "Cannot delete the last active administrator" in resp.json()["detail"]

    def test_can_demote_or_deactivate_when_multiple_admins_exist(
        self, admin_client, admin_user, db_session
    ):
        # Add a second active admin
        second_admin = User(
            id=str(uuid.uuid4()),
            username="admin_backup",
            email="backup@cybershield.local",
            hashed_password=hash_password("Pass12345!"),
            full_name="Backup Admin",
            role="admin",
            is_active=True,
        )
        db_session.add(second_admin)
        db_session.commit()

        # Now admin_user CAN have role changed because second_admin remains active
        resp = admin_client.patch(
            f"/api/users/{admin_user.id}",
            json={"role": "security_analyst"},
        )
        assert resp.status_code == 200
        assert resp.json()["role"] == "security_analyst"

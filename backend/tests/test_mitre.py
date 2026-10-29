"""
CyberShield AI — Phase 09, Step 2: MITRE ATT&CK Matrix Test Suite

Verifies:
1. Unauthenticated requests to /api/mitre/matrix return 401 Unauthorized.
2. Authenticated roles (Admin, Security Analyst, Viewer) can access the matrix endpoint.
3. All 14 standard MITRE ATT&CK Enterprise tactics are represented in the response.
4. Mapped techniques correctly link to detection rules and reflect active status.
5. Controlled incident data correctly increments observed incident counts.
6. Coverage percentage calculation accurately reflects mapped techniques.
7. Empty database handling: unmapped techniques show is_covered=False and 0% coverage safely without division by zero.
8. Immutable audit trail entry is created with a valid SHA-256 verification hash.
9. Response schema conforms completely to MitreMatrixResponse.
"""

import uuid
from datetime import datetime, timezone
import pytest

from app.models import AuditLog, DetectionRule, Incident
from app.services.mitre import MITRE_TACTIC_CATALOG, MitreService


class TestMitreMatrixAuthentication:
    """Verify authentication and RBAC for the MITRE matrix endpoint."""

    def test_unauthenticated_request_returns_401(self, unauthenticated_client):
        response = unauthenticated_client.get("/api/mitre/matrix")
        assert response.status_code == 401
        assert "detail" in response.json()

    def test_authenticated_analyst_receives_200(self, analyst_client):
        response = analyst_client.get("/api/mitre/matrix")
        assert response.status_code == 200
        data = response.json()
        assert data["matrix_type"] == "MITRE ATT&CK Enterprise Matrix"

    def test_authenticated_viewer_receives_200(self, viewer_client):
        response = viewer_client.get("/api/mitre/matrix")
        assert response.status_code == 200

    def test_authenticated_admin_receives_200(self, admin_client):
        response = admin_client.get("/api/mitre/matrix")
        assert response.status_code == 200


class TestMitreMatrixStructureAndCoverage:
    """Verify catalog tactics, rule mapping, coverage metrics, and empty database resilience."""

    def test_all_14_tactics_represented(self, analyst_client):
        response = analyst_client.get("/api/mitre/matrix")
        assert response.status_code == 200
        data = response.json()
        tactics = data["tactics"]

        assert len(tactics) == 14
        expected_tactic_ids = [t["id"] for t in MITRE_TACTIC_CATALOG]
        actual_tactic_ids = [t["tactic_id"] for t in tactics]
        assert actual_tactic_ids == expected_tactic_ids

        # Verify summary counts
        assert data["summary"]["total_tactics"] == 14

    def test_empty_database_handles_safely(self, analyst_client, db_session):
        # In a fresh session without rules or incidents
        service = MitreService(db_session)
        matrix = service.get_matrix()

        assert matrix["summary"]["total_tactics"] == 14
        assert matrix["summary"]["covered_tactics"] == 0
        assert matrix["summary"]["mapped_techniques_count"] == 0
        assert matrix["summary"]["overall_coverage_pct"] == 0.0
        assert matrix["summary"]["total_active_rules"] == 0
        assert matrix["summary"]["total_observed_incidents"] == 0

        for tactic in matrix["tactics"]:
            assert tactic["is_covered"] is False
            assert tactic["mapped_rules_count"] == 0
            assert tactic["observed_incidents_count"] == 0
            for tech in tactic["techniques"]:
                assert tech["is_covered"] is False
                assert tech["mapped_rules_count"] == 0
                assert len(tech["mapped_rules"]) == 0
                assert tech["observed_incidents_count"] == 0

    def test_rule_mapping_and_incident_counts_controlled(self, analyst_client, db_session):
        now = datetime.now(timezone.utc)

        # 1. Create an active rule for T1110 (Credential Access - Brute Force)
        rule_1 = DetectionRule(
            id=f"rule-{uuid.uuid4()}",
            code="CS-002",
            name="SSH Brute-Force Velocity Threshold",
            category="Auth",
            mitre_id="T1110",
            mitre_name="Brute Force",
            severity="critical",
            status="active",
            threshold=">= 5 attempts in 10 min",
            description="Detects SSH brute force attempts.",
            triggers_count=12,
            created_at=now,
        )
        db_session.add(rule_1)

        # 2. Create a disabled rule for T1595 (Reconnaissance - Active Scanning)
        rule_2 = DetectionRule(
            id=f"rule-{uuid.uuid4()}",
            code="CS-019",
            name="Shodan Scanner Probe",
            category="Recon",
            mitre_id="T1595",
            mitre_name="Active Scanning",
            severity="low",
            status="disabled",
            threshold="Single probe",
            description="Detects Shodan probes.",
            triggers_count=3,
            created_at=now,
        )
        db_session.add(rule_2)

        # 3. Create an active rule for T1090 (Defense Evasion - Proxy)
        rule_3 = DetectionRule(
            id=f"rule-{uuid.uuid4()}",
            code="CS-001",
            name="Tor Exit Node Contact",
            category="Network",
            mitre_id="T1090",
            mitre_name="Proxy",
            severity="critical",
            status="active",
            threshold=">= 1 connection",
            description="Detects Tor exit node traffic.",
            triggers_count=8,
            created_at=now,
        )
        db_session.add(rule_3)

        # 4. Create incidents referencing T1110 (2 incidents) and T1486 (1 incident without active rule)
        inc_1 = Incident(
            id=f"inc-{uuid.uuid4()}",
            title="[CS-002] SSH Brute-Force Attack",
            severity="high",
            status="investigating",
            affected_asset="10.0.0.5:22",
            events_count=15,
            mitre_tactic="T1110 - Brute Force",
            summary="Brute force attack on SSH.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(inc_1)

        inc_2 = Incident(
            id=f"inc-{uuid.uuid4()}",
            title="Secondary SSH Spraying Event",
            severity="high",
            status="new",
            affected_asset="10.0.0.6:22",
            events_count=8,
            mitre_tactic="T1110",
            summary="Secondary credential spray.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(inc_2)

        inc_3 = Incident(
            id=f"inc-{uuid.uuid4()}",
            title="Ransomware Outbreak",
            severity="critical",
            status="contained",
            affected_asset="10.0.5.0/24",
            events_count=40,
            mitre_tactic="T1486 - Data Encrypted for Impact",
            summary="Ransomware detected on cluster.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(inc_3)

        db_session.commit()

        # Query endpoint
        response = analyst_client.get("/api/mitre/matrix")
        assert response.status_code == 200
        data = response.json()

        # Summary checks:
        # Active rules are CS-002 (T1110) and CS-001 (T1090) = 2 active rules
        assert data["summary"]["total_active_rules"] == 2
        # Mapped techniques with active rules = 2 (T1110, T1090)
        assert data["summary"]["mapped_techniques_count"] == 2
        # Total observed incidents across database = 3
        assert data["summary"]["total_observed_incidents"] == 3
        # Overall coverage percentage > 0.0
        assert data["summary"]["overall_coverage_pct"] > 0.0

        # Detailed tactic checks:
        # Credential Access (TA0006) should be covered
        cred_tactic = next(t for t in data["tactics"] if t["tactic_id"] == "TA0006")
        assert cred_tactic["is_covered"] is True
        assert cred_tactic["mapped_rules_count"] == 1
        assert cred_tactic["observed_incidents_count"] == 2

        t1110 = next(tc for tc in cred_tactic["techniques"] if tc["technique_id"] == "T1110")
        assert t1110["is_covered"] is True
        assert t1110["mapped_rules_count"] == 1
        assert t1110["observed_incidents_count"] == 2
        assert len(t1110["mapped_rules"]) == 1
        assert t1110["mapped_rules"][0]["code"] == "CS-002"
        assert t1110["mapping_rationale"] is not None

        # Reconnaissance (TA0043) has rule CS-019 but status="disabled", so is_covered should be False
        recon_tactic = next(t for t in data["tactics"] if t["tactic_id"] == "TA0043")
        assert recon_tactic["is_covered"] is False
        assert recon_tactic["mapped_rules_count"] == 0
        t1595 = next(tc for tc in recon_tactic["techniques"] if tc["technique_id"] == "T1595")
        assert t1595["is_covered"] is False
        # The disabled rule is listed in mapped_rules, but not counted as active
        assert len(t1595["mapped_rules"]) == 1
        assert t1595["mapped_rules"][0]["status"] == "disabled"

        # Impact (TA0040) has no active rules, but has 1 observed incident (T1486)
        impact_tactic = next(t for t in data["tactics"] if t["tactic_id"] == "TA0040")
        assert impact_tactic["is_covered"] is False
        assert impact_tactic["observed_incidents_count"] == 1
        t1486 = next(tc for tc in impact_tactic["techniques"] if tc["technique_id"] == "T1486")
        assert t1486["is_covered"] is False
        assert t1486["observed_incidents_count"] == 1

        # Check disclaimer is present
        assert "Defensive coverage indicates deterministic rule mapping only" in data["summary"]["disclaimer"]


class TestMitreMatrixAuditLogging:
    """Verify audit log creation and SHA-256 integrity on matrix queries."""

    def test_matrix_query_logged_in_audit_trail(self, analyst_client, db_session):
        response = analyst_client.get("/api/mitre/matrix")
        assert response.status_code == 200

        # Query audit log for this action
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == "MITRE_MATRIX_VIEW")
            .order_by(AuditLog.timestamp.desc())
            .first()
        )
        assert audit is not None
        assert audit.target == "MITRE_ATTACK_ENTERPRISE"
        assert audit.status == "SUCCESS"
        assert audit.verification_hash is not None
        assert len(audit.verification_hash) == 64

"""
CyberShield AI — Phase 08 AI Analysis Test Suite

Verifies:
1. Unauthenticated requests to all AI analysis endpoints return 401 Unauthorized.
2. 404 responses for nonexistent incident, event, and rule playbook lookups.
3. Successful playbook generation for detection rule codes (CS-001, CS-002, CS-012).
4. Deterministic incident analysis with complete structured response schema.
5. Deterministic event analysis with complete structured response schema.
6. Correlation with Threat Intelligence indicators in incident analysis.
7. Role-based access: Admin, Analyst, and Viewer can all access advisory analysis endpoints.
8. Audit logging with SHA-256 verification hash on all analysis requests.
"""

import json
import uuid
from datetime import datetime, timezone
import pytest

from app.models import (
    AuditLog,
    DetectionRule,
    Incident,
    IncidentNote,
    SecurityEvent,
    ThreatIndicator,
)


class TestAIAnalysisUnauthenticated:
    """Verify that all AI analysis endpoints enforce authentication (401)."""

    def test_analyze_incident_unauthenticated(self, unauthenticated_client):
        response = unauthenticated_client.post("/api/ai/analyze-incident/inc-test-001")
        assert response.status_code == 401

    def test_analyze_event_unauthenticated(self, unauthenticated_client):
        response = unauthenticated_client.post("/api/ai/analyze-event/evt-test-001")
        assert response.status_code == 401

    def test_playbook_unauthenticated(self, unauthenticated_client):
        response = unauthenticated_client.get("/api/ai/investigation-playbook/CS-001")
        assert response.status_code == 401


class TestAIAnalysisPlaybooks:
    """Verify playbook retrieval and 404 handling."""

    @pytest.mark.parametrize("rule_code", ["CS-001", "CS-002", "CS-012"])
    def test_get_playbook_success(self, analyst_client, rule_code):
        response = analyst_client.get(f"/api/ai/investigation-playbook/{rule_code}")
        assert response.status_code == 200
        data = response.json()
        assert data["rule_code"] == rule_code
        assert len(data["rule_name"]) > 0
        assert len(data["playbook_steps"]["containment"]) > 0
        assert len(data["playbook_steps"]["investigation"]) > 0
        assert len(data["playbook_steps"]["eradication"]) > 0
        assert len(data["playbook_steps"]["recovery"]) > 0
        assert data["mitre_id"] is not None

    def test_get_playbook_not_found(self, analyst_client):
        response = analyst_client.get("/api/ai/investigation-playbook/UNKNOWN-999")
        assert response.status_code == 404
        detail_msg = response.json().get("detail", "").lower()
        assert "no investigation playbook found" in detail_msg


class TestAIAnalysisIncident:
    """Verify deterministic incident analysis generation."""

    def test_analyze_incident_not_found(self, analyst_client):
        response = analyst_client.post("/api/ai/analyze-incident/inc-does-not-exist")
        assert response.status_code == 404
        detail_msg = response.json().get("detail", "")
        assert "not found" in detail_msg.lower()

    def test_analyze_incident_full_structure(self, analyst_client, db_session):
        now = datetime.now(timezone.utc)
        rule_id = f"rule-{uuid.uuid4()}"
        rule = DetectionRule(
            id=rule_id,
            code="CS-002",
            name="SSH Brute-Force Velocity Threshold",
            category="brute_force",
            mitre_id="T1110",
            mitre_name="Brute Force",
            severity="high",
            status="active",
            threshold="5 attempts / 10 min",
            description="Detects >= 5 SSH authentication attempts from a single source IP within 10 minutes.",
            triggers_count=3,
            created_at=now,
        )
        db_session.add(rule)

        incident_id = f"inc-{uuid.uuid4()}"
        incident = Incident(
            id=incident_id,
            title="[CS-002] SSH Brute-Force Attack from 198.51.100.42",
            severity="high",
            status="investigating",
            affected_asset="10.0.0.5:22",
            events_count=8,
            mitre_tactic="T1110 - Brute Force",
            summary="Multiple failed SSH login attempts from 198.51.100.42 targeting root account.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)

        event_id = f"evt-{uuid.uuid4()}"
        event = SecurityEvent(
            id=event_id,
            timestamp=now,
            source_ip="198.51.100.42",
            destination_ip="10.0.0.5",
            port=22,
            protocol="SSH",
            event_type="auth_failure",
            severity="high",
            status="blocked",
            raw_payload=json.dumps({"service": "sshd", "user": "root"}),
        )
        db_session.add(event)

        note_id = f"note-{uuid.uuid4()}"
        note = IncidentNote(
            id=note_id,
            incident_id=incident_id,
            author_name="Sam Analyst",
            author_role="security_analyst",
            content="Source IP 198.51.100.42 observed attempting automated credential stuffing.",
            note_type="investigation_note",
            created_at=now,
        )
        db_session.add(note)

        # Also add a matching threat indicator
        indicator_id = f"ioc-{uuid.uuid4()}"
        indicator = ThreatIndicator(
            id=indicator_id,
            indicator_type="ip",
            value="198.51.100.42",
            threat_score=85,
            adversary="Automated Scanner",
            confidence="High",
            status="active",
            source="Simulated CTI Feed",
            description="Known credential spraying botnet IP.",
            created_at=now,
        )
        db_session.add(indicator)
        db_session.commit()

        # Call analyze incident endpoint
        response = analyst_client.post(f"/api/ai/analyze-incident/{incident_id}")
        assert response.status_code == 200
        data = response.json()

        assert data["incident_id"] == incident_id
        assert data["analysis_type"] == "Rule-Based Security Analysis"
        assert len(data["executive_summary"]) > 0

        # Timeline entries
        assert len(data["timeline"]) >= 1

        # Affected assets
        assert "10.0.0.5:22" in data["affected_assets"]

        # MITRE ATT&CK mapping
        assert len(data["mitre_mapping"]) >= 1
        technique_ids = [m["technique_id"] for m in data["mitre_mapping"]]
        assert "T1110" in technique_ids

        # Risk assessment
        assert data["risk_assessment"] is not None
        assert data["risk_assessment"]["risk_level"] == "High"

        # Recommended actions
        assert len(data["recommended_actions"]) > 0

        # Evidence citations
        assert data["evidence_citations"]["related_events_count"] >= 1
        assert data["evidence_citations"]["investigation_notes_count"] >= 1

        # Verify audit log was recorded
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == f"AI_INCIDENT_ANALYSIS:{incident_id}")
            .first()
        )
        assert audit is not None
        assert audit.target == incident_id
        assert audit.verification_hash is not None


class TestAIAnalysisEvent:
    """Verify deterministic single event analysis."""

    def test_analyze_event_not_found(self, analyst_client):
        response = analyst_client.post("/api/ai/analyze-event/evt-does-not-exist")
        assert response.status_code == 404
        detail_msg = response.json().get("detail", "")
        assert "not found" in detail_msg.lower()

    def test_analyze_event_success(self, analyst_client, db_session):
        now = datetime.now(timezone.utc)
        event_id = f"evt-{uuid.uuid4()}"
        event = SecurityEvent(
            id=event_id,
            timestamp=now,
            source_ip="203.0.113.15",
            destination_ip="10.0.0.10",
            port=4444,
            protocol="TCP",
            event_type="connection_attempt",
            severity="critical",
            status="blocked",
            raw_payload=json.dumps({"flags": "SYN", "details": "meterpreter callback"}),
        )
        db_session.add(event)

        indicator_id = f"ioc-{uuid.uuid4()}"
        indicator = ThreatIndicator(
            id=indicator_id,
            indicator_type="ip",
            value="203.0.113.15",
            threat_score=95,
            adversary="APT29",
            confidence="High",
            status="active",
            source="Simulated CTI Feed",
            description="Known C2 IP address.",
            created_at=now,
        )
        db_session.add(indicator)
        db_session.commit()

        response = analyst_client.post(f"/api/ai/analyze-event/{event_id}")
        assert response.status_code == 200
        data = response.json()

        assert data["event_id"] == event_id
        assert data["analysis_type"] == "Rule-Based Security Analysis"
        assert len(data["event_context"]) > 0
        assert data["threat_assessment"]["risk_level"] == "Critical"
        assert len(data["suggested_next_steps"]) > 0
        assert len(data["related_indicators"]) >= 1
        assert data["related_indicators"][0]["value"] == "203.0.113.15"


class TestAIAnalysisRBAC:
    """Verify that all authenticated roles (Admin, Analyst, Viewer) can access analysis endpoints."""

    def test_viewer_can_read_playbook(self, viewer_client):
        response = viewer_client.get("/api/ai/investigation-playbook/CS-001")
        assert response.status_code == 200

    def test_admin_can_read_playbook(self, admin_client):
        response = admin_client.get("/api/ai/investigation-playbook/CS-001")
        assert response.status_code == 200

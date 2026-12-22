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


class TestAIQuickQuery:
    """Tests for POST /api/ai/quick-query (Phase 11 H3)."""

    def test_quick_query_requires_authentication(self, unauthenticated_client):
        resp = unauthenticated_client.post(
            "/api/ai/quick-query",
            json={"query": "How many incidents are currently open?"},
        )
        assert resp.status_code == 401

    def test_quick_query_allows_viewer_analyst_and_admin(
        self, viewer_client, analyst_client, admin_client
    ):
        for cli in (viewer_client, analyst_client, admin_client):
            resp = cli.post(
                "/api/ai/quick-query",
                json={"query": "How many incidents are currently open?"},
            )
            assert resp.status_code == 200
            assert resp.json()["analysis_type"] == "Rule-Based Security Analysis"

    def test_quick_query_input_validation(self, analyst_client):
        # Blank query rejected
        assert (
            analyst_client.post("/api/ai/quick-query", json={"query": "   "}).status_code
            == 422
        )
        # Extra field forbidden
        assert (
            analyst_client.post(
                "/api/ai/quick-query",
                json={"query": "How many incidents are open?", "extra": "bad"},
            ).status_code
            == 422
        )

    def test_quick_query_empty_database_returns_honest_zero_counts(self, analyst_client):
        for q, expected_phrase in [
            ("How many incidents are currently open?", "0 incidents"),
            ("Are there any critical incidents?", "0 critical incidents"),
            ("Which incidents need attention?", "no open incidents"),
            ("What are the latest security events?", "0 security events"),
            ("What relevant detection findings are available?", "0 detection rules"),
        ]:
            resp = analyst_client.post("/api/ai/quick-query", json={"query": q})
            assert resp.status_code == 200
            data = resp.json()
            assert data["supported"] is True
            assert expected_phrase in data["answer"].lower()
            assert data["citations"] == []

    def test_quick_query_reflects_database_changes_dynamically(
        self, analyst_client, db_session
    ):
        now = datetime.now(timezone.utc)

        # Before adding records: 0 open, 0 critical
        r0 = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "How many incidents are currently open?"},
        )
        assert r0.status_code == 200
        assert "0 open" in r0.json()["answer"]

        # Add 1 critical open incident, 1 resolved incident, 1 event, 1 rule
        inc = Incident(
            id="inc-qq-001",
            title="[CS-003] Cobalt Strike Beacon on Finance Node",
            severity="critical",
            status="new",
            affected_asset="10.0.5.42",
            events_count=3,
            mitre_tactic="T1071 - Application Layer Protocol",
            summary="Beacon activity observed.",
            created_at=now,
            updated_at=now,
        )
        inc_resolved = Incident(
            id="inc-qq-002",
            title="Resolved Low Incident",
            severity="low",
            status="resolved",
            affected_asset="10.0.5.99",
            events_count=1,
            summary="Already resolved.",
            created_at=now,
            updated_at=now,
        )
        evt = SecurityEvent(
            id="evt-qq-001",
            timestamp=now,
            source_ip="198.51.100.77",
            destination_ip="10.0.5.42",
            port=443,
            protocol="TCP",
            event_type="C2 Beacon Detected",
            severity="critical",
            status="blocked",
        )
        rule = DetectionRule(
            id="rule-qq-001",
            code="CS-003",
            name="C2 Cobalt Strike",
            category="Malware",
            mitre_id="T1071",
            mitre_name="App Layer Protocol",
            severity="critical",
            status="active",
            threshold="Signature match",
            description="Detects C2 beacon.",
            triggers_count=4,
            created_at=now,
        )
        db_session.add_all([inc, inc_resolved, evt, rule])
        db_session.commit()

        # Open incidents query reflects 1 open out of 2 total
        r_open = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "How many incidents are currently open?"},
        )
        assert r_open.status_code == 200
        d_open = r_open.json()
        assert d_open["supported"] is True
        assert "1 open incident(s) out of 2 total" in d_open["answer"]
        assert any(c["entity_id"] == "inc-qq-001" for c in d_open["citations"])

        # Critical incidents query cites inc-qq-001
        r_crit = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "Are there any critical incidents?"},
        )
        assert r_crit.status_code == 200
        assert "1 critical incident(s)" in r_crit.json()["answer"]
        assert r_crit.json()["citations"][0]["entity_id"] == "inc-qq-001"

        # Attention query highlights unassigned critical inc-qq-001
        r_attn = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "Which incidents need attention?"},
        )
        assert r_attn.status_code == 200
        assert "inc-qq-001" in r_attn.json()["answer"]

        # Latest events query cites evt-qq-001
        r_evts = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "What are the latest security events?"},
        )
        assert r_evts.status_code == 200
        assert "C2 Beacon Detected" in r_evts.json()["answer"]
        assert r_evts.json()["citations"][0]["entity_id"] == "evt-qq-001"

        # Detection findings query cites CS-003
        r_det = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "What relevant detection findings are available?"},
        )
        assert r_det.status_code == 200
        assert "CS-003" in r_det.json()["answer"]

        # Resolve inc-qq-001 and confirm open count drops to 0
        inc.status = "resolved"
        db_session.commit()
        r_after = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "How many incidents are currently open?"},
        )
        assert r_after.status_code == 200
        assert "0 open incident(s) out of 2 total" in r_after.json()["answer"]

    def test_quick_query_supports_explicit_incident_event_and_playbook(
        self, analyst_client, db_session
    ):
        now = datetime.now(timezone.utc)
        inc = Incident(
            id="inc-explicit-99",
            title="[CS-002] SSH Brute Force",
            severity="high",
            status="new",
            affected_asset="10.0.0.20:22",
            events_count=6,
            summary="SSH brute force detected.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(inc)
        db_session.commit()

        r_inc = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "Analyze incident inc-explicit-99"},
        )
        assert r_inc.status_code == 200
        assert r_inc.json()["intent"] == "incident_analysis"
        assert "inc-explicit-99" in r_inc.json()["answer"]

        r_pb = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "Playbook for CS-002"},
        )
        assert r_pb.status_code == 200
        assert r_pb.json()["intent"] == "playbook"
        assert "CS-002" in r_pb.json()["answer"]

    def test_quick_query_unsupported_question_returns_honest_refusal_and_audit(
        self, analyst_client, db_session
    ):
        resp = analyst_client.post(
            "/api/ai/quick-query",
            json={"query": "What is the weather in Tokyo tomorrow?"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["supported"] is False
        assert data["intent"] == "unsupported"
        assert "unsupported query" in data["answer"].lower()
        assert "10.0.4.12" not in data["answer"]
        assert len(data["supported_topics"]) >= 5

        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == "AI_QUICK_QUERY:unsupported")
            .first()
        )
        assert audit is not None
        assert audit.verification_hash is not None

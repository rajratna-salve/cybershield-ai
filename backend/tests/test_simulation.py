"""
CyberShield AI — Phase 09, Step 3: Detection Rule Simulator & Sigma YAML Export Test Suite

Verifies:
 1. Unauthenticated requests to simulation and Sigma endpoints are rejected (401).
 2. Viewer users cannot run simulations (403 Forbidden).
 3. Authorized analyst and admin users can run supported simulations.
 4. Known matching telemetry produces the expected match count.
 5. Simulation does not change operational database records.
 6. Unsupported conditions are clearly reported.
 7. Nonexistent rule IDs return 404 responses.
 8. Sigma YAML contains all required Sigma fields.
 9. Special characters in rule descriptions are safely serialized.
10. Unsupported Sigma conversion (velocity rules) fails clearly with 422.
11. Audit records use the existing SHA-256 hashing implementation.
"""

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import yaml
import pytest

from app.models import AuditLog, DetectionRule, Incident, SecurityEvent
from app.services.detection import compute_audit_hash
from app.services.simulation import SIGMA_UUID_NAMESPACE, SigmaExporter, SimulationEngine


# ---------------------------------------------------------------------------
# Helpers: create fixtures directly in the test DB session
# ---------------------------------------------------------------------------

def _make_signature_rule(db_session, code="CS-001", status="active"):
    """Create a signature-based detection rule."""
    rule_id = f"rule-sim-{uuid.uuid4()}"
    rule = DetectionRule(
        id=rule_id,
        code=code,
        name="Tor Exit Node Contact" if code == "CS-001" else f"Signature Rule {code}",
        category="Network" if code == "CS-001" else "Security",
        mitre_id="T1090" if code == "CS-001" else "T1071",
        mitre_name="Proxy" if code == "CS-001" else "Application Layer Protocol",
        severity="critical",
        status=status,
        threshold=">= 1 connection",
        description="Detects connections from documented TOR exit nodes.",
        triggers_count=0,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(rule)
    db_session.commit()
    db_session.refresh(rule)
    return rule


def _make_velocity_rule(db_session, code="CS-002"):
    """Create a velocity-based detection rule."""
    rule_id = f"rule-vel-{uuid.uuid4()}"
    rule = DetectionRule(
        id=rule_id,
        code=code,
        name="SSH Brute-Force Velocity" if code == "CS-002" else "Port Scan Recon",
        category="Auth" if code == "CS-002" else "Recon",
        mitre_id="T1110" if code == "CS-002" else "T1046",
        mitre_name="Brute Force" if code == "CS-002" else "Network Service Discovery",
        severity="critical" if code == "CS-002" else "high",
        status="active",
        threshold=">= 5 attempts in 10 min",
        description="Detects brute force or port scan activity.",
        triggers_count=0,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(rule)
    db_session.commit()
    db_session.refresh(rule)
    return rule


def _make_custom_rule(db_session, code="CS-999"):
    """Create a rule with unsupported/custom detection logic."""
    rule_id = f"rule-cust-{uuid.uuid4()}"
    rule = DetectionRule(
        id=rule_id,
        code=code,
        name="Custom Anomaly Detector",
        category="Custom",
        mitre_id="T9999",
        mitre_name="Custom Technique",
        severity="medium",
        status="active",
        threshold="ML model score > 0.8",
        description="Custom ML-based anomaly detection.",
        triggers_count=0,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(rule)
    db_session.commit()
    db_session.refresh(rule)
    return rule


def _make_rule_with_special_chars(db_session):
    """Create a rule with special characters in fields for serialization testing."""
    rule_id = f"rule-special-{uuid.uuid4()}"
    rule = DetectionRule(
        id=rule_id,
        code="CS-003",
        name="Cobalt Strike C2 Beacon: <script>alert('xss')</script>",
        category="C2 & Beaconing",
        mitre_id="T1071",
        mitre_name="Application Layer Protocol",
        severity="critical",
        status="active",
        threshold=">= 1 connection",
        description='Detects C2 beaconing with "cobalt strike" patterns.\nNewline test.\tTab test.\x00Null byte.',
        triggers_count=0,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(rule)
    db_session.commit()
    db_session.refresh(rule)
    return rule


def _make_matching_events(db_session, count=5, event_type="TOR Exit Node Contact"):
    """Create security events matching a specific event type pattern."""
    events = []
    for i in range(count):
        ev = SecurityEvent(
            id=f"ev-sim-{uuid.uuid4()}",
            timestamp=datetime.now(timezone.utc),
            source_ip=f"192.168.1.{10 + i}",
            destination_ip="10.0.0.1",
            port=443,
            protocol="TCP",
            event_type=event_type,
            severity="critical",
            status="flagged",
            created_at=datetime.now(timezone.utc),
        )
        db_session.add(ev)
        events.append(ev)
    db_session.commit()
    for ev in events:
        db_session.refresh(ev)
    return events


def _make_non_matching_events(db_session, count=3):
    """Create benign security events that should NOT match any signature rule."""
    events = []
    for i in range(count):
        ev = SecurityEvent(
            id=f"ev-benign-{uuid.uuid4()}",
            timestamp=datetime.now(timezone.utc),
            source_ip=f"10.10.10.{i}",
            destination_ip="10.0.0.2",
            port=80,
            protocol="HTTP",
            event_type="Normal Web Access",
            severity="low",
            status="allowed",
            created_at=datetime.now(timezone.utc),
        )
        db_session.add(ev)
        events.append(ev)
    db_session.commit()
    return events


# ===========================================================================
# TEST CLASS: Authentication & RBAC
# ===========================================================================

class TestSimulatorAuthentication:
    """Verify authentication and RBAC for simulation and Sigma endpoints."""

    def test_unauthenticated_simulate_returns_401(self, unauthenticated_client):
        response = unauthenticated_client.post(
            "/api/detection-rules/nonexistent/simulate"
        )
        assert response.status_code == 401
        assert "detail" in response.json()

    def test_unauthenticated_sigma_returns_401(self, unauthenticated_client):
        response = unauthenticated_client.get(
            "/api/detection-rules/nonexistent/sigma"
        )
        assert response.status_code == 401
        assert "detail" in response.json()

    def test_viewer_cannot_run_simulation(self, viewer_client, db_session):
        rule = _make_signature_rule(db_session)
        response = viewer_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 403
        assert "forbidden" in response.json()["detail"].lower()

    def test_viewer_can_access_sigma_export(self, viewer_client, db_session):
        """Viewers can read Sigma exports (read-only operation)."""
        rule = _make_signature_rule(db_session)
        response = viewer_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        assert response.status_code == 200

    def test_analyst_can_run_simulation(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session)
        response = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["rule_id"] == rule.id
        assert data["rule_code"] == rule.code

    def test_admin_can_run_simulation(self, admin_client, db_session):
        rule = _make_signature_rule(db_session)
        response = admin_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["rule_id"] == rule.id


# ===========================================================================
# TEST CLASS: Simulation Functionality
# ===========================================================================

class TestSimulationResults:
    """Verify simulation logic for matching, non-matching, and unsupported rules."""

    def test_known_matching_telemetry_produces_expected_count(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")
        matching = _make_matching_events(db_session, count=5, event_type="TOR Exit Node Contact")
        non_matching = _make_non_matching_events(db_session, count=3)

        response = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200
        data = response.json()

        # Should match exactly the 5 TOR events
        assert data["match_count"] == 5
        assert data["events_scanned"] == 8  # 5 matching + 3 non-matching
        assert data["is_full_simulation"] is True
        assert len(data["matched_events"]) == 5
        assert len(data["unsupported_conditions"]) == 0

        # Verify matched event IDs are from the matching set
        matched_ids = {e["event_id"] for e in data["matched_events"]}
        expected_ids = {ev.id for ev in matching}
        assert matched_ids == expected_ids

    def test_no_matching_events_produces_zero_count(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-004")  # ransomware
        _make_non_matching_events(db_session, count=5)

        response = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200
        data = response.json()

        assert data["match_count"] == 0
        assert data["events_scanned"] == 5
        assert data["is_full_simulation"] is True
        assert len(data["matched_events"]) == 0

    def test_velocity_rule_reports_partial_simulation(self, analyst_client, db_session):
        rule = _make_velocity_rule(db_session, code="CS-002")
        _make_matching_events(db_session, count=3, event_type="SSH Brute-Force Attempt")

        response = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200
        data = response.json()

        assert data["is_full_simulation"] is False
        assert len(data["unsupported_conditions"]) > 0
        assert "velocity" in data["unsupported_conditions"][0].lower() or \
               "rolling window" in data["unsupported_conditions"][0].lower()

    def test_unsupported_rule_reports_no_evaluation(self, analyst_client, db_session):
        rule = _make_custom_rule(db_session)

        response = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200
        data = response.json()

        assert data["is_full_simulation"] is False
        assert data["events_scanned"] == 0
        assert data["match_count"] == 0
        assert len(data["unsupported_conditions"]) > 0
        assert "not currently support" in data["evaluation_notes"].lower() or \
               "cannot be simulated" in data["evaluation_notes"].lower()

    def test_nonexistent_rule_returns_404(self, analyst_client):
        response = analyst_client.post(
            "/api/detection-rules/nonexistent-rule-id/simulate"
        )
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()

    def test_simulation_does_not_mutate_operational_records(self, analyst_client, db_session):
        """Verify simulation is strictly read-only for events, incidents, and rules."""
        rule = _make_signature_rule(db_session, code="CS-001")
        events = _make_matching_events(db_session, count=3, event_type="TOR Exit Node Contact")

        # Record pre-simulation state
        pre_rule_triggers = rule.triggers_count
        pre_event_count = db_session.query(SecurityEvent).count()
        pre_incident_count = db_session.query(Incident).count()

        response = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200

        # Refresh rule from DB
        db_session.refresh(rule)

        # Verify no mutation
        assert rule.triggers_count == pre_rule_triggers
        assert db_session.query(SecurityEvent).count() == pre_event_count
        assert db_session.query(Incident).count() == pre_incident_count

    def test_limit_caps_scanned_events_to_newest(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")
        now = datetime.now(timezone.utc)

        # Older matching event (5 hours ago) and 3 newer events (2 matching, 1 benign)
        older_match = SecurityEvent(
            id=f"ev-old-{uuid.uuid4()}",
            timestamp=now - timedelta(hours=5),
            source_ip="192.168.10.1",
            destination_ip="10.0.0.1",
            port=443,
            protocol="TCP",
            event_type="TOR Exit Node Contact",
            severity="critical",
            status="flagged",
            created_at=now - timedelta(hours=5),
        )
        newest_match_1 = SecurityEvent(
            id=f"ev-new1-{uuid.uuid4()}",
            timestamp=now - timedelta(minutes=10),
            source_ip="192.168.10.2",
            destination_ip="10.0.0.1",
            port=443,
            protocol="TCP",
            event_type="TOR Exit Node Contact",
            severity="critical",
            status="flagged",
            created_at=now - timedelta(minutes=10),
        )
        newest_match_2 = SecurityEvent(
            id=f"ev-new2-{uuid.uuid4()}",
            timestamp=now - timedelta(minutes=5),
            source_ip="192.168.10.3",
            destination_ip="10.0.0.1",
            port=443,
            protocol="TCP",
            event_type="TOR Exit Node Contact",
            severity="critical",
            status="flagged",
            created_at=now - timedelta(minutes=5),
        )
        newest_benign = SecurityEvent(
            id=f"ev-ben-{uuid.uuid4()}",
            timestamp=now - timedelta(minutes=1),
            source_ip="10.0.0.50",
            destination_ip="10.0.0.2",
            port=80,
            protocol="HTTP",
            event_type="Normal Web Access",
            severity="low",
            status="allowed",
            created_at=now - timedelta(minutes=1),
        )
        db_session.add_all([older_match, newest_match_1, newest_match_2, newest_benign])
        db_session.commit()

        resp = analyst_client.post(f"/api/detection-rules/{rule.id}/simulate?limit=2")
        assert resp.status_code == 200
        data = resp.json()

        # Newest 2 events are newest_benign (-1m) and newest_match_2 (-5m)
        assert data["events_scanned"] == 2
        assert data["match_count"] == 1
        assert [e["event_id"] for e in data["matched_events"]] == [newest_match_2.id]
        assert "limit=2" in data["evaluation_notes"]

    def test_days_back_excludes_older_events(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")
        now = datetime.now(timezone.utc)

        recent_match = SecurityEvent(
            id=f"ev-recent-{uuid.uuid4()}",
            timestamp=now - timedelta(days=2),
            source_ip="192.168.20.1",
            destination_ip="10.0.0.1",
            port=443,
            protocol="TCP",
            event_type="TOR Exit Node Contact",
            severity="critical",
            status="flagged",
            created_at=now - timedelta(days=2),
        )
        old_match = SecurityEvent(
            id=f"ev-stale-{uuid.uuid4()}",
            timestamp=now - timedelta(days=15),
            source_ip="192.168.20.2",
            destination_ip="10.0.0.1",
            port=443,
            protocol="TCP",
            event_type="TOR Exit Node Contact",
            severity="critical",
            status="flagged",
            created_at=now - timedelta(days=15),
        )
        db_session.add_all([recent_match, old_match])
        db_session.commit()

        resp = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate?days_back=7"
        )
        assert resp.status_code == 200
        data = resp.json()

        assert data["events_scanned"] == 1
        assert data["match_count"] == 1
        assert [e["event_id"] for e in data["matched_events"]] == [recent_match.id]
        assert "days_back=7" in data["evaluation_notes"]

    def test_combined_limit_and_days_back_on_velocity_rule_is_read_only(
        self, analyst_client, db_session
    ):
        rule = _make_velocity_rule(db_session, code="CS-002")
        now = datetime.now(timezone.utc)

        ev_old = SecurityEvent(
            id=f"ev-vel-old-{uuid.uuid4()}",
            timestamp=now - timedelta(days=40),
            source_ip="198.51.100.1",
            destination_ip="10.0.0.1",
            port=22,
            protocol="SSH",
            event_type="SSH Brute-Force Attempt",
            severity="high",
            status="flagged",
            created_at=now - timedelta(days=40),
        )
        ev_in1 = SecurityEvent(
            id=f"ev-vel-1-{uuid.uuid4()}",
            timestamp=now - timedelta(days=2),
            source_ip="198.51.100.2",
            destination_ip="10.0.0.1",
            port=22,
            protocol="SSH",
            event_type="SSH Brute-Force Attempt",
            severity="high",
            status="flagged",
            created_at=now - timedelta(days=2),
        )
        ev_in2 = SecurityEvent(
            id=f"ev-vel-2-{uuid.uuid4()}",
            timestamp=now - timedelta(days=1),
            source_ip="198.51.100.3",
            destination_ip="10.0.0.1",
            port=22,
            protocol="SSH",
            event_type="SSH Brute-Force Attempt",
            severity="high",
            status="flagged",
            created_at=now - timedelta(days=1),
        )
        db_session.add_all([ev_old, ev_in1, ev_in2])
        db_session.commit()

        pre_incidents = db_session.query(Incident).count()
        pre_events = db_session.query(SecurityEvent).count()

        resp = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate?limit=1&days_back=30"
        )
        assert resp.status_code == 200
        data = resp.json()

        # Both limit=1 and days_back=30 apply, leaving only ev_in2 (-1 day)
        assert data["events_scanned"] == 1
        assert data["match_count"] == 1
        assert [e["event_id"] for e in data["matched_events"]] == [ev_in2.id]
        assert db_session.query(Incident).count() == pre_incidents
        assert db_session.query(SecurityEvent).count() == pre_events

    @pytest.mark.parametrize(
        "query_string",
        [
            "limit=0",
            "limit=-5",
            "limit=10001",
            "limit=abc",
            "days_back=0",
            "days_back=-1",
            "days_back=3651",
            "days_back=xyz",
        ],
    )
    def test_invalid_simulation_query_params_rejected(
        self, analyst_client, db_session, query_string
    ):
        rule = _make_signature_rule(db_session, code="CS-001")
        resp = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate?{query_string}"
        )
        assert resp.status_code == 422


# ===========================================================================
# TEST CLASS: Sigma YAML Export
# ===========================================================================

class TestSigmaExport:
    """Verify Sigma YAML export functionality, field presence, and error handling."""

    def test_sigma_export_contains_required_fields(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")

        response = analyst_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        assert response.status_code == 200
        data = response.json()

        assert data["rule_id"] == rule.id
        assert data["rule_code"] == rule.code
        assert data["sigma_yaml"]

        # Parse the YAML and verify required Sigma fields
        sigma_doc = yaml.safe_load(data["sigma_yaml"])
        assert "title" in sigma_doc
        assert "id" in sigma_doc
        assert "status" in sigma_doc
        assert "description" in sigma_doc
        assert "logsource" in sigma_doc
        assert "detection" in sigma_doc
        assert "level" in sigma_doc

        # Verify detection section has selection and condition
        assert "selection" in sigma_doc["detection"]
        assert "condition" in sigma_doc["detection"]
        assert sigma_doc["detection"]["condition"] == "selection"

        # Verify logsource has at least category
        assert "category" in sigma_doc["logsource"]

    def test_sigma_id_is_deterministic_uuid5(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")

        response = analyst_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        sigma_doc = yaml.safe_load(response.json()["sigma_yaml"])

        expected_id = str(uuid.uuid5(SIGMA_UUID_NAMESPACE, rule.code))
        assert sigma_doc["id"] == expected_id

    def test_sigma_level_matches_severity(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")

        response = analyst_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        sigma_doc = yaml.safe_load(response.json()["sigma_yaml"])
        assert sigma_doc["level"] == "critical"

    def test_special_characters_are_safely_serialized(self, analyst_client, db_session):
        rule = _make_rule_with_special_chars(db_session)

        response = analyst_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        assert response.status_code == 200
        data = response.json()

        # YAML should be parseable
        sigma_doc = yaml.safe_load(data["sigma_yaml"])
        assert sigma_doc is not None

        # Null bytes, newlines, and tabs should be cleaned
        assert "\x00" not in sigma_doc.get("description", "")
        assert "\n" not in sigma_doc.get("description", "")
        assert "\t" not in sigma_doc.get("description", "")

        # XSS payload should be preserved as text but safely serialized in YAML
        assert "script" in sigma_doc.get("title", "").lower()

    def test_unsupported_sigma_export_returns_422(self, analyst_client, db_session):
        rule = _make_velocity_rule(db_session, code="CS-002")

        response = analyst_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        assert response.status_code == 422
        detail = response.json()["detail"]
        assert "velocity" in detail.lower() or "threshold" in detail.lower()
        assert "cannot" in detail.lower() or "not" in detail.lower()

    def test_nonexistent_rule_sigma_returns_404(self, analyst_client):
        response = analyst_client.get(
            "/api/detection-rules/nonexistent-rule-id/sigma"
        )
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()

    def test_custom_rule_sigma_returns_422(self, analyst_client, db_session):
        rule = _make_custom_rule(db_session)

        response = analyst_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        assert response.status_code == 422
        assert "cannot" in response.json()["detail"].lower() or \
               "misleading" in response.json()["detail"].lower()


# ===========================================================================
# TEST CLASS: Audit Logging
# ===========================================================================

class TestSimulatorAuditLogging:
    """Verify audit trail creation with SHA-256 verification hashes."""

    def test_simulation_creates_audit_log_with_sha256(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")

        response = analyst_client.post(
            f"/api/detection-rules/{rule.id}/simulate"
        )
        assert response.status_code == 200

        # Query audit log for this simulation action
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == f"RULE_SIMULATION:{rule.code}")
            .order_by(AuditLog.timestamp.desc())
            .first()
        )
        assert audit is not None
        assert audit.target == f"Rule:{rule.id}"
        assert audit.status == "SUCCESS"
        assert audit.verification_hash is not None
        assert len(audit.verification_hash) == 64  # SHA-256 hex digest length
        # Verify it's a valid hex string
        int(audit.verification_hash, 16)

    def test_sigma_export_creates_audit_log_with_sha256(self, analyst_client, db_session):
        rule = _make_signature_rule(db_session, code="CS-001")

        response = analyst_client.get(
            f"/api/detection-rules/{rule.id}/sigma"
        )
        assert response.status_code == 200

        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == f"SIGMA_EXPORT:{rule.code}")
            .order_by(AuditLog.timestamp.desc())
            .first()
        )
        assert audit is not None
        assert audit.target == f"Rule:{rule.id}"
        assert audit.status == "SUCCESS"
        assert audit.verification_hash is not None
        assert len(audit.verification_hash) == 64
        # Verify it's a valid hex string
        int(audit.verification_hash, 16)

    def test_audit_hash_uses_sha256_algorithm(self, db_session):
        """Verify the compute_audit_hash function uses SHA-256."""
        test_hash = compute_audit_hash(
            "test-id", "operator", "ACTION", "target", "2026-01-01T00:00:00+00:00"
        )
        # SHA-256 always produces 64 hex characters
        assert len(test_hash) == 64
        # Verify it's deterministic
        assert test_hash == compute_audit_hash(
            "test-id", "operator", "ACTION", "target", "2026-01-01T00:00:00+00:00"
        )
        # Verify it matches direct hashlib computation
        raw = "test-id|operator|ACTION|target|2026-01-01T00:00:00+00:00".encode("utf-8")
        expected = hashlib.sha256(raw).hexdigest()
        assert test_hash == expected

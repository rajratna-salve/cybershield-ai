"""
CyberShield AI — Phase 04A Event Ingestion & Threat Detection Test Suite

Verifies:
1. Valid security event ingestion & persistence.
2. Port range validation and IP syntax rejection.
3. Optional fields handling & payload JSON normalization.
4. Benign event ingestion (saved with NO incident created).
5. Signature-based threat detection (CS-001 TOR, CS-004 Ransomware, etc.).
6. Velocity-based threat detection (CS-002 SSH Brute-Force threshold).
7. Multi-port reconnaissance scan detection (CS-012 Port Scan threshold).
8. Deduplication policy preventing duplicate incident spam for the same target asset.
9. Audit log creation with SHA-256 verification hash.
10. Compatibility with existing health, events, rules, incidents, and audit endpoints.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from app.models import AuditLog, DetectionRule, Incident, SecurityEvent


# Helper to seed a detection rule into the test session
def ensure_rule(db, code: str, name: str, severity: str = "critical", status: str = "active", mitre_id: str = "T1090", mitre_name: str = "Proxy"):
    rule = db.query(DetectionRule).filter(DetectionRule.code == code).first()
    if not rule:
        rule = DetectionRule(
            id=str(uuid.uuid4()),
            code=code,
            name=name,
            category="Test Category",
            mitre_id=mitre_id,
            mitre_name=mitre_name,
            severity=severity,
            status=status,
            threshold="Test threshold",
            description="Test rule description",
            triggers_count=0,
            created_at=datetime.now(timezone.utc),
        )
        db.add(rule)
        db.commit()
    return rule


class TestEventIngestionValidation:
    """Test validation boundaries for POST /api/events/ingest."""

    def test_valid_event_is_accepted_and_saved(self, client, db_session):
        payload = {
            "source_ip": "192.168.1.100",
            "destination_ip": "10.0.0.5",
            "port": 443,
            "protocol": "HTTPS",
            "event_type": "Normal Web Browsing",
            "severity": "low",
            "status": "allowed",
            "source_location": "US",
            "raw_payload": {"bytes": 1024, "uri": "/index.html"},
        }
        resp = client.post("/api/events/ingest", json=payload)
        assert resp.status_code == 201
        data = resp.json()

        assert data["status"] == "ingested"
        assert "id" in data["event"]
        assert data["event"]["source_ip"] == "192.168.1.100"
        assert data["event"]["destination_ip"] == "10.0.0.5"
        assert data["event"]["port"] == 443
        assert data["event"]["protocol"] == "HTTPS"
        assert data["matched_rules"] == []
        assert data["incident_created"] is None

        # Verify saved in database
        saved = db_session.get(SecurityEvent, data["event"]["id"])
        assert saved is not None
        assert saved.event_type == "Normal Web Browsing"

    def test_invalid_port_is_rejected(self, client):
        # Port 0 is invalid
        resp1 = client.post("/api/events/ingest", json={
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "port": 0,
            "protocol": "TCP",
            "event_type": "Test",
        })
        assert resp1.status_code == 422

        # Port 70000 is invalid
        resp2 = client.post("/api/events/ingest", json={
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "port": 70000,
            "protocol": "TCP",
            "event_type": "Test",
        })
        assert resp2.status_code == 422

    def test_invalid_ip_format_is_rejected(self, client):
        resp = client.post("/api/events/ingest", json={
            "source_ip": "not-an-ip-address",
            "destination_ip": "10.0.0.2",
            "port": 80,
            "protocol": "TCP",
            "event_type": "Test",
        })
        assert resp.status_code == 422
        assert "not a valid IPv4 or IPv6 address" in resp.text

    def test_invalid_ip_range_is_rejected(self, client):
        resp = client.post("/api/events/ingest", json={
            "source_ip": "999.999.999.999",
            "destination_ip": "10.0.0.2",
            "port": 80,
            "protocol": "TCP",
            "event_type": "Test",
        })
        assert resp.status_code == 422
        assert "not a valid IPv4 or IPv6 address" in resp.text

    def test_optional_fields_handled_correctly(self, client, db_session):
        minimal_payload = {
            "source_ip": "10.10.10.10",
            "destination_ip": "10.20.20.20",
            "port": 53,
            "protocol": "udp",
            "event_type": "Standard DNS Query",
        }
        resp = client.post("/api/events/ingest", json=minimal_payload)
        assert resp.status_code == 201
        data = resp.json()["event"]

        assert data["protocol"] == "UDP"  # Normalized to uppercase
        assert data["severity"] == "medium"  # Default fallback
        assert data["status"] == "flagged"  # Default fallback
        assert data["source_location"] is None
        assert data["raw_payload"] is None

    def test_invalid_request_creates_no_database_records(self, client, db_session):
        count_before = db_session.query(SecurityEvent).count()
        resp = client.post("/api/events/ingest", json={
            "source_ip": "invalid",
            "destination_ip": "10.0.0.1",
            "port": -5,
        })
        assert resp.status_code == 422
        count_after = db_session.query(SecurityEvent).count()
        assert count_after == count_before


class TestDeterministicThreatDetection:
    """Test deterministic rule evaluation and incident creation."""

    def test_benign_event_creates_no_incident(self, client, db_session):
        payload = {
            "source_ip": "192.168.1.50",
            "destination_ip": "10.0.0.15",
            "port": 443,
            "protocol": "TCP",
            "event_type": "Standard HTTPS Request",
        }
        resp = client.post("/api/events/ingest", json=payload)
        assert resp.status_code == 201
        data = resp.json()

        assert len(data["matched_rules"]) == 0
        assert data["incident_created"] is None
        assert data["audit_logged"] is False

    def test_matching_signature_event_triggers_rule_and_creates_incident(self, client, db_session):
        ensure_rule(db_session, "CS-001", "TOR_EXIT_CONTACT", "critical", "active", "T1090", "Proxy")

        payload = {
            "source_ip": "185.220.101.47",
            "destination_ip": "10.0.1.15",
            "port": 443,
            "protocol": "TCP",
            "event_type": "TOR Exit Node Contact",
        }
        resp = client.post("/api/events/ingest", json=payload)
        assert resp.status_code == 201
        data = resp.json()

        # Rule matched
        assert len(data["matched_rules"]) >= 1
        top_match = data["matched_rules"][0]
        assert top_match["rule_code"] == "CS-001"
        assert top_match["severity"] == "critical"
        assert top_match["mitre_id"] == "T1090"

        # Incident created
        incident = data["incident_created"]
        assert incident is not None
        assert incident["severity"] == "critical"
        assert incident["status"] == "new"
        assert "CS-001" in incident["title"]
        assert incident["affected_asset"] == "10.0.1.15:443"

        # Audit log created with verification hash
        assert data["audit_logged"] is True
        audit = db_session.query(AuditLog).filter(AuditLog.target == "10.0.1.15:443").first()
        assert audit is not None
        assert len(audit.verification_hash) == 64

    def test_disabled_rule_does_not_trigger(self, client, db_session):
        ensure_rule(db_session, "CS-004", "RANSOMWARE_C2_CALLBACK", "critical", status="disabled", mitre_id="T1486", mitre_name="Data Encrypted")

        payload = {
            "source_ip": "185.156.73.12",
            "destination_ip": "10.0.1.100",
            "port": 443,
            "protocol": "TCP",
            "event_type": "Ransomware C2 Callback",
        }
        resp = client.post("/api/events/ingest", json=payload)
        assert resp.status_code == 201
        data = resp.json()

        # Since rule is disabled, no match and no incident
        assert len(data["matched_rules"]) == 0
        assert data["incident_created"] is None

    def test_ssh_brute_force_velocity_threshold(self, client, db_session):
        """
        Verify SSH Brute Force triggers when >= 5 events occur from the same source IP.
        """
        ensure_rule(db_session, "CS-002", "SSH_BRUTE_FORCE", "critical", "active", "T1110", "Brute Force")
        src_ip = "203.0.113.88"
        dst_ip = "10.0.2.30"

        # Ingest 4 failed attempts (below threshold)
        for i in range(4):
            r = client.post("/api/events/ingest", json={
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "port": 22,
                "protocol": "SSH",
                "event_type": "SSH Authentication Attempt",
            })
            assert r.status_code == 201
            assert r.json()["incident_created"] is None

        # 5th attempt breaches threshold (>= 5)
        resp5 = client.post("/api/events/ingest", json={
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "port": 22,
            "protocol": "SSH",
            "event_type": "SSH Authentication Attempt",
        })
        assert resp5.status_code == 201
        data5 = resp5.json()

        assert len(data5["matched_rules"]) >= 1
        assert data5["matched_rules"][0]["rule_code"] == "CS-002"
        assert data5["incident_created"] is not None
        assert "CS-002" in data5["incident_created"]["title"]

    def test_horizontal_port_scan_detection(self, client, db_session):
        """
        Verify multi-port reconnaissance triggers when >= 5 distinct ports are hit.
        """
        ensure_rule(db_session, "CS-012", "PORT_SCAN_RECON", "high", "active", "T1046", "Network Service Discovery")
        src_ip = "198.51.100.99"
        dst_ip = "10.0.0.50"

        # Hit 4 distinct ports
        for p in [80, 443, 8080, 8443]:
            r = client.post("/api/events/ingest", json={
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "port": p,
                "protocol": "TCP",
                "event_type": "TCP Port Probe",
            })
            assert r.status_code == 201
            assert r.json()["incident_created"] is None

        # 5th distinct port (e.g. 3389) breaches threshold
        resp5 = client.post("/api/events/ingest", json={
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "port": 3389,
            "protocol": "TCP",
            "event_type": "TCP Port Probe",
        })
        assert resp5.status_code == 201
        data5 = resp5.json()

        assert len(data5["matched_rules"]) >= 1
        assert data5["matched_rules"][0]["rule_code"] == "CS-012"
        assert data5["incident_created"] is not None


class TestDeduplicationPolicy:
    """Verify deduplication prevents multiple incidents for identical target asset."""

    def test_repeated_rule_match_deduplicates_open_incident(self, client, db_session):
        ensure_rule(db_session, "CS-001", "TOR_EXIT_CONTACT", "critical", "active", "T1090", "Proxy")

        event_payload = {
            "source_ip": "185.220.101.9",
            "destination_ip": "10.0.1.75",
            "port": 443,
            "protocol": "TCP",
            "event_type": "TOR Exit Node Contact",
        }

        # First trigger creates Incident
        resp1 = client.post("/api/events/ingest", json=event_payload)
        assert resp1.status_code == 201
        inc1 = resp1.json()["incident_created"]
        assert inc1 is not None
        inc1_id = inc1["id"]
        assert inc1["events_count"] == 1

        # Second trigger on same asset within 2 hours deduplicates
        resp2 = client.post("/api/events/ingest", json=event_payload)
        assert resp2.status_code == 201
        inc2 = resp2.json()["incident_created"]
        assert inc2 is not None

        # Same incident ID returned, with incremented events_count
        assert inc2["id"] == inc1_id
        assert inc2["events_count"] == 2

        # Verify database has only 1 incident
        total_incidents = db_session.query(Incident).filter(Incident.affected_asset == "10.0.1.75:443").count()
        assert total_incidents == 1


class TestEndpointCompatibility:
    """Verify existing endpoints remain 100% operational after Phase 04A changes."""

    def test_health_endpoint_still_healthy(self, client):
        resp = client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
        assert resp.json()["database_status"] == "healthy"

    def test_events_list_and_detail_still_work(self, client):
        # Ingest an event
        r = client.post("/api/events/ingest", json={
            "source_ip": "10.1.1.1",
            "destination_ip": "10.1.1.2",
            "port": 80,
            "protocol": "TCP",
            "event_type": "HTTP Check",
        })
        evt_id = r.json()["event"]["id"]

        # List events
        list_resp = client.get("/api/events")
        assert list_resp.status_code == 200
        assert list_resp.json()["total"] >= 1

        # Detail
        detail_resp = client.get(f"/api/events/{evt_id}")
        assert detail_resp.status_code == 200
        assert detail_resp.json()["id"] == evt_id

    def test_rules_endpoints_still_work(self, client, db_session):
        ensure_rule(db_session, "CS-COMPAT", "COMPAT_RULE", "medium")
        resp = client.get("/api/detection-rules")
        assert resp.status_code == 200
        assert len(resp.json()) >= 1

    def test_incidents_endpoints_still_work(self, client, db_session):
        resp = client.get("/api/incidents")
        assert resp.status_code == 200
        stats_resp = client.get("/api/incidents/stats/summary")
        assert stats_resp.status_code == 200

    def test_audit_logs_endpoints_still_work(self, client):
        resp = client.get("/api/audit-logs")
        assert resp.status_code == 200


class TestEventIngestionAuthAndRBAC:
    """Verify POST /api/events/ingest enforces JWT authentication and analyst/admin RBAC."""

    _payload = {
        "source_ip": "192.168.1.50",
        "destination_ip": "10.0.0.10",
        "port": 443,
        "protocol": "HTTPS",
        "event_type": "Authorized Telemetry Check",
        "severity": "low",
        "status": "allowed",
    }

    def test_unauthenticated_ingest_rejected(self, unauthenticated_client):
        resp = unauthenticated_client.post("/api/events/ingest", json=self._payload)
        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate") == "Bearer"

    def test_viewer_ingest_forbidden(self, viewer_client):
        resp = viewer_client.post("/api/events/ingest", json=self._payload)
        assert resp.status_code == 403

    def test_analyst_ingest_authorized(self, analyst_client):
        resp = analyst_client.post("/api/events/ingest", json=self._payload)
        assert resp.status_code == 201
        assert resp.json()["status"] == "ingested"

    def test_admin_ingest_authorized(self, admin_client):
        resp = admin_client.post("/api/events/ingest", json=self._payload)
        assert resp.status_code == 201
        assert resp.json()["status"] == "ingested"

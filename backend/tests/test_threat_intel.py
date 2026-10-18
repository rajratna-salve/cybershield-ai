"""
CyberShield AI — Phase 07 Threat Intelligence & Detection Pipeline Test Suite

Verifies:
1. Authenticated listing of curated/simulated threat intelligence indicators.
2. Normalized threat intelligence lookup with defanged domain handling.
3. Strict authentication enforcement (401 on unauthenticated access).
4. Role-based access control (RBAC): viewer cannot create or update indicators (403 Forbidden).
5. Analyst and Admin can provision indicators and update status.
6. Audit log integrity with SHA-256 verification hash.
7. Event ingestion correlation with threat intelligence indicators.
8. Deduplication policy: repeated matching events increment events_count rather than creating duplicate incidents.
"""

import uuid
from datetime import datetime, timezone
import pytest

from app.models import AuditLog, Incident, SecurityEvent, ThreatIndicator
from app.routers.threat_intel import ensure_default_indicators


class TestThreatIntelligenceEndpoints:
    """Test /api/threat-intel/indicators and lookup endpoints."""

    def test_list_indicators_authenticated(self, analyst_client, db_session):
        ensure_default_indicators(db_session)
        response = analyst_client.get("/api/threat-intel/indicators")
        assert response.status_code == 200
        data = response.json()
        assert "items" in data
        assert data["total"] >= 5
        assert data["is_simulated"] is True
        # Verify simulated feed provenance is present
        for item in data["items"]:
            assert "Simulated" in item["source"]

    def test_filter_indicators_by_type(self, analyst_client, db_session):
        ensure_default_indicators(db_session)
        response = analyst_client.get("/api/threat-intel/indicators?indicator_type=ip")
        assert response.status_code == 200
        data = response.json()
        assert len(data["items"]) > 0
        for item in data["items"]:
            assert item["indicator_type"] == "ip"

    def test_lookup_matching_defanged_domain(self, analyst_client, db_session):
        ensure_default_indicators(db_session)
        # Query with defanged notation
        response = analyst_client.get("/api/threat-intel/lookup?query=telemetry-cdn-updates[.]top")
        assert response.status_code == 200
        data = response.json()
        assert data["found"] is True
        assert data["indicator"] is not None
        assert data["indicator"]["value"] == "telemetry-cdn-updates.top"
        assert "Volt Typhoon" in data["reputation_summary"]
        assert data["is_simulated"] is True

    def test_lookup_matching_ip(self, analyst_client, db_session):
        ensure_default_indicators(db_session)
        response = analyst_client.get("/api/threat-intel/lookup?query=185.220.101.42")
        assert response.status_code == 200
        data = response.json()
        assert data["found"] is True
        assert data["indicator"]["threat_score"] == 94
        assert "APT29" in data["indicator"]["adversary"]

    def test_lookup_non_matching_indicator(self, analyst_client, db_session):
        ensure_default_indicators(db_session)
        response = analyst_client.get("/api/threat-intel/lookup?query=benign-internal-server.local")
        assert response.status_code == 200
        data = response.json()
        assert data["found"] is False
        assert data["indicator"] is None
        assert "No matching malicious reputation records" in data["reputation_summary"]

    def test_unauthenticated_access_rejected_with_401(self, unauthenticated_client):
        resp_list = unauthenticated_client.get("/api/threat-intel/indicators")
        assert resp_list.status_code == 401

        resp_lookup = unauthenticated_client.get("/api/threat-intel/lookup?query=185.220.101.42")
        assert resp_lookup.status_code == 401

        resp_create = unauthenticated_client.post("/api/threat-intel/indicators", json={"indicator_type": "ip", "value": "1.1.1.1"})
        assert resp_create.status_code == 401


class TestThreatIntelligenceRBAC:
    """Test RBAC permissions for threat intelligence modifications."""

    def test_viewer_denied_creating_indicator(self, viewer_client):
        payload = {
            "indicator_type": "ip",
            "value": "198.51.100.99",
            "threat_score": 85,
            "adversary": "Test Actor",
        }
        response = viewer_client.post("/api/threat-intel/indicators", json=payload)
        assert response.status_code == 403
        assert "Access forbidden" in response.json()["detail"]

    def test_viewer_denied_updating_indicator_status(self, viewer_client, db_session):
        ensure_default_indicators(db_session)
        response = viewer_client.patch("/api/threat-intel/indicators/IOC-001/status", json={"status": "retired"})
        assert response.status_code == 403

    def test_analyst_can_create_and_update_indicator(self, analyst_client, db_session):
        unique_ip = f"198.51.100.{uuid.uuid4().hex[:3]}"
        payload = {
            "indicator_type": "ip",
            "value": unique_ip,
            "threat_score": 78,
            "adversary": "Simulated Scanner Cluster",
            "confidence": "High",
            "tags": "Scanner, Probe",
        }
        res = analyst_client.post("/api/threat-intel/indicators", json=payload)
        assert res.status_code == 201
        created = res.json()
        assert created["value"] == unique_ip
        ioc_id = created["id"]

        # Analyst updates status
        update_res = analyst_client.patch(
            f"/api/threat-intel/indicators/{ioc_id}/status",
            json={"status": "monitoring", "threat_score": 85},
        )
        assert update_res.status_code == 200
        assert update_res.json()["status"] == "monitoring"
        assert update_res.json()["threat_score"] == 85

        # Check audit trail was recorded with SHA-256
        audit_entry = (
            db_session.query(AuditLog)
            .filter(AuditLog.action.like(f"%{ioc_id}%"))
            .first()
        )
        assert audit_entry is not None
        assert len(audit_entry.verification_hash) == 64


class TestThreatIntelligenceDetectionAndDeduplication:
    """Test detection correlation and incident deduplication with threat intel."""

    def test_event_matching_ioc_triggers_incident(self, client, db_session):
        ensure_default_indicators(db_session)

        # Ingest an event with source_ip matching IOC-001 (185.220.101.42)
        target_asset = "10.0.99.15"
        payload = {
            "source_ip": "185.220.101.42",
            "source_location": "Simulated External Node",
            "destination_ip": target_asset,
            "port": 443,
            "protocol": "TCP",
            "event_type": "Simulated Ingress Telemetry",
            "severity": "medium",
            "status": "flagged",
            "raw_payload": {"bytes": 450},
        }

        res = client.post("/api/events/ingest", json=payload)
        assert res.status_code == 201
        data = res.json()
        assert len(data["matched_rules"]) > 0

        # Check rule match references threat intel
        ti_match = next((m for m in data["matched_rules"] if "TI-" in m["rule_code"]), None)
        assert ti_match is not None
        assert ti_match["rule_code"] == "TI-IOC-001"
        assert "Simulated Threat Intelligence Match" in ti_match["reason"]

        # Incident was created
        assert data["incident_created"] is not None
        inc_id = data["incident_created"]["id"]

        # Verify incident in database
        inc = db_session.get(Incident, inc_id)
        assert inc is not None
        assert inc.events_count == 1
        assert "TI-IOC-001" in inc.title

    def test_repeated_event_updates_existing_incident_deduplication(self, client, db_session):
        ensure_default_indicators(db_session)

        target_asset = "10.0.88.77"
        event_payload = {
            "source_ip": "185.220.101.42",
            "destination_ip": target_asset,
            "port": 8443,
            "protocol": "HTTPS",
            "event_type": "Simulated Ingress Telemetry",
            "severity": "high",
            "status": "flagged",
            "raw_payload": {"attempt": 1},
        }

        # First ingestion -> creates incident
        res1 = client.post("/api/events/ingest", json=event_payload)
        assert res1.status_code == 201
        data1 = res1.json()
        first_incident_id = data1["incident_created"]["id"]

        # Second ingestion with identical asset & matching IOC -> must deduplicate
        event_payload2 = {
            "source_ip": "185.220.101.42",
            "destination_ip": target_asset,
            "port": 8443,
            "protocol": "HTTPS",
            "event_type": "Simulated Ingress Telemetry",
            "severity": "high",
            "status": "flagged",
            "raw_payload": {"attempt": 2},
        }
        res2 = client.post("/api/events/ingest", json=event_payload2)
        assert res2.status_code == 201
        data2 = res2.json()

        # Deduplication must return the SAME incident ID with incremented count
        assert data2["incident_created"]["id"] == first_incident_id
        db_session.expire_all()
        updated_inc = db_session.get(Incident, first_incident_id)
        assert updated_inc.events_count >= 2

        # Verify no duplicate incident was created for this target asset
        all_incidents = (
            db_session.query(Incident)
            .filter(Incident.affected_asset.like(f"{target_asset}%"))
            .all()
        )
        assert len(all_incidents) == 1

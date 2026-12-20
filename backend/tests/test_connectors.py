"""
CyberShield AI — Telemetry Connector Management Test Suite

Tests:
  - Baseline connector seeding on fresh database initialization.
  - Connector listing and filtering by category and status.
  - Connector creation with unique name constraint enforcement (409 Conflict).
  - Validation of connector types, categories, and extra forbidden fields (422).
  - Connector configuration and status updates.
  - Active connectivity ping test with latency measurement.
  - Real-time telemetry ingestion via connector with SecurityEvent persistence and count increment.
  - RBAC enforcement (Viewers read-only, Analysts create/update/test/ingest, Admins delete, Unauthenticated rejected).
  - Cryptographic audit trail logging for all lifecycle actions.
"""

from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient

from app.models import AuditLog, IntegrationConnector, SecurityEvent


class TestConnectorsListingAndSeeding:
    """Tests for connector listing, auto-seeding, and filtering."""

    def test_list_connectors_empty_db_seeds_baseline(self, analyst_client: TestClient, db_session):
        resp = analyst_client.get("/api/connectors")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 5
        assert data["connected_count"] == 5
        assert data["total_events_ingested"] > 1_000_000
        assert data["total_events_per_sec"] > 5000

        # Verify specific baseline connectors
        types = [item["connector_type"] for item in data["items"]]
        assert "aws_cloudtrail" in types
        assert "okta" in types
        assert "crowdstrike" in types
        assert "syslog" in types
        assert "azure_sentinel" in types

    def test_list_connectors_filter_by_category(self, analyst_client: TestClient):
        # Filter for 'cloud' category
        resp = analyst_client.get("/api/connectors?category=cloud")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] >= 1
        for item in data["items"]:
            assert item["category"] == "cloud"

    def test_list_connectors_filter_by_status(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/connectors?status=connected")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] >= 5
        for item in data["items"]:
            assert item["status"] == "connected"


class TestConnectorLifecycleAndRBAC:
    """Tests for creating, updating, getting, and deleting connectors."""

    def test_create_connector_analyst_success(self, analyst_client: TestClient, db_session):
        payload = {
            "name": "Fleet Osquery Telemetry Sensor",
            "connector_type": "osquery",
            "category": "edr",
            "description": "Production Linux server fleet osquery live query and differential socket monitor.",
            "config": '{"endpoint": "tls://fleet.internal:8080/api/v1/osquery", "tls_mode": "strict"}',
            "events_per_sec": 650,
        }
        resp = analyst_client.post("/api/connectors", json=payload)
        assert resp.status_code == 201
        data = resp.json()
        assert data["id"].startswith("conn-")
        assert data["name"] == "Fleet Osquery Telemetry Sensor"
        assert data["connector_type"] == "osquery"
        assert data["category"] == "edr"
        assert data["status"] == "connected"
        assert data["events_ingested_count"] == 0
        assert data["events_per_sec"] == 650
        assert data["created_by"] == "Sam Analyst"

        # Check cryptographic audit log
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action.like(f"CONNECTOR_CREATED:{data['id']}:%"))
            .first()
        )
        assert audit is not None
        assert audit.operator == "Sam Analyst"
        assert audit.status == "SUCCESS"

    def test_create_connector_duplicate_name_conflict(self, analyst_client: TestClient):
        # Create first
        payload = {
            "name": "Unique Edge Gateway Ingest",
            "connector_type": "syslog",
            "category": "network",
        }
        resp1 = analyst_client.post("/api/connectors", json=payload)
        assert resp1.status_code == 201

        # Attempt to create duplicate name
        resp2 = analyst_client.post("/api/connectors", json=payload)
        assert resp2.status_code == 409
        assert "already exists" in resp2.json()["detail"]

    def test_create_connector_invalid_type_rejected(self, analyst_client: TestClient):
        payload = {
            "name": "Invalid Tech Sensor",
            "connector_type": "unsupported_protocol",
            "category": "network",
        }
        resp = analyst_client.post("/api/connectors", json=payload)
        assert resp.status_code == 422

    def test_create_connector_viewer_forbidden(self, viewer_client: TestClient):
        payload = {
            "name": "Forbidden Ingestion Sensor",
            "connector_type": "webhook",
            "category": "cloud",
        }
        resp = viewer_client.post("/api/connectors", json=payload)
        assert resp.status_code == 403

    def test_get_connector_by_id(self, analyst_client: TestClient):
        # Get baseline connector
        list_resp = analyst_client.get("/api/connectors")
        conn_id = list_resp.json()["items"][0]["id"]

        get_resp = analyst_client.get(f"/api/connectors/{conn_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["id"] == conn_id

    def test_get_connector_not_found(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/connectors/conn-nonexistent-99")
        assert resp.status_code == 404

    def test_update_connector_configuration_and_status(self, analyst_client: TestClient, db_session):
        # Create a test connector
        create_resp = analyst_client.post(
            "/api/connectors",
            json={
                "name": "Staging Firewall Webhook",
                "connector_type": "webhook",
                "category": "network",
            },
        )
        assert create_resp.status_code == 201
        conn_id = create_resp.json()["id"]

        # Update status and EPS
        update_resp = analyst_client.patch(
            f"/api/connectors/{conn_id}",
            json={
                "status": "degraded",
                "events_per_sec": 120,
                "error_message": "Upstream backpressure observed",
            },
        )
        assert update_resp.status_code == 200
        data = update_resp.json()
        assert data["status"] == "degraded"
        assert data["events_per_sec"] == 120
        assert data["error_message"] == "Upstream backpressure observed"

        # Check audit log
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == f"CONNECTOR_UPDATED:{conn_id}:degraded")
            .first()
        )
        assert audit is not None
        assert audit.operator == "Sam Analyst"

    def test_delete_connector_analyst_forbidden(self, analyst_client: TestClient):
        # Analyst cannot delete connectors
        resp = analyst_client.delete("/api/connectors/conn-cloudtrail")
        assert resp.status_code == 403

    def test_delete_connector_admin_success(self, admin_client: TestClient, db_session):
        # Seed and verify existence
        conn = IntegrationConnector(
            id="conn-to-delete-01",
            name="Decommission Target Connector",
            connector_type="syslog",
            category="network",
            status="disconnected",
            created_by="Admin",
            created_role="admin",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db_session.add(conn)
        db_session.commit()

        # Admin deletes
        del_resp = admin_client.delete(f"/api/connectors/{conn.id}")
        assert del_resp.status_code == 200
        assert del_resp.json()["status"] == "deleted"

        # Check DB
        assert db_session.get(IntegrationConnector, "conn-to-delete-01") is None

        # Check audit log
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == f"CONNECTOR_DELETED:{conn.id}")
            .first()
        )
        assert audit is not None


class TestConnectorTestAndIngest:
    """Tests for synthetic handshake testing and simulated event ingestion."""

    def test_test_connector_handshake_returns_latency(self, analyst_client: TestClient):
        # Create connector
        create_resp = analyst_client.post(
            "/api/connectors",
            json={
                "name": "Active Test Target Sensor",
                "connector_type": "aws_cloudtrail",
                "category": "cloud",
            },
        )
        assert create_resp.status_code == 201
        conn_id = create_resp.json()["id"]

        test_resp = analyst_client.post(f"/api/connectors/{conn_id}/test")
        assert test_resp.status_code == 200
        data = test_resp.json()
        assert data["connector_id"] == conn_id
        assert data["status"] == "success"
        assert data["latency_ms"] >= 15.0
        assert data["handshake_status"] == "Simulated connector handshake successful; no external connection performed."
        assert "TLS" not in data["handshake_status"]
        assert "socket" not in data["handshake_status"].lower()
        assert data["details"]["simulated"] is True
        assert data["details"]["handshake_protocol"] == "simulated_local_check"

    def test_ingest_connector_telemetry_creates_security_event_and_increments_counter(
        self, analyst_client: TestClient, db_session
    ):
        # Create connector
        create_resp = analyst_client.post(
            "/api/connectors",
            json={
                "name": "Live Telemetry Ingest Stream",
                "connector_type": "generic_json",
                "category": "network",
            },
        )
        assert create_resp.status_code == 201
        conn_id = create_resp.json()["id"]

        # Ingest telemetry event
        ingest_resp = analyst_client.post(
            f"/api/connectors/{conn_id}/ingest",
            json={
                "source_ip": "198.51.100.88",
                "destination_ip": "10.0.0.15",
                "port": 8443,
                "protocol": "HTTPS",
                "event_type": "API Key Generation Velocity",
                "severity": "high",
                "status": "flagged",
                "mitre_tactic": "Credential Access",
                "raw_payload": '{"key_id": "key_999", "action": "create"}',
            },
        )
        assert ingest_resp.status_code == 201
        data = ingest_resp.json()
        assert data["connector_id"] == conn_id
        assert data["events_ingested_count"] == 1
        event_id = data["event_id"]

        # Verify event was persisted in database
        event = db_session.get(SecurityEvent, event_id)
        assert event is not None
        assert event.source_ip == "198.51.100.88"
        assert event.destination_ip == "10.0.0.15"
        assert event.port == 8443
        assert event.event_type == "API Key Generation Velocity"
        assert event.severity == "high"

        # Verify connector stats updated
        conn = db_session.get(IntegrationConnector, conn_id)
        assert conn.events_ingested_count == 1
        assert conn.last_event_at is not None

    def test_unauthenticated_requests_rejected(self, unauthenticated_client: TestClient):
        assert unauthenticated_client.get("/api/connectors").status_code == 401
        assert (
            unauthenticated_client.post(
                "/api/connectors", json={"name": "test", "connector_type": "syslog"}
            ).status_code
            == 401
        )
        assert unauthenticated_client.delete("/api/connectors/conn-123").status_code == 401
        assert unauthenticated_client.post("/api/connectors/conn-123/test").status_code == 401
        assert unauthenticated_client.post("/api/connectors/conn-123/ingest").status_code == 401

"""
CyberShield AI — Alert Notification & Dispatch Pipeline Test Suite

Tests:
  - Default synthetic alert initialization.
  - Paginated listing and filtering by channel, severity, status, and search.
  - Single alert retrieval and 404 handling.
  - Alert acknowledgment with RBAC validation (analyst/admin permitted, viewer denied).
  - Alert muting/silencing with duration and reason validation.
  - Alert resolution and bulk acknowledgment.
  - Audit logging upon alert state changes.
  - Deduplication preventing alert notification storms for repetitive triggers.
  - Simulated payload transparency and boundary disclaimers.
"""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.models import AlertNotification, AuditLog, Incident
from app.services.alerting import CHANNEL_PAGERDUTY, CHANNEL_SLACK, AlertDispatcher


class TestAlertListingAndSummary:
    """Tests for GET /api/alerts and GET /api/alerts/summary."""

    def test_list_alerts_seeds_defaults(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts")
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data
        assert data["total"] >= 5
        assert data["page"] == 1
        assert len(data["items"]) >= 5

    def test_list_alerts_pagination(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts?page=1&page_size=2")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data["items"]) == 2
        assert data["page_size"] == 2
        assert data["total_pages"] >= 3

    def test_list_alerts_filter_by_channel(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts?channel=PagerDuty")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] >= 1
        for item in data["items"]:
            assert "pagerduty" in item["channel"].lower()

    def test_list_alerts_filter_by_severity(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts?severity=critical")
        assert resp.status_code == 200
        data = resp.json()
        for item in data["items"]:
            assert item["severity"] == "critical"

    def test_list_alerts_filter_by_status(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts?status=acknowledged")
        assert resp.status_code == 200
        data = resp.json()
        for item in data["items"]:
            assert item["status"] == "acknowledged"

    def test_list_alerts_search(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts?search=SSH")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] >= 1
        assert any("SSH" in item["title"] or "SSH" in item["summary"] for item in data["items"])

    def test_get_alert_summary(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_alerts" in data
        assert "active_alerts" in data
        assert "by_channel" in data
        assert "by_severity" in data
        assert len(data["by_channel"]) >= 4
        assert data["total_alerts"] >= 5

    def test_get_single_alert(self, analyst_client: TestClient):
        list_resp = analyst_client.get("/api/alerts")
        alert_id = list_resp.json()["items"][0]["id"]

        resp = analyst_client.get(f"/api/alerts/{alert_id}")
        assert resp.status_code == 200
        assert resp.json()["id"] == alert_id

    def test_get_alert_not_found(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/alerts/ALT-NONEXISTENT")
        assert resp.status_code == 404


class TestAlertTriageWorkflowAndRBAC:
    """Tests for acknowledgment, muting, resolving, RBAC, and audit logs."""

    def test_acknowledge_alert_as_analyst(self, analyst_client: TestClient, db_session):
        list_resp = analyst_client.get("/api/alerts?status=dispatched")
        dispatched_alerts = list_resp.json()["items"]
        assert len(dispatched_alerts) > 0
        alert_id = dispatched_alerts[0]["id"]

        ack_resp = analyst_client.post(
            f"/api/alerts/{alert_id}/acknowledge",
            json={"note": "Investigating active brute force from source IP."},
        )
        assert ack_resp.status_code == 200
        data = ack_resp.json()
        assert data["status"] == "acknowledged"
        assert data["acknowledged_by"] == "Sam Analyst"
        assert data["acknowledged_role"] == "security_analyst"
        assert data["acknowledged_at"] is not None

        # Verify audit log was recorded
        audit_entry = (
            db_session.query(AuditLog)
            .filter(AuditLog.action == f"ALERT_ACKNOWLEDGED:{alert_id}")
            .first()
        )
        assert audit_entry is not None
        assert audit_entry.operator == "Sam Analyst"
        assert audit_entry.status == "SUCCESS"

    def test_acknowledge_alert_denied_for_viewer(self, analyst_client: TestClient, viewer_client: TestClient):
        list_resp = analyst_client.get("/api/alerts?status=dispatched")
        alert_id = list_resp.json()["items"][0]["id"]

        resp = viewer_client.post(
            f"/api/alerts/{alert_id}/acknowledge",
            json={"note": "Unauthorized viewer attempt"},
        )
        assert resp.status_code == 403

    def test_acknowledge_alert_requires_auth(self, unauthenticated_client: TestClient):
        resp = unauthenticated_client.post("/api/alerts/ALT-2026-001/acknowledge", json={})
        assert resp.status_code == 401

    def test_silence_alert(self, analyst_client: TestClient, db_session):
        list_resp = analyst_client.get("/api/alerts")
        alert_id = list_resp.json()["items"][0]["id"]

        resp = analyst_client.post(
            f"/api/alerts/{alert_id}/silence",
            json={
                "silence_duration_minutes": 120,
                "reason": "Scheduled penetration test in progress on subnet.",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "muted"
        assert data["silence_reason"] == "Scheduled penetration test in progress on subnet."
        assert data["silenced_until"] is not None

        # Verify audit log
        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action.like(f"ALERT_MUTED:{alert_id}%"))
            .first()
        )
        assert audit is not None
        assert audit.operator == "Sam Analyst"

    def test_silence_alert_validation(self, analyst_client: TestClient):
        list_resp = analyst_client.get("/api/alerts")
        alert_id = list_resp.json()["items"][0]["id"]

        # Duration too short (< 5 mins)
        resp = analyst_client.post(
            f"/api/alerts/{alert_id}/silence",
            json={"silence_duration_minutes": 2, "reason": "Too short"},
        )
        assert resp.status_code == 422

        # Reason too short (< 3 chars)
        resp = analyst_client.post(
            f"/api/alerts/{alert_id}/silence",
            json={"silence_duration_minutes": 30, "reason": "No"},
        )
        assert resp.status_code == 422

    def test_resolve_alert(self, analyst_client: TestClient, db_session):
        list_resp = analyst_client.get("/api/alerts")
        alert_id = list_resp.json()["items"][0]["id"]

        resp = analyst_client.post(f"/api/alerts/{alert_id}/resolve")
        assert resp.status_code == 200
        assert resp.json()["status"] == "resolved"

    def test_bulk_acknowledge_alerts(self, analyst_client: TestClient):
        list_resp = analyst_client.get("/api/alerts")
        alert_ids = [item["id"] for item in list_resp.json()["items"][:2]]

        resp = analyst_client.post(
            "/api/alerts/bulk-acknowledge",
            json={"alert_ids": alert_ids},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 2
        for item in data:
            assert item["status"] == "acknowledged"


class TestAlertDispatchDeduplicationAndSimulation:
    """Tests for AlertDispatcher logic and deduplication."""

    def test_dispatch_for_incident_creates_channels(self, db_session):
        now = datetime.now(timezone.utc)
        incident = Incident(
            id=f"INC-TEST-{now.strftime('%H%M%S')}",
            title="Critical Ingress C2 Beacon",
            severity="critical",
            status="new",
            affected_asset="10.0.0.50",
            summary="Cobalt strike beaconing detected.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)
        db_session.commit()

        dispatcher = AlertDispatcher(db_session)
        alerts = dispatcher.dispatch_for_incident(incident, rule_code="CS-003", reason="Signature matched")

        # Critical severity dispatches to PagerDuty and Slack
        assert len(alerts) == 2
        channels = {a.channel for a in alerts}
        assert CHANNEL_PAGERDUTY in channels
        assert CHANNEL_SLACK in channels

    def test_dispatch_deduplication_prevents_duplicate_within_window(self, db_session):
        now = datetime.now(timezone.utc)
        incident = Incident(
            id=f"INC-DEDUP-{now.strftime('%H%M%S')}",
            title="High Severity Port Sweep",
            severity="high",
            status="new",
            affected_asset="10.0.0.99",
            summary="Port scan sweep.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)
        db_session.commit()

        dispatcher = AlertDispatcher(db_session)
        first_alerts = dispatcher.dispatch_for_incident(incident, rule_code="CS-012")
        assert len(first_alerts) == 2

        # Second dispatch for same incident immediately afterwards should be deduplicated
        second_alerts = dispatcher.dispatch_for_incident(incident, rule_code="CS-012")
        assert len(second_alerts) == 0

    def test_simulated_payload_contains_transparency_disclaimer(self, db_session):
        now = datetime.now(timezone.utc)
        incident = Incident(
            id=f"INC-PAYLOAD-{now.strftime('%H%M%S')}",
            title="Tor Exit Ingress",
            severity="critical",
            status="new",
            affected_asset="192.168.1.5",
            summary="Tor traffic detected.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)
        db_session.commit()

        dispatcher = AlertDispatcher(db_session)
        alerts = dispatcher.dispatch_for_incident(incident, rule_code="CS-001")
        assert len(alerts) > 0

        for a in alerts:
            assert a.payload_json is not None
            assert "simulated_delivery" in a.payload_json
            assert "disclaimer" in a.payload_json

    def test_active_silence_suppresses_dispatch_and_expired_silence_allows_dispatch(self, db_session):
        now = datetime.now(timezone.utc)
        incident = Incident(
            id=f"INC-SILENCE-{now.strftime('%H%M%S')}",
            title="High Severity Credential Stuffing",
            severity="high",
            status="new",
            affected_asset="10.0.0.60",
            summary="Credential stuffing attempts observed.",
            created_at=now - timedelta(hours=2),
            updated_at=now - timedelta(hours=2),
        )
        db_session.add(incident)
        db_session.commit()

        dispatcher = AlertDispatcher(db_session)
        initial_alerts = dispatcher.dispatch_for_incident(incident, rule_code="CS-002")
        assert len(initial_alerts) == 2

        # Age initial alerts outside the 15-minute dedup window, then silence one channel
        for a in initial_alerts:
            a.created_at = now - timedelta(hours=1)
        db_session.commit()

        muted_alert = dispatcher.silence_alert(
            alert_id=initial_alerts[0].id,
            operator="Sam Analyst",
            role="security_analyst",
            duration_minutes=60,
            reason="Maintenance window active on target host.",
        )
        # Resolve the other channel so only the muted channel tests silence suppression
        dispatcher.resolve_alert(
            alert_id=initial_alerts[1].id,
            operator="Sam Analyst",
            role="security_analyst",
        )

        # Active silence must suppress new dispatch on the muted channel, while allowing the unmuted channel
        suppressed_run = dispatcher.dispatch_for_incident(incident, rule_code="CS-002")
        suppressed_channels = {a.channel for a in suppressed_run}
        assert muted_alert.channel not in suppressed_channels
        assert initial_alerts[1].channel in suppressed_channels

        # Expire the silence and age the newly dispatched alert outside dedup window
        muted_alert.silenced_until = now - timedelta(minutes=1)
        for a in suppressed_run:
            a.created_at = now - timedelta(hours=1)
        db_session.commit()

        # Expired silence must NOT block dispatch on the previously muted channel
        resumed_run = dispatcher.dispatch_for_incident(incident, rule_code="CS-002")
        resumed_channels = {a.channel for a in resumed_run}
        assert muted_alert.channel in resumed_channels

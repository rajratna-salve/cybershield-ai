"""
CyberShield AI — Backend Automated Tests (Phase 02)

Uses pytest + FastAPI TestClient with a per-test in-memory SQLite database
so tests are fully isolated and require no external services.

Run from the backend/ directory (with .venv active):
    pytest tests/ -v
"""

import hashlib
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event as sa_event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models import AuditLog, DetectionRule, Incident, SecurityEvent


# Fixtures are provided by conftest.py



# ---------------------------------------------------------------------------
# Factories — helpers to insert rows for testing
# ---------------------------------------------------------------------------
def make_event(db, **kwargs) -> SecurityEvent:
    defaults = dict(
        id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc),
        source_ip="192.0.2.1",
        destination_ip="10.0.0.1",
        port=443,
        protocol="TCP",
        event_type="Test Event",
        severity="high",
        status="flagged",
    )
    defaults.update(kwargs)
    obj = SecurityEvent(**defaults)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def make_rule(db, **kwargs) -> DetectionRule:
    defaults = dict(
        id=str(uuid.uuid4()),
        code=f"CS-T{uuid.uuid4().hex[:4].upper()}",
        name="Test Rule",
        category="Network",
        mitre_id="T9999",
        mitre_name="Test Technique",
        severity="medium",
        status="active",
        threshold=">= 5 events",
        description="Automated test detection rule.",
        triggers_count=0,
    )
    defaults.update(kwargs)
    obj = DetectionRule(**defaults)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def make_incident(db, **kwargs) -> Incident:
    defaults = dict(
        id=str(uuid.uuid4()),
        title="Test Incident",
        severity="high",
        status="new",
        affected_asset="test-host-01",
        events_count=1,
        summary="Automated test incident.",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    defaults.update(kwargs)
    obj = Incident(**defaults)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def make_audit_log(db, **kwargs) -> AuditLog:
    defaults = dict(
        id=str(uuid.uuid4()),
        operator="Rajratna",
        role="Project Owner",
        action="TEST_ACTION",
        target="test-target",
        ip_address="10.0.0.1",
        status="SUCCESS",
        verification_hash=hashlib.sha256(b"test").hexdigest(),
        timestamp=datetime.now(timezone.utc),
    )
    defaults.update(kwargs)
    obj = AuditLog(**defaults)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


# ===========================================================================
# Tests: Health
# ===========================================================================
class TestHealth:
    def test_health_returns_200(self, client):
        resp = client.get("/api/health")
        assert resp.status_code == 200

    def test_health_has_required_fields(self, client):
        data = client.get("/api/health").json()
        for field in ("status", "app_name", "version", "environment", "database_status", "timestamp"):
            assert field in data, f"Missing field: {field}"

    def test_health_database_is_healthy(self, client):
        data = client.get("/api/health").json()
        assert data["database_status"] == "healthy"

    def test_root_returns_service_info(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert "service" in resp.json()


# ===========================================================================
# Tests: Security Events
# ===========================================================================
class TestSecurityEvents:
    def test_list_events_empty(self, client):
        resp = client.get("/api/events")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0
        assert data["items"] == []

    def test_list_events_returns_inserted_row(self, client, db_session):
        make_event(db_session, event_type="Test Intrusion", severity="critical")
        resp = client.get("/api/events")
        assert resp.status_code == 200
        assert resp.json()["total"] == 1
        assert resp.json()["items"][0]["event_type"] == "Test Intrusion"

    def test_list_events_filter_by_severity(self, client, db_session):
        make_event(db_session, severity="critical")
        make_event(db_session, severity="low")
        resp = client.get("/api/events?severity=critical")
        data = resp.json()
        assert data["total"] == 1
        assert data["items"][0]["severity"] == "critical"

    def test_list_events_filter_by_status(self, client, db_session):
        make_event(db_session, status="blocked")
        make_event(db_session, status="allowed")
        resp = client.get("/api/events?status=blocked")
        assert resp.json()["total"] == 1

    def test_list_events_search_source_ip(self, client, db_session):
        make_event(db_session, source_ip="10.1.2.3")
        make_event(db_session, source_ip="192.168.0.1")
        resp = client.get("/api/events?search=10.1.2.3")
        assert resp.json()["total"] == 1

    def test_list_events_pagination(self, client, db_session):
        for i in range(5):
            make_event(db_session, source_ip=f"10.0.0.{i + 1}")
        resp = client.get("/api/events?page=1&page_size=2")
        data = resp.json()
        assert data["total"] == 5
        assert len(data["items"]) == 2
        assert data["total_pages"] == 3

    def test_get_event_by_id(self, client, db_session):
        ev = make_event(db_session, event_type="Target Event")
        resp = client.get(f"/api/events/{ev.id}")
        assert resp.status_code == 200
        assert resp.json()["id"] == ev.id

    def test_get_event_not_found(self, client):
        resp = client.get(f"/api/events/{uuid.uuid4()}")
        assert resp.status_code == 404


# ===========================================================================
# Tests: Detection Rules
# ===========================================================================
class TestDetectionRules:
    def test_list_rules_empty(self, client):
        resp = client.get("/api/detection-rules")
        assert resp.status_code == 200
        assert resp.json() == []

    def test_list_rules_returns_row(self, client, db_session):
        make_rule(db_session, name="SSH Brute Force")
        resp = client.get("/api/detection-rules")
        assert len(resp.json()) == 1
        assert resp.json()[0]["name"] == "SSH Brute Force"

    def test_list_rules_filter_severity(self, client, db_session):
        make_rule(db_session, severity="critical")
        make_rule(db_session, severity="low")
        resp = client.get("/api/detection-rules?severity=critical")
        assert len(resp.json()) == 1
        assert resp.json()[0]["severity"] == "critical"

    def test_list_rules_filter_status(self, client, db_session):
        make_rule(db_session, status="active")
        make_rule(db_session, status="disabled")
        resp = client.get("/api/detection-rules?status=disabled")
        assert len(resp.json()) == 1

    def test_get_rule_by_id(self, client, db_session):
        rule = make_rule(db_session, name="C2 Beacon")
        resp = client.get(f"/api/detection-rules/{rule.id}")
        assert resp.status_code == 200
        assert resp.json()["name"] == "C2 Beacon"

    def test_get_rule_not_found(self, client):
        resp = client.get(f"/api/detection-rules/{uuid.uuid4()}")
        assert resp.status_code == 404


# ===========================================================================
# Tests: Incidents
# ===========================================================================
class TestIncidents:
    def test_list_incidents_empty(self, client):
        resp = client.get("/api/incidents")
        assert resp.status_code == 200
        assert resp.json() == []

    def test_list_incidents_returns_row(self, client, db_session):
        make_incident(db_session, title="Ransomware Attack")
        resp = client.get("/api/incidents")
        assert len(resp.json()) == 1
        assert resp.json()[0]["title"] == "Ransomware Attack"

    def test_list_incidents_filter_severity(self, client, db_session):
        make_incident(db_session, severity="critical")
        make_incident(db_session, severity="low")
        resp = client.get("/api/incidents?severity=critical")
        assert len(resp.json()) == 1

    def test_incident_stats_summary(self, client, db_session):
        make_incident(db_session, status="new")
        make_incident(db_session, status="new")
        make_incident(db_session, status="resolved")
        resp = client.get("/api/incidents/stats/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert data["new"] == 2
        assert data["resolved"] == 1

    def test_get_incident_by_id(self, client, db_session):
        inc = make_incident(db_session, title="Target Incident")
        resp = client.get(f"/api/incidents/{inc.id}")
        assert resp.status_code == 200
        assert resp.json()["title"] == "Target Incident"

    def test_get_incident_not_found(self, client):
        resp = client.get(f"/api/incidents/{uuid.uuid4()}")
        assert resp.status_code == 404


# ===========================================================================
# Tests: Audit Logs
# ===========================================================================
class TestAuditLogs:
    def test_list_audit_logs_empty(self, client):
        resp = client.get("/api/audit-logs")
        assert resp.status_code == 200
        assert resp.json()["total"] == 0

    def test_list_audit_logs_returns_row(self, client, db_session):
        make_audit_log(db_session, action="INCIDENT_ASSIGN")
        resp = client.get("/api/audit-logs")
        assert resp.json()["total"] == 1
        assert resp.json()["items"][0]["action"] == "INCIDENT_ASSIGN"

    def test_audit_logs_filter_operator(self, client, db_session):
        make_audit_log(db_session, operator="Rajratna")
        make_audit_log(db_session, operator="System")
        resp = client.get("/api/audit-logs?operator=Rajratna")
        assert resp.json()["total"] == 1

    def test_audit_logs_filter_action(self, client, db_session):
        make_audit_log(db_session, action="RULE_DISABLE")
        make_audit_log(db_session, action="LOGIN")
        resp = client.get("/api/audit-logs?action=RULE_DISABLE")
        assert resp.json()["total"] == 1

    def test_audit_logs_pagination(self, client, db_session):
        for i in range(6):
            make_audit_log(db_session, action=f"ACTION_{i}")
        resp = client.get("/api/audit-logs?page=1&page_size=3")
        data = resp.json()
        assert data["total"] == 6
        assert len(data["items"]) == 3
        assert data["total_pages"] == 2

    def test_audit_log_has_verification_hash(self, client, db_session):
        make_audit_log(db_session)
        item = client.get("/api/audit-logs").json()["items"][0]
        assert len(item["verification_hash"]) == 64  # SHA-256 hex

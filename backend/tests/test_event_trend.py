"""
CyberShield AI — Phase 11 M3 Regression Tests:
  Real SQLite-backed event trend endpoint (GET /api/events/trend)
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.models import SecurityEvent
from app.routers import events as events_router


def _make_event(
    db_session,
    *,
    timestamp: datetime,
    status: str = "flagged",
    severity: str = "high",
    source_ip: str = "198.51.100.10",
    event_type: str = "Suspicious Activity",
) -> SecurityEvent:
    evt = SecurityEvent(
        id=f"EVT-TREND-{uuid.uuid4().hex[:8]}",
        timestamp=timestamp,
        source_ip=source_ip,
        source_location="US",
        destination_ip="10.0.1.5",
        port=443,
        protocol="HTTPS",
        event_type=event_type,
        severity=severity,
        status=status,
        mitre_tactic="T1071 - App Layer Protocol",
        raw_payload='{"secret_debug":"should_not_leak"}',
        created_at=timestamp,
    )
    db_session.add(evt)
    db_session.commit()
    db_session.refresh(evt)
    return evt


class TestEventTrendEndpoint:
    """Verify auth, RBAC, validation, SQL bucketing, and non-leakage on /api/events/trend."""

    def test_requires_authentication(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/events/trend")
        assert resp.status_code == 401

    def test_viewer_analyst_and_admin_can_read(
        self, viewer_client, analyst_client, admin_client
    ):
        for role_client in (viewer_client, analyst_client, admin_client):
            resp = role_client.get("/api/events/trend?hours=24")
            assert resp.status_code == 200
            body = resp.json()
            assert body["hours"] == 24
            assert body["bucket_hours"] == 2
            assert len(body["buckets"]) == 12

    def test_empty_database_returns_zero_count_buckets(self, viewer_client, monkeypatch):
        fixed_now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        monkeypatch.setattr(events_router, "_utc_now", lambda: fixed_now)

        resp = viewer_client.get("/api/events/trend?hours=24")
        assert resp.status_code == 200
        body = resp.json()

        assert body["hours"] == 24
        assert body["bucket_hours"] == 2
        assert body["total_events"] == 0
        assert body["flagged_events"] == 0
        assert body["blocked_events"] == 0
        assert len(body["buckets"]) == 12
        for bucket in body["buckets"]:
            assert bucket["total_events"] == 0
            assert bucket["flagged_events"] == 0
            assert bucket["blocked_events"] == 0

    def test_buckets_counts_exclude_older_events_and_no_payload_leak(
        self, analyst_client, db_session, monkeypatch
    ):
        fixed_now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        monkeypatch.setattr(events_router, "_utc_now", lambda: fixed_now)

        # Window with hours=24 runs from 2026-12-20T12:00:01Z to 2026-12-21T12:00:01Z
        # Bucket index 11: [2026-12-21T10:00:01Z, 12:00:01Z) -> fixed_now - 30m
        # Bucket index 10: [2026-12-21T08:00:01Z, 10:00:01Z) -> fixed_now - 3h
        # Bucket index 0:  [2026-12-20T12:00:01Z, 14:00:01Z) -> fixed_now - 23h
        # Outside window:  fixed_now - 25h
        _make_event(db_session, timestamp=fixed_now - timedelta(minutes=30), status="blocked")
        _make_event(db_session, timestamp=fixed_now - timedelta(minutes=45), status="flagged")
        _make_event(db_session, timestamp=fixed_now - timedelta(hours=3), status="allowed")
        _make_event(db_session, timestamp=fixed_now - timedelta(hours=23), status="blocked")
        _make_event(db_session, timestamp=fixed_now - timedelta(hours=25), status="blocked")

        resp = analyst_client.get("/api/events/trend?hours=24")
        assert resp.status_code == 200
        body = resp.json()

        assert body["total_events"] == 4
        assert body["blocked_events"] == 2
        assert body["flagged_events"] == 1
        assert len(body["buckets"]) == 12

        # Bucket 0 (oldest inside window: 23h ago)
        assert body["buckets"][0]["total_events"] == 1
        assert body["buckets"][0]["blocked_events"] == 1
        assert body["buckets"][0]["flagged_events"] == 0

        # Bucket 10 (3h ago)
        assert body["buckets"][10]["total_events"] == 1
        assert body["buckets"][10]["blocked_events"] == 0
        assert body["buckets"][10]["flagged_events"] == 0

        # Bucket 11 (newest: 30m & 45m ago)
        assert body["buckets"][11]["total_events"] == 2
        assert body["buckets"][11]["blocked_events"] == 1
        assert body["buckets"][11]["flagged_events"] == 1

        # Verify sensitive fields/raw payloads are never exposed
        raw_text = resp.text
        assert "should_not_leak" not in raw_text
        assert "198.51.100.10" not in raw_text

    def test_custom_hours_window_counts_correctly(
        self, viewer_client, db_session, monkeypatch
    ):
        fixed_now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        monkeypatch.setattr(events_router, "_utc_now", lambda: fixed_now)

        _make_event(db_session, timestamp=fixed_now - timedelta(hours=1), status="flagged")
        _make_event(db_session, timestamp=fixed_now - timedelta(hours=5), status="blocked")
        _make_event(db_session, timestamp=fixed_now - timedelta(hours=8), status="blocked")

        resp = viewer_client.get("/api/events/trend?hours=6")
        assert resp.status_code == 200
        body = resp.json()

        assert body["hours"] == 6
        assert len(body["buckets"]) == 3
        assert body["total_events"] == 2
        assert body["blocked_events"] == 1
        assert body["flagged_events"] == 1

    @pytest.mark.parametrize("bad_hours", ["0", "-4", "1", "3", "25", "170", "abc"])
    def test_invalid_hours_rejected(self, viewer_client, bad_hours):
        resp = viewer_client.get(f"/api/events/trend?hours={bad_hours}")
        assert resp.status_code == 422

    def test_existing_event_list_and_detail_endpoints_still_work(
        self, viewer_client, db_session
    ):
        evt = _make_event(db_session, timestamp=datetime.now(timezone.utc), status="flagged")

        list_resp = viewer_client.get("/api/events?page=1&page_size=10")
        assert list_resp.status_code == 200
        assert any(item["id"] == evt.id for item in list_resp.json()["items"])

        detail_resp = viewer_client.get(f"/api/events/{evt.id}")
        assert detail_resp.status_code == 200
        assert detail_resp.json()["id"] == evt.id

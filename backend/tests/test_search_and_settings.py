"""
CyberShield AI — Phase 11 M2 Regression Tests:
  1. Authenticated Global Search API (/api/search)
  2. Persistent Per-User Workspace Preferences API (/api/settings/preferences)
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from app.models import (
    AlertNotification,
    AuditLog,
    DetectionRule,
    Incident,
    SecurityEvent,
    UserPreference,
)
from app.services.auth import create_access_token


def _seed_searchable_entities(db_session):
    """Insert deterministic records across all 4 searchable entity tables."""
    now = datetime.now(timezone.utc)

    inc = Incident(
        id="INC-SRCH-001",
        title="Cobalt Strike C2 Beacon on Finance Server",
        severity="critical",
        status="investigating",
        assignee_name="Rajratna",
        assignee_role="admin",
        affected_asset="fin-app-01 (10.20.30.40)",
        events_count=12,
        mitre_tactic="T1071 - App Layer Protocol",
        summary="Detected Cobalt Strike HTTPS beaconing to 185.220.101.47.",
        created_at=now,
        updated_at=now,
    )
    evt = SecurityEvent(
        id="EVT-SRCH-001",
        timestamp=now,
        source_ip="185.220.101.47",
        source_location="DE",
        destination_ip="10.20.30.40",
        port=443,
        protocol="HTTPS",
        event_type="Cobalt Strike Beacon Callback",
        severity="critical",
        status="blocked",
        mitre_tactic="T1071 - App Layer Protocol",
        raw_payload='{"sensor":"suricata"}',
        created_at=now,
    )
    alert = AlertNotification(
        id="ALT-SRCH-001",
        incident_id=inc.id,
        rule_code="CS-003",
        title="Critical Alert: Cobalt Strike Beacon",
        severity="critical",
        channel="PagerDuty",
        status="dispatched",
        target_asset="10.20.30.40",
        summary="Outbound Cobalt Strike communication matched rule CS-003.",
        dispatched_at=now,
        created_at=now,
    )
    rule = DetectionRule(
        id="RULE-SRCH-001",
        code="CS-003",
        name="C2_COBALT_STRIKE",
        category="Malware",
        mitre_id="T1071",
        mitre_name="App Layer Protocol",
        severity="critical",
        status="active",
        threshold="Cobalt Strike default beacon pattern",
        description="Detects Cobalt Strike C2 traffic patterns.",
        triggers_count=15,
        created_at=now,
    )
    db_session.add_all([inc, evt, alert, rule])
    db_session.commit()


class TestGlobalSearchAPI:
    """Verifies GET /api/search validation, RBAC, and real database queries."""

    def test_search_requires_authentication(self, unauthenticated_client):
        resp = unauthenticated_client.get("/api/search?q=cobalt")
        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate") == "Bearer"

    def test_search_returns_real_matches_across_entities(self, viewer_client, db_session):
        _seed_searchable_entities(db_session)

        resp = viewer_client.get("/api/search?q=Cobalt&limit=5")
        assert resp.status_code == 200
        body = resp.json()

        assert body["query"] == "Cobalt"
        assert body["total_results"] == 4
        assert body["counts"] == {
            "incidents": 1,
            "events": 1,
            "alerts": 1,
            "detection_rules": 1,
        }
        assert body["incidents"][0]["id"] == "INC-SRCH-001"
        assert body["incidents"][0]["target_page"] == "incidents"
        assert body["events"][0]["id"] == "EVT-SRCH-001"
        assert body["events"][0]["target_page"] == "events"
        assert body["alerts"][0]["id"] == "ALT-SRCH-001"
        assert body["alerts"][0]["target_page"] == "alerts"
        assert body["detection_rules"][0]["id"] == "RULE-SRCH-001"
        assert body["detection_rules"][0]["target_page"] == "detection"

    def test_search_rejects_short_or_blank_queries(self, analyst_client):
        for bad_q in ["", " ", "a", "   x   "]:
            resp = analyst_client.get("/api/search", params={"q": bad_q})
            assert resp.status_code == 422

    def test_search_rejects_oversized_query_and_invalid_limit(self, analyst_client):
        resp_long = analyst_client.get("/api/search", params={"q": "x" * 129})
        assert resp_long.status_code == 422

        resp_limit = analyst_client.get("/api/search", params={"q": "cobalt", "limit": 99})
        assert resp_limit.status_code == 422

    def test_search_escapes_sql_wildcards(self, analyst_client, db_session):
        _seed_searchable_entities(db_session)

        # Literal "%%" must NOT match arbitrary records as a SQL wildcard
        resp = analyst_client.get("/api/search", params={"q": "%%"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["total_results"] == 0
        assert body["incidents"] == []
        assert body["events"] == []
        assert body["alerts"] == []
        assert body["detection_rules"] == []


class TestUserPreferencesAPI:
    """Verifies persistence, validation, and user isolation for /api/settings/preferences."""

    def test_preferences_require_authentication(self, unauthenticated_client):
        get_resp = unauthenticated_client.get("/api/settings/preferences")
        assert get_resp.status_code == 401

        put_resp = unauthenticated_client.put(
            "/api/settings/preferences",
            json={"events_page_size": 50},
        )
        assert put_resp.status_code == 401

    def test_get_and_update_preferences_persist_across_relogin(
        self, unauthenticated_client, analyst_user, db_session
    ):
        token1, _, _ = create_access_token(analyst_user)
        headers1 = {"Authorization": f"Bearer {token1}"}

        # Initial GET creates default preferences scoped to analyst_user
        initial_resp = unauthenticated_client.get("/api/settings/preferences", headers=headers1)
        assert initial_resp.status_code == 200
        initial = initial_resp.json()
        assert initial["user_id"] == analyst_user.id
        assert initial["default_landing_page"] == "overview"
        assert initial["events_page_size"] == 25
        assert initial["timezone"] == "UTC"
        assert initial["default_report_format"] == "json"
        assert initial["alert_min_severity"] == "low"
        assert initial["compact_tables"] is False
        assert initial["auto_refresh_events"] is True

        # Update preferences via PUT
        update_payload = {
            "default_landing_page": "incidents",
            "events_page_size": 50,
            "timezone": "Asia/Kolkata",
            "default_report_format": "html",
            "alert_min_severity": "high",
            "compact_tables": True,
            "auto_refresh_events": False,
        }
        put_resp = unauthenticated_client.put(
            "/api/settings/preferences",
            headers=headers1,
            json=update_payload,
        )
        assert put_resp.status_code == 200
        updated = put_resp.json()
        for key, value in update_payload.items():
            assert updated[key] == value

        # Re-issue a fresh JWT (simulating logout/re-login) and verify persistence
        token2, _, _ = create_access_token(analyst_user)
        headers2 = {"Authorization": f"Bearer {token2}"}
        relogin_resp = unauthenticated_client.get("/api/settings/preferences", headers=headers2)
        assert relogin_resp.status_code == 200
        persisted = relogin_resp.json()
        assert persisted["user_id"] == analyst_user.id
        for key, value in update_payload.items():
            assert persisted[key] == value

        # Verify SHA-256 audit log entry recorded
        audit_entry = (
            db_session.execute(
                select(AuditLog).where(
                    AuditLog.operator == analyst_user.username,
                    AuditLog.action.like("PREFERENCES_UPDATED:%"),
                )
            )
            .scalars()
            .first()
        )
        assert audit_entry is not None
        assert len(audit_entry.verification_hash) == 64

    def test_user_isolation_prevents_cross_user_read_or_write(
        self, unauthenticated_client, analyst_user, viewer_user, db_session
    ):
        analyst_token, _, _ = create_access_token(analyst_user)
        viewer_token, _, _ = create_access_token(viewer_user)

        # Analyst saves custom preferences
        r1 = unauthenticated_client.put(
            "/api/settings/preferences",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "default_landing_page": "alerts",
                "events_page_size": 100,
                "compact_tables": True,
            },
        )
        assert r1.status_code == 200

        # Viewer retrieves their own preferences (must NOT see analyst's settings)
        r2 = unauthenticated_client.get(
            "/api/settings/preferences",
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r2.status_code == 200
        viewer_prefs = r2.json()
        assert viewer_prefs["user_id"] == viewer_user.id
        assert viewer_prefs["default_landing_page"] == "overview"
        assert viewer_prefs["events_page_size"] == 25
        assert viewer_prefs["compact_tables"] is False

        # Viewer updating preferences must not affect analyst
        r3 = unauthenticated_client.put(
            "/api/settings/preferences",
            headers={"Authorization": f"Bearer {viewer_token}"},
            json={"default_landing_page": "reports", "events_page_size": 10},
        )
        assert r3.status_code == 200

        analyst_check = unauthenticated_client.get(
            "/api/settings/preferences",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert analyst_check.status_code == 200
        assert analyst_check.json()["default_landing_page"] == "alerts"
        assert analyst_check.json()["events_page_size"] == 100

        # Attempting to tamper with user_id via extra fields is rejected with 422
        tamper_resp = unauthenticated_client.put(
            "/api/settings/preferences",
            headers={"Authorization": f"Bearer {viewer_token}"},
            json={"user_id": analyst_user.id, "events_page_size": 10},
        )
        assert tamper_resp.status_code == 422

        # Verify distinct DB rows per user
        rows = db_session.execute(select(UserPreference)).scalars().all()
        user_ids = {row.user_id for row in rows}
        assert analyst_user.id in user_ids
        assert viewer_user.id in user_ids

    def test_invalid_preference_values_rejected_with_422(self, admin_client):
        invalid_payloads = [
            {"default_landing_page": "settings"},
            {"default_landing_page": "unknown_page"},
            {"events_page_size": 999},
            {"timezone": "Mars/Phobos"},
            {"default_report_format": "exe"},
            {"alert_min_severity": "extreme"},
            {"unexpected_secret_key": "plaintext-secret"},
        ]
        for bad in invalid_payloads:
            resp = admin_client.put("/api/settings/preferences", json=bad)
            assert resp.status_code == 422, f"Expected 422 for payload {bad}, got {resp.status_code}"

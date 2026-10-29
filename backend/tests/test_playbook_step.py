"""
CyberShield AI — Phase 09, Step 5: Structured Playbook Task Completion Tests

Verifies:
 1. Unauthenticated requests are rejected (401).
 2. Viewer role receives 403 Forbidden.
 3. Authorized analyst and admin users can record a playbook step completion (201).
 4. Nonexistent incident returns standard 404 response.
 5. Invalid categories and empty or whitespace descriptions are rejected (422).
 6. Correct IncidentNote is created and associated with the incident (note_type='playbook_step').
 7. Corresponding AuditLog entry is committed with a valid 64-character SHA-256 hash.
 8. Response accurately identifies the recorded step, completion timestamp, and actor details.
 9. Existing incident metadata, severity, status, and security events are not mutated.
 10. Failed / invalid requests do not leave partial notes or audit entries in the database.
 11. Repeated submissions of the same step_id for the same incident return 409 Conflict.
"""

from datetime import datetime, timezone
import pytest
from sqlalchemy import select

from app.models import AuditLog, Incident, IncidentNote, SecurityEvent, User


# ---------------------------------------------------------------------------
# Test Data Helpers
# ---------------------------------------------------------------------------

def _make_incident(db, incident_id="INC-2026-PB01", **kwargs) -> Incident:
    defaults = {
        "id": incident_id,
        "title": "[CS-002] SSH Brute Force Detected on 10.0.1.15",
        "severity": "high",
        "status": "investigating",
        "assignee_name": "Rajratna",
        "assignee_role": "Project Owner",
        "affected_asset": "10.0.1.15:22",
        "events_count": 5,
        "mitre_tactic": "T1110 - Brute Force",
        "summary": "Repeated SSH authentication failures from 198.51.100.24.",
        "created_at": datetime(2026, 10, 18, 10, 0, 0, tzinfo=timezone.utc),
        "updated_at": datetime(2026, 10, 18, 10, 0, 0, tzinfo=timezone.utc),
    }
    defaults.update(kwargs)
    inc = Incident(**defaults)
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def _make_event(db, event_id="evt-pb-01", **kwargs) -> SecurityEvent:
    defaults = {
        "id": event_id,
        "timestamp": datetime(2026, 10, 18, 9, 58, 0, tzinfo=timezone.utc),
        "source_ip": "198.51.100.24",
        "destination_ip": "10.0.1.15",
        "port": 22,
        "protocol": "tcp",
        "event_type": "authentication_failed",
        "severity": "high",
        "status": "blocked",
        "mitre_tactic": "T1110",
    }
    defaults.update(kwargs)
    evt = SecurityEvent(**defaults)
    db.add(evt)
    db.commit()
    db.refresh(evt)
    return evt


VALID_PAYLOAD = {
    "step_id": "CS002-CONT-01",
    "category": "containment",
    "step_description": "Apply temporary network drop rule for brute-force source IP 198.51.100.24.",
    "verification_notes": "Verified source IP blocked in perimeter firewall ACL. Inbound packet drop confirmed.",
}


# ---------------------------------------------------------------------------
# Test Suite
# ---------------------------------------------------------------------------

class TestPlaybookAuthAndRBAC:
    """Requirement 1, 2, & 3: Authentication and RBAC enforcement."""

    def test_unauthenticated_request_rejected(self, unauthenticated_client, db_session):
        inc = _make_incident(db_session, "INC-AUTH-PB-01")
        response = unauthenticated_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert response.status_code == 401

    def test_viewer_role_receives_403_forbidden(self, viewer_client, db_session):
        inc = _make_incident(db_session, "INC-VIEWER-PB-01")
        response = viewer_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert response.status_code == 403
        assert "permission" in response.json()["detail"].lower() or "analyst" in response.json()["detail"].lower()

    def test_analyst_can_record_completion(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-ANALYST-PB-01")
        response = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert response.status_code == 201
        data = response.json()
        assert data["incident_id"] == inc.id
        assert data["step_id"] == "CS002-CONT-01"
        assert data["actor"]["role"] == "security_analyst"

    def test_admin_can_record_completion(self, admin_client, db_session):
        inc = _make_incident(db_session, "INC-ADMIN-PB-01")
        response = admin_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert response.status_code == 201
        data = response.json()
        assert data["incident_id"] == inc.id
        assert data["actor"]["role"] == "admin"


class TestPlaybookNotFound:
    """Requirement 4: Nonexistent incident returns 404."""

    def test_nonexistent_incident_returns_404(self, analyst_client):
        response = analyst_client.post(
            "/api/incidents/INC-DOES-NOT-EXIST/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()


class TestPlaybookValidation:
    """Requirement 5: Category and input length validation."""

    def test_invalid_category_rejected(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-CAT-01")
        payload = dict(VALID_PAYLOAD, category="unauthorized_category")
        response = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=payload,
        )
        assert response.status_code == 422
        assert "category" in str(response.json()).lower()

    @pytest.mark.parametrize("category", ["containment", "investigation", "eradication", "recovery"])
    def test_all_supported_categories_accepted(self, analyst_client, db_session, category):
        inc = _make_incident(db_session, f"INC-CAT-SUP-{category[:4]}")
        payload = dict(VALID_PAYLOAD, step_id=f"STEP-{category}", category=category)
        response = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=payload,
        )
        assert response.status_code == 201
        assert response.json()["category"] == category

    def test_empty_step_id_rejected(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-VAL-01")
        payload = dict(VALID_PAYLOAD, step_id="   ")
        response = analyst_client.post(f"/api/incidents/{inc.id}/playbook-step", json=payload)
        assert response.status_code == 422

    def test_empty_step_description_rejected(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-VAL-02")
        payload = dict(VALID_PAYLOAD, step_description="  ")
        response = analyst_client.post(f"/api/incidents/{inc.id}/playbook-step", json=payload)
        assert response.status_code == 422

    def test_empty_verification_notes_rejected(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-VAL-03")
        payload = dict(VALID_PAYLOAD, verification_notes="  ")
        response = analyst_client.post(f"/api/incidents/{inc.id}/playbook-step", json=payload)
        assert response.status_code == 422


class TestPlaybookRecordCreation:
    """Requirement 6, 7, & 8: IncidentNote, AuditLog, and Response structure."""

    def test_correct_incident_note_and_audit_log_created(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-NOTE-AUD-01")

        response = analyst_client.get(f"/api/incidents/{inc.id}/notes")
        notes_before = len(response.json())

        response = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert response.status_code == 201
        data = response.json()

        # Check response structure
        assert data["incident_id"] == inc.id
        assert data["step_id"] == "CS002-CONT-01"
        assert data["category"] == "containment"
        assert data["step_description"] == VALID_PAYLOAD["step_description"]
        assert data["verification_notes"] == VALID_PAYLOAD["verification_notes"]
        assert data["remediation_status"] == "analyst_attestation"
        assert data["is_automated"] is False
        assert "manual analyst sign-off" in data["disclaimer"].lower()

        # Check IncidentNote in database
        note = db_session.get(IncidentNote, data["note_id"])
        assert note is not None
        assert note.incident_id == inc.id
        assert note.note_type == "playbook_step"
        assert note.author_name == "Sam Analyst"
        assert note.author_role == "security_analyst"
        assert "[PLAYBOOK_STEP:CS002-CONT-01]" in note.content
        assert "[CONTAINMENT]" in note.content

        # Check AuditLog entry in database
        audit_query = select(AuditLog).where(
            AuditLog.action == f"PLAYBOOK_STEP_COMPLETED:{inc.id}:CS002-CONT-01"
        )
        audit_entry = db_session.execute(audit_query).scalars().first()
        assert audit_entry is not None
        assert audit_entry.status == "SUCCESS"
        assert audit_entry.target == inc.affected_asset
        assert audit_entry.operator == "Sam Analyst"
        assert len(audit_entry.verification_hash) == 64
        int(audit_entry.verification_hash, 16)  # Verify valid hex


class TestPlaybookNonMutationAndTransactionSafety:
    """Requirement 9 & 10: Non-mutation of operational records and transaction isolation."""

    def test_incident_and_events_not_unintentionally_changed(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-SAFETY-01")
        evt = _make_event(db_session, "evt-safety-01")

        orig_title = inc.title
        orig_severity = inc.severity
        orig_status = inc.status
        orig_asset = inc.affected_asset
        orig_events_count = inc.events_count

        response = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert response.status_code == 201

        # Reload incident from db
        db_session.expire_all()
        reloaded_inc = db_session.get(Incident, inc.id)
        assert reloaded_inc.title == orig_title
        assert reloaded_inc.severity == orig_severity
        assert reloaded_inc.status == orig_status  # Status must NOT be altered
        assert reloaded_inc.affected_asset == orig_asset
        assert reloaded_inc.events_count == orig_events_count

        # Verify security event is completely untouched
        reloaded_evt = db_session.get(SecurityEvent, evt.id)
        assert reloaded_evt.status == "blocked"
        assert reloaded_evt.destination_ip == "10.0.1.15"

    def test_invalid_requests_do_not_create_partial_records(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-PARTIAL-01")

        notes_before = len(db_session.execute(select(IncidentNote)).scalars().all())
        audits_before = len(db_session.execute(select(AuditLog)).scalars().all())

        # Bad request: invalid category
        response = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=dict(VALID_PAYLOAD, category="invalid_cat"),
        )
        assert response.status_code == 422

        notes_after = len(db_session.execute(select(IncidentNote)).scalars().all())
        audits_after = len(db_session.execute(select(AuditLog)).scalars().all())

        assert notes_after == notes_before
        assert audits_after == audits_before


class TestPlaybookDeduplicationPolicy:
    """Requirement 11: Duplicate step prevention."""

    def test_duplicate_step_submission_returns_409(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-DEDUP-01")

        # First completion succeeds
        res1 = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert res1.status_code == 201

        # Second completion of the EXACT same step_id for this incident is rejected with 409 Conflict
        res2 = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert res2.status_code == 409
        assert "already been completed" in res2.json()["detail"].lower()

    def test_different_step_ids_on_same_incident_succeed(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-DEDUP-02")

        res1 = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=dict(VALID_PAYLOAD, step_id="STEP-01", category="containment"),
        )
        assert res1.status_code == 201

        res2 = analyst_client.post(
            f"/api/incidents/{inc.id}/playbook-step",
            json=dict(VALID_PAYLOAD, step_id="STEP-02", category="investigation"),
        )
        assert res2.status_code == 201

    def test_same_step_id_on_different_incidents_succeeds(self, analyst_client, db_session):
        inc_a = _make_incident(db_session, "INC-DEDUP-03A")
        inc_b = _make_incident(db_session, "INC-DEDUP-03B")

        res_a = analyst_client.post(
            f"/api/incidents/{inc_a.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert res_a.status_code == 201

        res_b = analyst_client.post(
            f"/api/incidents/{inc_b.id}/playbook-step",
            json=VALID_PAYLOAD,
        )
        assert res_b.status_code == 201

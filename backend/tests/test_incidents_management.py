"""
CyberShield AI — Phase 04B: Incident Management & Triage Tests

Validates:
1. Incident status transitions across all supported statuses:
   new, investigating, contained, resolved, false_positive (and false-positive normalization).
2. Input validation and 422 HTTP rejection for invalid status values.
3. 404 HTTP errors for unknown incident IDs.
4. Forensic analyst investigation note creation and timeline retrieval.
5. Tamper-evident cryptographic audit log recording with 64-char SHA-256 hashes.
6. Record persistence and relationship loading across database operations.
7. Pagination and search filtering on incident listings.
"""

import uuid
from datetime import datetime, timezone
import pytest
from sqlalchemy import select

from app.models import AuditLog, Incident, IncidentNote


def make_incident(db, **kwargs) -> Incident:
    defaults = dict(
        id=f"INC-{uuid.uuid4().hex[:6].upper()}",
        title="Test Security Breach",
        severity="critical",
        status="new",
        assignee_name="Rajratna",
        assignee_role="Project Owner",
        affected_asset="10.0.1.15:443",
        events_count=1,
        mitre_tactic="T1090 - Proxy",
        summary="Automated test incident summary",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    defaults.update(kwargs)
    obj = Incident(**defaults)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


class TestIncidentStatusTransitions:
    """Test incident triage lifecycle updates and audit tracking."""

    @pytest.mark.parametrize(
        "target_status",
        ["investigating", "contained", "resolved", "false_positive"],
    )
    def test_successful_status_transitions(self, client, db_session, target_status):
        inc = make_incident(db_session, status="new")

        resp = client.patch(
            f"/api/incidents/{inc.id}/status",
            json={
                "status": target_status,
                "reason": f"Transitioned to {target_status} during SOC triage.",
                "operator": "Rajratna",
                "role": "Project Owner",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["id"] == inc.id
        assert data["status"] == target_status

        # Verify a status_change note was automatically recorded
        assert len(data["notes"]) >= 1
        note = data["notes"][0]
        assert note["note_type"] == "status_change"
        assert target_status.upper() in note["content"]
        assert note["author_name"] == "Rajratna"
        assert note["author_role"] == "Project Owner"

        # Verify an AuditLog entry was recorded with SHA-256 verification hash
        audit = (
            db_session.execute(
                select(AuditLog).where(
                    AuditLog.action == f"INCIDENT_STATUS_UPDATE:{inc.id}:{target_status}"
                )
            )
            .scalars()
            .first()
        )
        assert audit is not None
        assert audit.operator == "Rajratna"
        assert audit.role == "Project Owner"
        assert audit.target == inc.affected_asset
        assert audit.status == "SUCCESS"
        assert len(audit.verification_hash) == 64

    def test_hyphenated_false_positive_normalized(self, client, db_session):
        inc = make_incident(db_session, status="new")

        resp = client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "false-positive", "reason": "Verified benign marketing traffic."},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "false_positive"

    def test_invalid_status_rejection(self, client, db_session):
        inc = make_incident(db_session, status="new")

        resp = client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "invalid_status_code"},
        )
        assert resp.status_code == 422
        detail = str(resp.json())
        assert "Allowed statuses" in detail or "Input should be" in detail or "Invalid status" in detail

    def test_unknown_incident_id_status_update(self, client):
        fake_id = "INC-NONEXISTENT-999"
        resp = client.patch(
            f"/api/incidents/{fake_id}/status",
            json={"status": "investigating"},
        )
        assert resp.status_code == 404
        assert f"Incident '{fake_id}' not found." in resp.json()["detail"]


class TestIncidentInvestigationNotes:
    """Test adding analyst forensic notes and audit trail verification."""

    def test_add_and_retrieve_investigation_note(self, client, db_session):
        inc = make_incident(db_session)

        # Add note
        note_text = "Acquired memory dump from win-dev-05. Analyzed process tree for injected DLLs."
        resp = client.post(
            f"/api/incidents/{inc.id}/notes",
            json={
                "content": note_text,
                "author_name": "Rajratna",
                "author_role": "Project Owner",
            },
        )
        assert resp.status_code == 201
        note_data = resp.json()
        assert note_data["incident_id"] == inc.id
        assert note_data["content"] == note_text
        assert note_data["author_name"] == "Rajratna"
        assert note_data["author_role"] == "Project Owner"
        assert note_data["note_type"] == "investigation_note"

        # Verify AuditLog created for the note
        audit = (
            db_session.execute(
                select(AuditLog).where(AuditLog.action == f"INCIDENT_NOTE_ADDED:{inc.id}")
            )
            .scalars()
            .first()
        )
        assert audit is not None
        assert audit.operator == "Rajratna"
        assert len(audit.verification_hash) == 64

        # Retrieve notes via GET /api/incidents/{id}/notes
        notes_resp = client.get(f"/api/incidents/{inc.id}/notes")
        assert notes_resp.status_code == 200
        notes_list = notes_resp.json()
        assert len(notes_list) >= 1
        assert notes_list[0]["content"] == note_text

        # Retrieve incident details via GET /api/incidents/{id} and verify notes included
        detail_resp = client.get(f"/api/incidents/{inc.id}")
        assert detail_resp.status_code == 200
        detail_data = detail_resp.json()
        assert len(detail_data["notes"]) >= 1
        assert detail_data["notes"][0]["content"] == note_text

    def test_empty_note_content_rejected(self, client, db_session):
        inc = make_incident(db_session)
        resp = client.post(
            f"/api/incidents/{inc.id}/notes",
            json={"content": "   "},
        )
        assert resp.status_code == 422

    def test_unknown_incident_id_for_notes(self, client):
        fake_id = "INC-UNKNOWN-000"
        post_resp = client.post(
            f"/api/incidents/{fake_id}/notes",
            json={"content": "Some forensic observation"},
        )
        assert post_resp.status_code == 404

        get_resp = client.get(f"/api/incidents/{fake_id}/notes")
        assert get_resp.status_code == 404


class TestIncidentListingAndPagination:
    """Test listing with filters, pagination, and keyword search."""

    def test_incident_pagination(self, client, db_session):
        for i in range(7):
            make_incident(db_session, title=f"Incident Batch {i + 1}")

        resp = client.get("/api/incidents?page=1&page_size=3")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 7
        assert len(data["items"]) == 3
        assert data["page"] == 1
        assert data["page_size"] == 3
        assert data["total_pages"] == 3

    def test_incident_search_filtering(self, client, db_session):
        make_incident(db_session, title="Ransomware Finance Cluster", affected_asset="10.0.5.10")
        make_incident(db_session, title="SSH Brute Force", affected_asset="10.0.2.30")

        # Search by keyword in title
        resp = client.get("/api/incidents?search=ransomware")
        assert resp.status_code == 200
        items = resp.json()
        assert len(items) == 1
        assert "Ransomware" in items[0]["title"]

        # Search by asset IP
        resp_asset = client.get("/api/incidents?search=10.0.2.30")
        assert resp_asset.status_code == 200
        items_asset = resp_asset.json()
        assert len(items_asset) == 1
        assert items_asset[0]["affected_asset"] == "10.0.2.30"

    def test_incident_sorting_by_events_count(self, client, db_session):
        """Verifies sorting incidents by correlated events_count asc and desc."""
        make_incident(db_session, title="Low Volume Breach", events_count=2)
        make_incident(db_session, title="High Volume Spike", events_count=95)
        make_incident(db_session, title="Medium Anomaly", events_count=18)

        # Descending (highest events_count first)
        resp_desc = client.get("/api/incidents?sort_by=events_count&sort_order=desc")
        assert resp_desc.status_code == 200
        items_desc = resp_desc.json()
        assert items_desc[0]["events_count"] == 95
        assert items_desc[-1]["events_count"] == 2

        # Ascending (lowest events_count first)
        resp_asc = client.get("/api/incidents?sort_by=events_count&sort_order=asc")
        assert resp_asc.status_code == 200
        items_asc = resp_asc.json()
        assert items_asc[0]["events_count"] == 2
        assert items_asc[-1]["events_count"] == 95

    def test_incident_sorting_by_severity(self, client, db_session):
        """Verifies sorting incidents by logical severity ranking."""
        make_incident(db_session, title="Low Alert", severity="low")
        make_incident(db_session, title="Critical Incident", severity="critical")
        make_incident(db_session, title="Medium Threat", severity="medium")
        make_incident(db_session, title="High Vulnerability", severity="high")

        # Descending: critical > high > medium > low
        resp_desc = client.get("/api/incidents?sort_by=severity&sort_order=desc")
        assert resp_desc.status_code == 200
        items_desc = resp_desc.json()
        assert items_desc[0]["severity"] == "critical"
        assert items_desc[1]["severity"] == "high"
        assert items_desc[2]["severity"] == "medium"
        assert items_desc[3]["severity"] == "low"

    def test_unwhitelisted_sort_field_falls_back_safely(self, client, db_session):
        """Passing an unrecognized sort_by field safely defaults to created_at desc without crashing or SQL injection."""
        make_incident(db_session, title="Case 1")
        make_incident(db_session, title="Case 2")

        resp = client.get("/api/incidents?sort_by=unrecognized_column&sort_order=desc")
        assert resp.status_code == 200
        assert len(resp.json()) == 2

    def test_sorting_with_pagination_and_filters(self, client, db_session):
        """Verifies sort_by works correctly with pagination and status filters."""
        make_incident(db_session, title="Active High", status="investigating", events_count=50)
        make_incident(db_session, title="Active Low", status="investigating", events_count=5)
        make_incident(db_session, title="Resolved High", status="resolved", events_count=90)

        resp = client.get("/api/incidents?status=investigating&sort_by=events_count&sort_order=desc&page=1&page_size=10")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 2
        assert data["items"][0]["events_count"] == 50
        assert data["items"][1]["events_count"] == 5


class TestPersistenceAfterReload:
    """Verify that records and notes persist correctly in the database."""

    def test_incident_and_notes_persist_across_sessions(self, client, db_session):
        inc = make_incident(db_session, title="Persistent Forensic Case")

        client.post(
            f"/api/incidents/{inc.id}/notes",
            json={"content": "Step 1: Evidence captured."},
        )
        client.patch(
            f"/api/incidents/{inc.id}/status",
            json={"status": "investigating", "reason": "Forensic lead assigned."},
        )

        # Clear session cache and query afresh from database
        db_session.expire_all()

        saved_inc = db_session.get(Incident, inc.id)
        assert saved_inc is not None
        assert saved_inc.status == "investigating"
        assert len(saved_inc.notes) == 2

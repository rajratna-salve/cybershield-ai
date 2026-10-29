"""
CyberShield AI — Phase 09, Step 4: Forensic Evidence Packet Generator Tests

Verifies:
 1. Unauthenticated requests are rejected (401).
 2. Authenticated users (Analyst, Admin, Viewer) can export evidence packets.
 3. Nonexistent incident returns standard 404 response.
 4. Packet includes relevant incident details, events, notes, indicators, rules, and audit records.
 5. Unrelated records are strictly excluded from the packet.
 6. Timeline entries are returned in deterministic chronological order.
 7. Package digest can be independently recomputed from the documented canonical representation.
 8. Modifying any hashed packet field causes the recomputed digest to differ.
 9. Original audit log verification hashes remain unchanged.
 10. Exporting does not mutate operational database records (incidents, events, notes, rules, IOCs).
 11. Audit logging records the export event using the project's SHA-256 hashing utility.
"""

import hashlib
import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.models import (
    AuditLog,
    DetectionRule,
    Incident,
    IncidentNote,
    SecurityEvent,
    ThreatIndicator,
)
from app.services.detection import compute_audit_hash
from app.services.evidence_packet import compute_canonical_digest, verify_packet_digest


# ---------------------------------------------------------------------------
# Test Data Helpers
# ---------------------------------------------------------------------------

def _make_incident(db, incident_id="INC-2026-TEST01", **kwargs) -> Incident:
    defaults = {
        "id": incident_id,
        "title": "[CS-002] SSH Brute Force Detected on 10.0.1.15",
        "severity": "high",
        "status": "investigating",
        "assignee_name": "Rajratna",
        "assignee_role": "Project Owner",
        "affected_asset": "10.0.1.15:22",
        "events_count": 3,
        "mitre_tactic": "T1110 - Brute Force",
        "summary": "Repeated failed SSH logins from 198.51.100.24 targeting 10.0.1.15. Rule CS-002 triggered.",
        "created_at": datetime(2026, 10, 18, 10, 0, 0, tzinfo=timezone.utc),
        "updated_at": datetime(2026, 10, 18, 10, 30, 0, tzinfo=timezone.utc),
    }
    defaults.update(kwargs)
    inc = Incident(**defaults)
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def _make_event(db, event_id="evt-test-01", **kwargs) -> SecurityEvent:
    defaults = {
        "id": event_id,
        "timestamp": datetime(2026, 10, 18, 9, 59, 0, tzinfo=timezone.utc),
        "source_ip": "198.51.100.24",
        "source_location": "External Threat IP",
        "destination_ip": "10.0.1.15",
        "port": 22,
        "protocol": "tcp",
        "event_type": "authentication_failed",
        "severity": "high",
        "status": "blocked",
        "mitre_tactic": "T1110",
        "raw_payload": json.dumps({"reason": "invalid password"}),
    }
    defaults.update(kwargs)
    evt = SecurityEvent(**defaults)
    db.add(evt)
    db.commit()
    db.refresh(evt)
    return evt


def _make_note(db, incident_id: str, note_id="note-test-01", **kwargs) -> IncidentNote:
    defaults = {
        "id": note_id,
        "incident_id": incident_id,
        "author_name": "Sam Analyst",
        "author_role": "Security Analyst",
        "content": "Observed multiple brute-force attempts from IP 198.51.100.24.",
        "note_type": "investigation_note",
        "created_at": datetime(2026, 10, 18, 10, 15, 0, tzinfo=timezone.utc),
    }
    defaults.update(kwargs)
    n = IncidentNote(**defaults)
    db.add(n)
    db.commit()
    db.refresh(n)
    return n


def _make_indicator(db, indicator_id="ioc-test-01", **kwargs) -> ThreatIndicator:
    defaults = {
        "id": indicator_id,
        "indicator_type": "ip",
        "value": "198.51.100.24",
        "threat_score": 88,
        "adversary": "APT-SSH",
        "confidence": "High",
        "status": "active",
        "source": "Threat Intel Feed",
        "tags": "brute_force,ssh",
        "description": "Known malicious brute-force source",
        "created_at": datetime(2026, 10, 1, 0, 0, 0, tzinfo=timezone.utc),
    }
    defaults.update(kwargs)
    ioc = ThreatIndicator(**defaults)
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc


def _make_rule(db, code="CS-002", **kwargs) -> DetectionRule:
    defaults = {
        "id": f"rule-{code.lower()}",
        "code": code,
        "name": "SSH Brute Force",
        "category": "authentication",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
        "severity": "high",
        "status": "active",
        "threshold": "5 attempts in 60s",
        "description": "Detects rapid failed SSH logins.",
    }
    defaults.update(kwargs)
    r = DetectionRule(**defaults)
    db.add(r)
    db.commit()
    db.refresh(r)
    return r


def _make_audit_log(db, incident_id: str, audit_id="audit-test-01", **kwargs) -> AuditLog:
    now = datetime(2026, 10, 18, 10, 5, 0, tzinfo=timezone.utc)
    action = f"INCIDENT_STATUS_UPDATE:{incident_id}:investigating"
    target = "10.0.1.15:22"
    iso_ts = now.isoformat()
    defaults = {
        "id": audit_id,
        "operator": "Sam Analyst",
        "role": "Security Analyst",
        "action": action,
        "target": target,
        "ip_address": "127.0.0.1",
        "status": "SUCCESS",
        "timestamp": now,
        "verification_hash": compute_audit_hash(audit_id, "Sam Analyst", action, target, iso_ts),
    }
    defaults.update(kwargs)
    a = AuditLog(**defaults)
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


# ---------------------------------------------------------------------------
# Test Suite
# ---------------------------------------------------------------------------

class TestEvidencePacketAuthAndRBAC:
    """Requirement 1 & 2: Authentication and RBAC enforcement."""

    def test_unauthenticated_request_rejected(self, unauthenticated_client, db_session):
        inc = _make_incident(db_session, "INC-AUTH-01")
        response = unauthenticated_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 401

    def test_analyst_user_can_export_packet(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-ANALYST-01")
        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200
        data = response.json()
        assert data["incident"]["id"] == inc.id
        assert data["exporter"]["role"] == "security_analyst"

    def test_admin_user_can_export_packet(self, admin_client, db_session):
        inc = _make_incident(db_session, "INC-ADMIN-01")
        response = admin_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200
        data = response.json()
        assert data["incident"]["id"] == inc.id

    def test_viewer_user_can_export_packet(self, viewer_client, db_session):
        inc = _make_incident(db_session, "INC-VIEWER-01")
        response = viewer_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200
        data = response.json()
        assert data["incident"]["id"] == inc.id


class TestEvidencePacketNotFound:
    """Requirement 3: Nonexistent incident returns standard 404."""

    def test_nonexistent_incident_returns_404(self, analyst_client):
        response = analyst_client.get("/api/incidents/INC-DOES-NOT-EXIST/evidence-packet")
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()


class TestEvidencePacketComponents:
    """Requirement 4: Relevant incident details, events, notes, IOCs, rules, and audit records."""

    def test_packet_includes_all_associated_evidence(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-FULL-01")
        _make_event(db_session, "evt-full-01", destination_ip="10.0.1.15", source_ip="198.51.100.24")
        _make_note(db_session, inc.id, "note-full-01", content="Analyst confirmed malicious behavior.")
        _make_indicator(db_session, "ioc-full-01", value="198.51.100.24")
        _make_rule(db_session, "CS-002")
        _make_audit_log(db_session, inc.id, "audit-full-01")

        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200
        data = response.json()

        # Incident details
        assert data["incident"]["id"] == inc.id
        assert data["incident"]["title"] == inc.title
        assert data["incident"]["severity"] == "high"
        assert data["incident"]["status"] == "investigating"

        # Security events
        assert len(data["security_events"]) == 1
        assert data["security_events"][0]["id"] == "evt-full-01"
        assert data["security_events"][0]["source_ip"] == "198.51.100.24"

        # Notes
        assert len(data["investigation_notes"]) == 1
        assert data["investigation_notes"][0]["id"] == "note-full-01"
        assert "confirmed malicious" in data["investigation_notes"][0]["content"]

        # Threat Indicators
        assert len(data["threat_indicators"]) == 1
        assert data["threat_indicators"][0]["value"] == "198.51.100.24"

        # Detection Rules
        assert len(data["detection_rules"]) == 1
        assert data["detection_rules"][0]["code"] == "CS-002"

        # Audit Trail
        assert len(data["audit_trail"]) == 1
        assert data["audit_trail"][0]["id"] == "audit-full-01"

        # Timeline
        assert len(data["timeline"]) >= 4

        # Evidence metadata
        assert "association_methods" in data["evidence_metadata"]
        assert len(data["evidence_metadata"]["limitations"]) > 0


class TestEvidencePacketIsolation:
    """Requirement 5: Unrelated records are strictly excluded."""

    def test_unrelated_records_not_associated(self, analyst_client, db_session):
        # Target incident on 10.0.1.15
        inc_target = _make_incident(db_session, "INC-TARGET-01", affected_asset="10.0.1.15:22")
        _make_event(db_session, "evt-target", destination_ip="10.0.1.15", source_ip="198.51.100.24")
        _make_note(db_session, inc_target.id, "note-target", content="Target note")
        _make_indicator(db_session, "ioc-target", value="198.51.100.24")
        _make_audit_log(db_session, inc_target.id, "audit-target")

        # Completely unrelated incident on 10.0.99.99
        inc_other = _make_incident(
            db_session,
            "INC-OTHER-99",
            title="[CS-010] Reverse Shell on 10.0.99.99",
            affected_asset="10.0.99.99:4444",
            summary="Attack on separate cluster. Rule CS-010.",
        )
        _make_event(db_session, "evt-other", destination_ip="10.0.99.99", source_ip="203.0.113.77")
        _make_note(db_session, inc_other.id, "note-other", content="Other note")
        _make_indicator(db_session, "ioc-other", value="203.0.113.77")
        _make_audit_log(db_session, inc_other.id, "audit-other")

        response = analyst_client.get(f"/api/incidents/{inc_target.id}/evidence-packet")
        assert response.status_code == 200
        data = response.json()

        # Check target events only
        event_ids = [e["id"] for e in data["security_events"]]
        assert "evt-target" in event_ids
        assert "evt-other" not in event_ids

        # Check target notes only
        note_ids = [n["id"] for n in data["investigation_notes"]]
        assert "note-target" in note_ids
        assert "note-other" not in note_ids

        # Check target indicators only
        ioc_values = [i["value"] for i in data["threat_indicators"]]
        assert "198.51.100.24" in ioc_values
        assert "203.0.113.77" not in ioc_values

        # Check target audit only
        audit_ids = [a["id"] for a in data["audit_trail"]]
        assert "audit-target" in audit_ids
        assert "audit-other" not in audit_ids


class TestEvidencePacketTimeline:
    """Requirement 6: Timeline entries returned in deterministic chronological order."""

    def test_timeline_is_chronological(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-TIME-01")
        _make_event(db_session, "evt-1", timestamp=datetime(2026, 10, 18, 9, 30, tzinfo=timezone.utc))
        _make_event(db_session, "evt-2", timestamp=datetime(2026, 10, 18, 9, 45, tzinfo=timezone.utc))
        _make_note(db_session, inc.id, "note-1", created_at=datetime(2026, 10, 18, 10, 10, tzinfo=timezone.utc))
        _make_audit_log(db_session, inc.id, "audit-1", timestamp=datetime(2026, 10, 18, 10, 20, tzinfo=timezone.utc))

        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200
        timeline = response.json()["timeline"]
        assert len(timeline) >= 4

        # Verify ascending timestamp order
        for i in range(len(timeline) - 1):
            assert timeline[i]["timestamp"] <= timeline[i + 1]["timestamp"]


class TestEvidencePacketIntegrityAndDigest:
    """Requirement 7 & 8: Canonical digest recomputation and tamper detection."""

    def test_package_digest_independently_recomputable(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-DIGEST-01")
        _make_event(db_session, "evt-digest", destination_ip="10.0.1.15")
        _make_note(db_session, inc.id, "note-digest")

        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200
        packet = response.json()

        # 1. Verification via service helper
        assert verify_packet_digest(packet) is True

        # 2. Independent manual verification matching the documented canonical spec
        digest_payload = {k: v for k, v in packet.items() if k != "package_integrity"}
        canonical_bytes = json.dumps(
            digest_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        computed_hash = hashlib.sha256(canonical_bytes).hexdigest()
        assert computed_hash == packet["package_integrity"]["digest"]

    def test_modifying_any_field_breaks_package_digest(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-TAMPER-01")
        _make_event(db_session, "evt-tamper", destination_ip="10.0.1.15")
        _make_note(db_session, inc.id, "note-tamper")

        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        packet = response.json()
        original_digest = packet["package_integrity"]["digest"]

        # Tampering with incident title
        tampered_packet_1 = json.loads(json.dumps(packet))
        tampered_packet_1["incident"]["title"] = "Forged Incident Title"
        assert compute_canonical_digest(tampered_packet_1) != original_digest
        assert verify_packet_digest(tampered_packet_1) is False

        # Tampering with note content
        tampered_packet_2 = json.loads(json.dumps(packet))
        tampered_packet_2["investigation_notes"][0]["content"] = "Tampered evidence findings"
        assert compute_canonical_digest(tampered_packet_2) != original_digest
        assert verify_packet_digest(tampered_packet_2) is False

        # Tampering with event telemetry
        tampered_packet_3 = json.loads(json.dumps(packet))
        tampered_packet_3["security_events"][0]["source_ip"] = "8.8.8.8"
        assert compute_canonical_digest(tampered_packet_3) != original_digest
        assert verify_packet_digest(tampered_packet_3) is False


class TestAuditLogIntegrityAndNonMutation:
    """Requirement 9, 10, & 11: Audit log integrity preservation, non-mutation, and audit trail generation."""

    def test_original_audit_hashes_remain_unchanged(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-AUDIT-01")
        original_audit = _make_audit_log(db_session, inc.id, "audit-orig-01")
        orig_hash = original_audit.verification_hash
        assert len(orig_hash) == 64

        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200
        packet = response.json()

        # Check hash inside packet
        audit_in_packet = next(
            a for a in packet["audit_trail"] if a["id"] == "audit-orig-01"
        )
        assert audit_in_packet["verification_hash"] == orig_hash

        # Check hash in database after export
        db_audit = db_session.get(AuditLog, "audit-orig-01")
        assert db_audit.verification_hash == orig_hash

    def test_export_does_not_mutate_operational_records(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-NOMUT-01")
        _make_event(db_session, "evt-nomut-01", destination_ip="10.0.1.15")
        _make_note(db_session, inc.id, "note-nomut-01")
        _make_indicator(db_session, "ioc-nomut-01", value="198.51.100.24")
        _make_rule(db_session, "CS-002")

        # Snapshot counts before export
        inc_count_before = db_session.execute(select(Incident)).scalars().all()
        evt_count_before = db_session.execute(select(SecurityEvent)).scalars().all()
        note_count_before = db_session.execute(select(IncidentNote)).scalars().all()
        ioc_count_before = db_session.execute(select(ThreatIndicator)).scalars().all()
        rule_count_before = db_session.execute(select(DetectionRule)).scalars().all()

        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200

        # Verify counts after export
        inc_count_after = db_session.execute(select(Incident)).scalars().all()
        evt_count_after = db_session.execute(select(SecurityEvent)).scalars().all()
        note_count_after = db_session.execute(select(IncidentNote)).scalars().all()
        ioc_count_after = db_session.execute(select(ThreatIndicator)).scalars().all()
        rule_count_after = db_session.execute(select(DetectionRule)).scalars().all()

        assert len(inc_count_after) == len(inc_count_before)
        assert len(evt_count_after) == len(evt_count_before)
        assert len(note_count_after) == len(note_count_before)
        assert len(ioc_count_after) == len(ioc_count_before)
        assert len(rule_count_after) == len(rule_count_before)

        # Confirm incident fields are untouched
        reloaded_inc = db_session.get(Incident, inc.id)
        assert reloaded_inc.title == inc.title
        assert reloaded_inc.status == inc.status
        assert reloaded_inc.severity == inc.severity

    def test_export_records_audit_log_with_sha256(self, analyst_client, db_session):
        inc = _make_incident(db_session, "INC-AUDITLOG-01")

        response = analyst_client.get(f"/api/incidents/{inc.id}/evidence-packet")
        assert response.status_code == 200

        # Query audit logs for export action
        export_logs = list(
            db_session.execute(
                select(AuditLog).where(
                    AuditLog.action == f"EVIDENCE_PACKET_EXPORTED:{inc.id}"
                )
            )
            .scalars()
            .all()
        )
        assert len(export_logs) == 1
        export_log = export_logs[0]
        assert export_log.status == "SUCCESS"
        assert export_log.verification_hash is not None
        assert len(export_log.verification_hash) == 64
        int(export_log.verification_hash, 16)  # Verify valid hex

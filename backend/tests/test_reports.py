"""
CyberShield AI — Empirical SOC Metrics & Report Generation Test Suite

Tests:
  - Metric calculations with known, controlled timestamp differences.
  - Zero-incident empty states returning explicit 'unavailable' status (no fabricated zeros).
  - Suppression of Incident.updated_at substitution for status transitions.
  - Exclusion of invalid, negative, or unassociated timestamp intervals.
  - Report generation across all 4 report types and formats (JSON, CSV, HTML).
  - XSS prevention through safe HTML escaping.
  - CSV formula injection protection (=, +, -, @ prefix mitigation).
  - Cryptographic audit trail logging for all report generation events.
  - RBAC enforcement (analysts/admins generate, viewers view/download, unauthenticated rejected).
  - Report download media types, headers, and 404 handling.
"""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.models import AuditLog, GeneratedReport, Incident, IncidentNote, SecurityEvent
from app.services.detection import compute_audit_hash


class TestSOCMetricsEngine:
    """Tests for empirical metrics calculations in backend/app/services/metrics.py."""

    def test_metrics_empty_database_returns_unavailable(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/reports/metrics")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_incidents"] == 0
        assert data["mttd_minutes"] is None
        assert data["mttd_status"] == "unavailable"
        assert data["mttc_minutes"] is None
        assert data["mttc_status"] == "unavailable"
        assert data["mttr_minutes"] is None
        assert data["mttr_status"] == "unavailable"
        assert "definitions" in data

    def test_metrics_calculation_with_known_timestamps(self, analyst_client: TestClient, db_session):
        base_time = datetime(2026, 10, 20, 10, 0, 0, tzinfo=timezone.utc)

        # 1. Security Event at T=0
        event = SecurityEvent(
            id="evt-metric-001",
            timestamp=base_time,
            source_ip="198.51.100.22",
            destination_ip="10.0.0.99",
            port=22,
            protocol="SSH",
            event_type="SSH Authentication Failure",
            severity="critical",
            status="flagged",
            created_at=base_time,
        )
        db_session.add(event)

        # 2. Incident created at T + 10 min (MTTD delta = 600 seconds = 10.0 min)
        inc_time = base_time + timedelta(minutes=10)
        incident = Incident(
            id="INC-METRIC-001",
            title="SSH Brute Force Velocity Breach",
            severity="critical",
            status="resolved",
            affected_asset="10.0.0.99",
            assignee_name="Sam Analyst",
            summary="Brute force detected.",
            created_at=inc_time,
            updated_at=inc_time,
        )
        db_session.add(incident)

        # 3. First transition to 'investigating' at T + 25 min (MTTC delta = 15.0 min from incident creation)
        contain_time = inc_time + timedelta(minutes=15)
        contain_note = IncidentNote(
            id="note-metric-001",
            incident_id=incident.id,
            author_name="Sam Analyst",
            author_role="security_analyst",
            content="Status changed from NEW to INVESTIGATING: Triaging active telemetry.",
            note_type="status_change",
            created_at=contain_time,
        )
        db_session.add(contain_note)

        # 4. Final transition to 'resolved' at T + 40 min (MTTR delta = 30.0 min from incident creation)
        resolve_time = inc_time + timedelta(minutes=30)
        resolve_note = IncidentNote(
            id="note-metric-002",
            incident_id=incident.id,
            author_name="Sam Analyst",
            author_role="security_analyst",
            content="Status changed from INVESTIGATING to RESOLVED: Threat mitigated.",
            note_type="status_change",
            created_at=resolve_time,
        )
        db_session.add(resolve_note)

        db_session.commit()

        resp = analyst_client.get("/api/reports/metrics")
        assert resp.status_code == 200
        data = resp.json()

        assert data["total_incidents"] == 1
        assert data["mttd_minutes"] == 10.0
        assert data["mttd_status"] == "available"
        assert data["mttd_sample_count"] == 1

        assert data["mttc_minutes"] == 15.0
        assert data["mttc_status"] == "available"
        assert data["mttc_sample_count"] == 1

        assert data["mttr_minutes"] == 30.0
        assert data["mttr_status"] == "available"
        assert data["mttr_sample_count"] == 1

        assert len(data["top_targeted_assets"]) == 1
        assert data["top_targeted_assets"][0]["asset"] == "10.0.0.99"

        assert len(data["analyst_resolution_stats"]) == 1
        assert data["analyst_resolution_stats"][0]["analyst"] == "Sam Analyst"

    def test_metrics_missing_status_transitions_not_substituted_with_updated_at(
        self, analyst_client: TestClient, db_session
    ):
        """
        Verify that an incident with an updated_at timestamp but NO status change note
        does NOT use updated_at as a fabricated containment/resolution timestamp.
        """
        now = datetime.now(timezone.utc)
        incident = Incident(
            id="INC-NO-NOTES-001",
            title="Unannotated Incident",
            severity="medium",
            status="investigating",
            affected_asset="10.0.0.88",
            summary="Unannotated incident test summary.",
            created_at=now - timedelta(hours=2),
            updated_at=now,  # updated_at is later, but no note exists
        )
        db_session.add(incident)
        db_session.commit()

        resp = analyst_client.get("/api/reports/metrics")
        assert resp.status_code == 200
        data = resp.json()

        # MTTC and MTTR must remain unavailable because no verified transition note exists
        assert data["mttc_minutes"] is None
        assert data["mttc_status"] == "unavailable"
        assert data["mttr_minutes"] is None
        assert data["mttr_status"] == "unavailable"

    def test_metrics_negative_interval_excluded(self, analyst_client: TestClient, db_session):
        """Events timestamped AFTER an incident creation are excluded from MTTD calculation."""
        now = datetime.now(timezone.utc)
        incident = Incident(
            id="INC-ANOMALY-001",
            title="Future Event Test Incident",
            severity="low",
            status="new",
            affected_asset="10.0.0.77",
            summary="Future event anomaly test summary.",
            created_at=now,
            updated_at=now,
        )
        # Event timestamped 5 minutes in the future relative to incident creation
        event = SecurityEvent(
            id="evt-future-001",
            timestamp=now + timedelta(minutes=5),
            source_ip="192.168.1.1",
            destination_ip="10.0.0.77",
            port=80,
            protocol="HTTP",
            event_type="Web Traffic",
            severity="low",
            status="allowed",
            created_at=now,
        )
        db_session.add(incident)
        db_session.add(event)
        db_session.commit()

        resp = analyst_client.get("/api/reports/metrics")
        assert resp.status_code == 200
        data = resp.json()
        assert data["mttd_minutes"] is None
        assert data["mttd_status"] == "unavailable"


class TestReportGenerationAndSecurity:
    """Tests for on-demand report generation, HTML escaping, and CSV formula injection."""

    def test_generate_executive_ops_report_json(self, analyst_client: TestClient):
        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "executive_ops", "format": "json"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["report_type"] == "executive_ops"
        assert data["format"] == "json"
        assert "NIST CSF" in data["title"] or "Executive" in data["title"]

    def test_generate_compliance_audit_report_html(self, analyst_client: TestClient, db_session):
        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "compliance_audit", "format": "html"},
        )
        assert resp.status_code == 201
        report_id = resp.json()["id"]

        # Fetch report from DB and verify compliance disclaimer is in content
        report = db_session.get(GeneratedReport, report_id)
        assert report is not None
        assert "Compliance Disclaimer" in report.content
        assert "internal audit evidence summary" in report.content
        assert "does not constitute an independent certified SOC 2" in report.content

    def test_generate_mitre_posture_report_csv(self, analyst_client: TestClient, db_session):
        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "mitre_posture", "format": "csv"},
        )
        assert resp.status_code == 201
        report_id = resp.json()["id"]

        report = db_session.get(GeneratedReport, report_id)
        assert report is not None
        assert "Tactic ID" in report.content
        assert "Techniques Covered" in report.content

    def test_generate_incident_postmortem_html(self, analyst_client: TestClient, db_session):
        now = datetime.now(timezone.utc)
        incident = Incident(
            id="INC-PM-TEST",
            title="Critical Ingress Ransomware Match",
            severity="critical",
            status="investigating",
            affected_asset="10.0.0.12",
            assignee_name="Sam Analyst",
            summary="Ransomware signature detected.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)
        db_session.commit()

        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "incident_postmortem", "format": "html", "incident_id": "INC-PM-TEST"},
        )
        assert resp.status_code == 201
        report_id = resp.json()["id"]

        report = db_session.get(GeneratedReport, report_id)
        assert report is not None
        assert "INC-PM-TEST" in report.content
        assert "Critical Ingress Ransomware Match" in report.content

    def test_html_escaping_prevents_xss(self, analyst_client: TestClient, db_session):
        """Ensure malicious HTML/scripts in incident metadata are escaped in HTML reports."""
        now = datetime.now(timezone.utc)
        malicious_title = "<script>alert('pwned')</script>"
        incident = Incident(
            id="INC-XSS-TEST",
            title=malicious_title,
            severity="critical",
            status="new",
            affected_asset="10.0.0.13",
            summary="<img src=x onerror=alert(1)>",
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)
        db_session.commit()

        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "incident_postmortem", "format": "html", "incident_id": "INC-XSS-TEST"},
        )
        assert resp.status_code == 201
        report = db_session.get(GeneratedReport, resp.json()["id"])
        assert report is not None
        # Unescaped script tag must NOT be present
        assert "<script>" not in report.content
        assert "<img src=x" not in report.content
        # Escaped versions must be present
        assert "&lt;script&gt;alert(&#x27;pwned&#x27;)&lt;/script&gt;" in report.content or "&lt;script&gt;" in report.content

    def test_csv_formula_injection_mitigation(self, analyst_client: TestClient, db_session):
        """Ensure spreadsheet formula prefixes (=, +, -, @) are sanitized with prepended apostrophe."""
        now = datetime.now(timezone.utc)
        formula_asset = "=cmd|'/C calc'!A0"
        incident = Incident(
            id="INC-CSV-FORMULA",
            title="Formula Injection Vector",
            severity="high",
            status="new",
            affected_asset=formula_asset,
            summary="CSV injection test.",
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)
        db_session.commit()

        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "executive_ops", "format": "csv"},
        )
        assert resp.status_code == 201
        report = db_session.get(GeneratedReport, resp.json()["id"])
        assert report is not None
        # The formula must be escaped with a leading apostrophe
        assert "'=cmd|'/C calc'!A0" in report.content

    def test_report_generation_records_audit_log(self, analyst_client: TestClient, db_session):
        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "executive_ops", "format": "json"},
        )
        assert resp.status_code == 201
        report_id = resp.json()["id"]

        audit = (
            db_session.query(AuditLog)
            .filter(AuditLog.action.like(f"REPORT_GENERATED:{report_id}:%"))
            .first()
        )
        assert audit is not None
        assert audit.operator == "Sam Analyst"
        assert audit.status == "SUCCESS"

    def test_invalid_report_type_returns_422(self, analyst_client: TestClient):
        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "unsupported_type", "format": "json"},
        )
        assert resp.status_code == 422

    def test_invalid_format_returns_422(self, analyst_client: TestClient):
        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "executive_ops", "format": "exe"},
        )
        assert resp.status_code == 422


class TestReportDownloadAndRBAC:
    """Tests for report download, listing, and RBAC authorization."""

    def test_list_reports_pagination(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/reports?page=1&page_size=2")
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data
        assert len(data["items"]) <= 2
        assert "total" in data

    def test_list_reports_filter_by_format(self, analyst_client: TestClient):
        analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "executive_ops", "format": "csv"},
        )
        resp = analyst_client.get("/api/reports?format=csv")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] >= 1
        assert all(item["format"] == "csv" for item in data["items"])

        invalid_resp = analyst_client.get("/api/reports?format=exe")
        assert invalid_resp.status_code == 422

    def test_download_report_headers_and_content(self, analyst_client: TestClient):
        # Generate an HTML report
        gen_resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "executive_ops", "format": "html"},
        )
        assert gen_resp.status_code == 201
        report_id = gen_resp.json()["id"]

        # Download report
        dl_resp = analyst_client.get(f"/api/reports/{report_id}/download")
        assert dl_resp.status_code == 200
        assert "text/html" in dl_resp.headers["Content-Type"]
        assert f'filename="{report_id.lower()}_executive_ops.html"' in dl_resp.headers["Content-Disposition"]
        assert "<!DOCTYPE html>" in dl_resp.text

    def test_download_report_not_found(self, analyst_client: TestClient):
        resp = analyst_client.get("/api/reports/REP-NONEXISTENT/download")
        assert resp.status_code == 404

    def test_generate_report_requires_analyst_role(self, viewer_client: TestClient):
        resp = viewer_client.post(
            "/api/reports/generate",
            json={"report_type": "executive_ops", "format": "json"},
        )
        assert resp.status_code == 403

    def test_viewer_can_view_metrics_and_download_reports(self, viewer_client: TestClient, analyst_client: TestClient):
        # Metrics endpoint is accessible to viewers
        metrics_resp = viewer_client.get("/api/reports/metrics")
        assert metrics_resp.status_code == 200

        # Reports list is accessible to viewers
        list_resp = viewer_client.get("/api/reports")
        assert list_resp.status_code == 200
        report_id = list_resp.json()["items"][0]["id"]

        # Report download is accessible to viewers
        dl_resp = viewer_client.get(f"/api/reports/{report_id}/download")
        assert dl_resp.status_code == 200

    def test_unauthenticated_request_rejected(self, unauthenticated_client: TestClient):
        resp = unauthenticated_client.get("/api/reports/metrics")
        assert resp.status_code == 401

    def test_postmortem_redacts_credentials_and_tokens(self, analyst_client: TestClient, db_session):
        """Ensure incident summary and notes containing credentials or Bearer tokens are redacted."""
        now = datetime.now(timezone.utc)
        incident = Incident(
            id="INC-SECRET-TEST",
            title="Credential Leak Incident",
            severity="critical",
            status="investigating",
            affected_asset="10.0.0.50",
            assignee_name="Sam Analyst",
            summary='Sensitive dump: password="SuperSecret123!" and api_key: "abcdef1234567890"',
            created_at=now,
            updated_at=now,
        )
        db_session.add(incident)

        note = IncidentNote(
            id="note-secret-001",
            incident_id=incident.id,
            author_name="Sam Analyst",
            author_role="security_analyst",
            content="Captured header: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.dummy",
            note_type="investigation",
            created_at=now,
        )
        db_session.add(note)
        db_session.commit()

        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "incident_postmortem", "format": "json", "incident_id": "INC-SECRET-TEST"},
        )
        assert resp.status_code == 201
        report = db_session.get(GeneratedReport, resp.json()["id"])
        assert report is not None
        assert "SuperSecret123!" not in report.content
        assert "[REDACTED_SECRET]" in report.content
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in report.content
        assert "[REDACTED_TOKEN]" in report.content

    def test_compliance_report_flags_tampered_audit_logs(self, analyst_client: TestClient, db_session):
        """Verify that an altered audit log entry is detected and reflected in the compliance report."""
        now = datetime.now(timezone.utc)
        audit_id = "audit-tamper-001"
        operator = "Attacker"
        action = "UNAUTHORIZED_ADMIN_ROLE_CHANGE"
        target = "User:admin"
        tampered_entry = AuditLog(
            id=audit_id,
            operator=operator,
            role="security_analyst",
            action=action,
            target=target,
            ip_address="198.51.100.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash="invalid_forged_hash_value_123456789",  # Tampered hash
        )
        db_session.add(tampered_entry)
        db_session.commit()

        resp = analyst_client.post(
            "/api/reports/generate",
            json={"report_type": "compliance_audit", "format": "json"},
        )
        assert resp.status_code == 201
        report = db_session.get(GeneratedReport, resp.json()["id"])
        assert report is not None
        import json
        data = json.loads(report.content)
        integrity = data["audit_integrity"]
        assert integrity["tamper_detected_count"] >= 1
        assert integrity["verification_rate_percent"] < 100.0

    def test_report_retention_purge_analyst_forbidden(self, analyst_client: TestClient):
        """Analyst role cannot purge report retention (403 Forbidden)."""
        fail_resp = analyst_client.delete("/api/reports/retention?retention_days=90")
        assert fail_resp.status_code == 403

    def test_report_retention_purge_admin_success(self, admin_client: TestClient, db_session):
        """Admin can purge expired reports; records audit log and deletes from DB."""
        old_time = datetime.now(timezone.utc) - timedelta(days=120)
        old_report = GeneratedReport(
            id="REP-EXPIRED-001",
            report_type="executive_ops",
            title="Old Report",
            format="json",
            period="June 2026",
            summary="Expired test report",
            content="{}",
            file_size_bytes=2,
            created_by="Admin",
            created_role="admin",
            created_at=old_time,
        )
        db_session.add(old_report)
        db_session.commit()

        ok_resp = admin_client.delete("/api/reports/retention?retention_days=90")
        assert ok_resp.status_code == 200
        assert ok_resp.json()["purged_count"] >= 1

        # Check DB that expired report is deleted
        assert db_session.get(GeneratedReport, "REP-EXPIRED-001") is None

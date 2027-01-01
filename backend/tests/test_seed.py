"""
CyberShield AI — Phase 11 H2 Seed Script Regression Tests

Verifies:
  - Seeded detection rule codes (CS-001..CS-020) and valid MITRE technique IDs.
  - Compatibility with MitreService, DetectionEngine, SimulationEngine, SigmaExporter, and AIAnalysisEngine playbooks.
  - Seeded audit log hashes use canonical compute_audit_hash and pass Compliance Audit verification (even across sessions).
  - Phase 10 tables (AlertNotification, GeneratedReport, IntegrationConnector) are cleaned up in FK-safe order.
  - Unrelated non-demo user records are preserved across default seed invocations.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

# Ensure backend/ is importable when pytest runs from repo root
BACKEND_DIR = str(Path(__file__).resolve().parents[1])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.models import (
    AlertNotification,
    AuditLog,
    DetectionRule,
    GeneratedReport,
    Incident,
    IntegrationConnector,
    SecurityEvent,
    User,
)
from app.services.ai_analysis import AIAnalysisEngine
from app.services.auth import hash_password
from app.services.detection import DetectionEngine, compute_audit_hash
from app.services.mitre import MitreService
from app.services.reporting import REPORT_COMPLIANCE_AUDIT, ReportGenerator
from app.services.simulation import SigmaExporter, SimulationEngine
from seed import RULES_RAW, seed


class TestSeedMappingsAndCompatibility:
    """Verify seeded detection rules, MITRE mappings, and engine compatibility."""

    def test_seeded_rule_codes_and_mitre_ids(self, db_session):
        seed(db=db_session)

        rules = db_session.execute(select(DetectionRule)).scalars().all()
        assert len(rules) == len(RULES_RAW)

        by_code = {r.code: r for r in rules}
        for code, _name, _cat, mitre_id, _mname, _sev, _stat, _thresh, _trig in RULES_RAW:
            assert code in by_code
            assert by_code[code].mitre_id == mitre_id
            assert by_code[code].mitre_id.startswith("T")

    def test_seeded_rules_work_with_mitre_detection_simulation_and_playbooks(self, db_session):
        seed(db=db_session)

        # 1. MitreService maps seeded rules into catalog techniques
        matrix = MitreService(db_session).get_matrix()
        assert matrix["summary"]["mapped_techniques_count"] > 0
        assert matrix["summary"]["total_active_rules"] > 0

        # 2. DetectionEngine finds CS-001 by canonical code and triggers on matching event
        event = SecurityEvent(
            id="evt-seed-compat-001",
            timestamp=datetime.now(timezone.utc),
            source_ip="185.220.101.47",
            destination_ip="10.0.1.99",
            port=443,
            protocol="TCP",
            event_type="TOR Exit Node Contact",
            severity="critical",
            status="blocked",
        )
        db_session.add(event)
        db_session.flush()

        matches = DetectionEngine(db_session).evaluate_event(event)
        assert any(m.rule_code == "CS-001" and m.mitre_id == "T1090" for m in matches)

        # 3. SimulationEngine and SigmaExporter recognize CS-001
        cs001 = db_session.execute(
            select(DetectionRule).where(DetectionRule.code == "CS-001")
        ).scalars().first()
        assert cs001 is not None

        sim = SimulationEngine(db_session).simulate(cs001)
        assert sim["rule_code"] == "CS-001"
        assert sim["match_count"] >= 1

        sigma = SigmaExporter.export(cs001)
        assert "TOR" in sigma["sigma_yaml"] or "tor" in sigma["sigma_yaml"].lower()

        # 4. AIAnalysisEngine playbook lookup succeeds for seeded codes
        pb = AIAnalysisEngine(db_session).get_playbook("CS-001")
        assert pb is not None
        assert pb["rule_code"] == "CS-001"


class TestSeedAuditIntegrity:
    """Verify seeded audit records match canonical compute_audit_hash and pass compliance checks."""

    def test_seeded_audit_hashes_pass_compliance_verification(self, db_session):
        seed(db=db_session)
        # Expire session cache so timestamps are re-read from SQLite (naive DateTime roundtrip)
        db_session.expire_all()

        logs = db_session.execute(select(AuditLog)).scalars().all()
        assert len(logs) > 0
        for log in logs:
            ts_norm = (
                log.timestamp.replace(tzinfo=timezone.utc)
                if log.timestamp.tzinfo is None
                else log.timestamp
            )
            expected = compute_audit_hash(
                log.id, log.operator, log.action, log.target, ts_norm.isoformat()
            )
            assert log.verification_hash == expected

        admin = User(
            id="usr-seed-audit-admin",
            username="seed_audit_admin",
            email="audit-admin@example.org",
            hashed_password=hash_password("AuditTestPass123!"),
            full_name="Audit Test Admin",
            role="admin",
            is_active=True,
        )
        db_session.add(admin)
        db_session.commit()

        report = ReportGenerator(db_session, admin).generate(REPORT_COMPLIANCE_AUDIT, "json")
        payload = json.loads(report.content)
        assert payload["audit_integrity"]["tamper_detected_count"] == 0
        assert payload["audit_integrity"]["verification_rate_percent"] == 100.0


class TestSeedPhase10CleanupAndUserProtection:
    """Verify Phase 10 cleanup respects FKs and unrelated user accounts are preserved."""

    def test_seed_clears_phase10_tables_respecting_foreign_keys(self, db_session):
        seed(db=db_session)
        inc = db_session.execute(select(Incident)).scalars().first()
        assert inc is not None

        # Insert Phase 10 records referencing seeded incident and standalone tables
        db_session.add(
            AlertNotification(
                id="ALT-SEED-CLEANUP-1",
                incident_id=inc.id,
                title="Test Alert",
                severity="high",
                channel="Slack",
                status="dispatched",
                target_asset="10.0.0.1",
                summary="Cleanup test alert",
            )
        )
        db_session.add(
            GeneratedReport(
                id="REP-SEED-CLEANUP-1",
                report_type="executive_ops",
                title="Test Report",
                format="json",
                period="Test",
                summary="Cleanup test report",
                content="{}",
                file_size_bytes=2,
                created_by="test",
                created_role="admin",
            )
        )
        db_session.add(
            IntegrationConnector(
                id="conn-seed-cleanup-1",
                name="Cleanup Test Connector",
                connector_type="syslog",
                category="network",
                status="connected",
                created_by="test",
                created_role="admin",
            )
        )
        db_session.commit()

        # Re-running seed clears Phase 10 tables cleanly without FK violations
        seed(db=db_session)

        assert db_session.get(AlertNotification, "ALT-SEED-CLEANUP-1") is None
        assert db_session.get(GeneratedReport, "REP-SEED-CLEANUP-1") is None
        assert db_session.get(IntegrationConnector, "conn-seed-cleanup-1") is None

    def test_seed_preserves_unrelated_non_demo_users(self, db_session):
        custom_user = User(
            id="usr-real-custom-001",
            username="real_soc_engineer",
            email="real_soc@example.org",
            hashed_password=hash_password("CustomStrongPass123!"),
            full_name="Real SOC Engineer",
            role="security_analyst",
            is_active=True,
        )
        db_session.add(custom_user)
        db_session.commit()

        seed(db=db_session)

        # Unrelated user remains intact and no hardcoded demo users are created
        preserved = db_session.get(User, "usr-real-custom-001")
        assert preserved is not None
        assert preserved.username == "real_soc_engineer"

        all_users = db_session.execute(select(User)).scalars().all()
        assert len(all_users) == 1
        assert all_users[0].id == "usr-real-custom-001"

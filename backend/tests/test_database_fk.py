"""
CyberShield AI — Phase 11 M6 Regression Tests:
  SQLite Runtime Foreign-Key Enforcement (PRAGMA foreign_keys=ON)
"""

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.database import Base, enable_sqlite_foreign_keys, engine as runtime_engine
from app.models import (
    AlertNotification,
    Incident,
    IncidentNote,
    User,
    UserPreference,
)
from app.services.auth import hash_password


def _make_isolated_sqlite_engine(tmp_path, name="fk_test.db"):
    """Create an isolated file-backed SQLite engine with NullPool and runtime FK setup."""
    db_file = tmp_path / name
    eng = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        poolclass=NullPool,
    )
    enable_sqlite_foreign_keys(eng)
    Base.metadata.create_all(bind=eng)
    return eng


class TestSQLiteForeignKeyEnforcement:
    """Verify PRAGMA foreign_keys=ON across runtime and isolated SQLite connections."""

    def test_runtime_engine_enables_foreign_keys_on_new_connection(self):
        if runtime_engine.dialect.name == "sqlite":
            with runtime_engine.connect() as conn:
                fk_enabled = conn.execute(text("PRAGMA foreign_keys")).scalar_one()
            assert fk_enabled == 1

    def test_non_sqlite_dialect_is_skipped_cleanly(self):
        class FakeDialect:
            name = "postgresql"

        class FakeEngine:
            dialect = FakeDialect()

        # Must be a safe no-op without raising or attaching SQLite pragmas
        enable_sqlite_foreign_keys(FakeEngine())

    def test_foreign_keys_persist_across_separate_connections(self, tmp_path):
        eng = _make_isolated_sqlite_engine(tmp_path, "multi_conn.db")
        try:
            # NullPool creates a distinct live DBAPI connection for each open connect()
            with eng.connect() as conn1, eng.connect() as conn2:
                assert conn1.connection.dbapi_connection is not conn2.connection.dbapi_connection
                assert conn1.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
                assert conn2.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        finally:
            eng.dispose()

    def test_orphan_child_inserts_fail_with_integrity_error(self, tmp_path):
        eng = _make_isolated_sqlite_engine(tmp_path, "orphan_reject.db")
        Session = sessionmaker(bind=eng, autocommit=False, autoflush=False)

        try:
            # 1. IncidentNote referencing nonexistent incident
            db = Session()
            try:
                db.add(
                    IncidentNote(
                        id=f"NOTE-{uuid.uuid4().hex[:8]}",
                        incident_id="INC-DOES-NOT-EXIST",
                        author_name="Tester",
                        author_role="security_analyst",
                        content="Orphan note",
                        note_type="investigation_note",
                        created_at=datetime.now(timezone.utc),
                    )
                )
                with pytest.raises(IntegrityError):
                    db.commit()
                db.rollback()
            finally:
                db.close()

            # 2. UserPreference referencing nonexistent user
            db = Session()
            try:
                db.add(
                    UserPreference(
                        id=f"PREF-{uuid.uuid4().hex[:8]}",
                        user_id="USR-DOES-NOT-EXIST",
                    )
                )
                with pytest.raises(IntegrityError):
                    db.commit()
                db.rollback()
            finally:
                db.close()

            # 3. AlertNotification referencing nonexistent incident
            db = Session()
            try:
                db.add(
                    AlertNotification(
                        id=f"ALT-{uuid.uuid4().hex[:8]}",
                        incident_id="INC-DOES-NOT-EXIST",
                        title="Orphan Alert",
                        severity="high",
                        channel="Slack",
                        status="dispatched",
                        target_asset="10.0.0.1",
                        summary="Should fail FK check",
                    )
                )
                with pytest.raises(IntegrityError):
                    db.commit()
                db.rollback()
            finally:
                db.close()
        finally:
            eng.dispose()

    def test_valid_parent_child_inserts_and_cascade_deletes(self, tmp_path):
        eng = _make_isolated_sqlite_engine(tmp_path, "valid_and_cascade.db")
        Session = sessionmaker(bind=eng, autocommit=False, autoflush=False)
        now = datetime.now(timezone.utc)

        try:
            db = Session()
            try:
                user_id = f"usr-fk-{uuid.uuid4().hex[:6]}"
                pref_id = f"pref-fk-{uuid.uuid4().hex[:6]}"
                inc_id = f"inc-fk-{uuid.uuid4().hex[:6]}"
                note_id = f"note-fk-{uuid.uuid4().hex[:6]}"
                alert_linked_id = f"alt-fk-{uuid.uuid4().hex[:6]}"
                alert_standalone_id = f"alt-free-{uuid.uuid4().hex[:6]}"

                user = User(
                    id=user_id,
                    username=f"fk_user_{uuid.uuid4().hex[:6]}",
                    email=f"fk_{uuid.uuid4().hex[:6]}@cybershield.local",
                    hashed_password=hash_password("StrongFkPass2026!"),
                    full_name="FK Tester",
                    role="security_analyst",
                    is_active=True,
                    created_at=now,
                )
                pref = UserPreference(
                    id=pref_id,
                    user_id=user_id,
                    default_landing_page="incidents",
                    events_page_size=50,
                )
                inc = Incident(
                    id=inc_id,
                    title="FK Validation Incident",
                    severity="high",
                    status="new",
                    affected_asset="10.0.1.25",
                    events_count=1,
                    summary="Valid parent incident",
                    created_at=now,
                    updated_at=now,
                )
                note = IncidentNote(
                    id=note_id,
                    incident_id=inc_id,
                    author_name="FK Tester",
                    author_role="security_analyst",
                    content="Valid child investigation note",
                    note_type="investigation_note",
                    created_at=now,
                )
                linked_alert = AlertNotification(
                    id=alert_linked_id,
                    incident_id=inc_id,
                    title="Linked Incident Alert",
                    severity="high",
                    channel="PagerDuty",
                    status="dispatched",
                    target_asset="10.0.1.25",
                    summary="Valid FK alert",
                    dispatched_at=now,
                    created_at=now,
                )
                standalone_alert = AlertNotification(
                    id=alert_standalone_id,
                    incident_id=None,
                    title="Standalone Nullable Alert",
                    severity="medium",
                    channel="Slack",
                    status="dispatched",
                    target_asset="10.0.1.30",
                    summary="Nullable FK remains allowed",
                    dispatched_at=now,
                    created_at=now,
                )

                db.add_all([user, pref, inc, note, linked_alert, standalone_alert])
                db.commit()

                # Verify valid parent-child rows persisted across sessions
                assert db.get(IncidentNote, note_id) is not None
                assert db.get(AlertNotification, alert_linked_id) is not None
                assert db.get(AlertNotification, alert_standalone_id) is not None
                assert db.get(UserPreference, pref_id) is not None

                # Delete parents and verify actual model ON DELETE CASCADE / ORM cascade
                db.delete(inc)
                db.delete(user)
                db.commit()
            finally:
                db.close()

            # Re-verify in a brand-new session/connection
            verify_db = Session()
            try:
                assert verify_db.get(Incident, inc_id) is None
                assert verify_db.get(IncidentNote, note_id) is None
                assert verify_db.get(AlertNotification, alert_linked_id) is None
                assert verify_db.get(User, user_id) is None
                assert verify_db.get(UserPreference, pref_id) is None
                # Standalone alert with NULL incident_id must NOT be deleted
                assert (
                    verify_db.execute(
                        select(AlertNotification).where(
                            AlertNotification.id == alert_standalone_id
                        )
                    )
                    .scalars()
                    .first()
                    is not None
                )
            finally:
                verify_db.close()
        finally:
            eng.dispose()

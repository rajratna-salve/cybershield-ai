"""
CyberShield AI — Phase 13 Step 2: PostgreSQL Readiness Tests

Verifies (without requiring a live PostgreSQL server):
1. PostgreSQL URL normalization (postgres://, postgresql://, postgresql+psycopg://).
2. SQLite URL resolution regression.
3. PostgreSQL engine pooling configuration arguments.
4. Alembic initial migration covers all 13 tables, FKs, ON DELETE CASCADE,
   unique indexes, composite index, and nullability matching Base.metadata.
5. Canonical UTC audit timestamp normalization (naive UTC and non-UTC offset).
6. SQLite-to-PostgreSQL migration utility dry-run and non-PostgreSQL rejection.
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings, resolve_database_url
from app.database import Base
from app.models import AuditLog, User
from app.services.auth import hash_password
from app.services.detection import compute_audit_hash
from app.services.reporting import REPORT_COMPLIANCE_AUDIT, ReportGenerator
from scripts.migrate_sqlite_to_postgres import MIGRATION_MODELS, migrate_sqlite_to_target


class TestDatabaseUrlNormalization:
    """Verify PostgreSQL and SQLite URL resolution rules."""

    def test_legacy_postgres_url_normalized_to_psycopg(self):
        assert (
            resolve_database_url("postgres://user:pass@db.host:5432/cybershield")
            == "postgresql+psycopg://user:pass@db.host:5432/cybershield"
        )

    def test_standard_postgresql_url_normalized_to_psycopg(self):
        assert (
            resolve_database_url("postgresql://user:pass@db.host:5432/cybershield?sslmode=require")
            == "postgresql+psycopg://user:pass@db.host:5432/cybershield?sslmode=require"
        )

    def test_psycopg_url_preserved(self):
        url = "postgresql+psycopg://user:pass@db.host:5432/cybershield"
        assert resolve_database_url(url) == url

    def test_sqlite_in_memory_and_relative_preserved(self):
        assert resolve_database_url("sqlite:///:memory:") == "sqlite:///:memory:"
        resolved = resolve_database_url("sqlite:///./custom.db", base_dir=Path("E:/tmp/be"))
        assert resolved == "sqlite:///E:/tmp/be/custom.db"

    def test_settings_pool_defaults_and_normalization(self):
        cfg = Settings(
            _env_file=None,
            DATABASE_URL="postgres://u:p@localhost:5432/testdb",
        )
        assert cfg.DATABASE_URL == "postgresql+psycopg://u:p@localhost:5432/testdb"
        assert cfg.DB_POOL_SIZE == 5
        assert cfg.DB_MAX_OVERFLOW == 10
        assert cfg.DB_POOL_RECYCLE == 1800


class TestAlembicInitialMigration:
    """Verify 0001_initial_schema matches SQLAlchemy Base.metadata on a temp SQLite DB."""

    def test_alembic_upgrade_and_downgrade_match_metadata(self, tmp_path, monkeypatch):
        temp_db = tmp_path / "alembic_test.db"
        temp_url = f"sqlite:///{temp_db.as_posix()}"

        import app.config as app_config
        monkeypatch.setattr(app_config.settings, "DATABASE_URL", temp_url)

        alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

        # Upgrade to head on a brand-new temp DB
        command.upgrade(alembic_cfg, "head")

        engine = create_engine(temp_url)
        try:
            insp = inspect(engine)
            migrated_tables = set(insp.get_table_names()) - {"alembic_version"}
            metadata_tables = set(Base.metadata.tables.keys())
            assert migrated_tables == metadata_tables
            assert len(migrated_tables) == 13

            for table_name, table in Base.metadata.tables.items():
                # Check columns & nullability
                insp_cols = {c["name"]: c for c in insp.get_columns(table_name)}
                assert set(insp_cols.keys()) == {c.name for c in table.columns}
                for col in table.columns:
                    assert bool(insp_cols[col.name]["nullable"]) == bool(col.nullable), (
                        f"Nullability mismatch on {table_name}.{col.name}"
                    )

                # Check indexes (including unique & composite)
                insp_idxs = {
                    idx["name"]: (tuple(idx["column_names"]), bool(idx["unique"]))
                    for idx in insp.get_indexes(table_name)
                }
                meta_idxs = {
                    idx.name: (tuple(c.name for c in idx.columns), bool(idx.unique))
                    for idx in table.indexes
                }
                assert insp_idxs == meta_idxs, f"Index mismatch on {table_name}"

                # Check foreign keys & ON DELETE CASCADE
                insp_fks = {
                    (tuple(fk["constrained_columns"]), fk["referred_table"], fk["options"].get("ondelete"))
                    for fk in insp.get_foreign_keys(table_name)
                }
                meta_fks = {
                    ((fk.parent.name,), fk.column.table.name, fk.ondelete)
                    for fk in table.foreign_keys
                }
                assert insp_fks == meta_fks, f"FK mismatch on {table_name}"
        finally:
            engine.dispose()

        # Verify clean downgrade to base
        command.downgrade(alembic_cfg, "base")
        engine = create_engine(temp_url)
        try:
            insp = inspect(engine)
            assert set(insp.get_table_names()) - {"alembic_version"} == set()
        finally:
            engine.dispose()


class TestAuditTimestampNormalization:
    """Verify compliance report hashes stay valid across non-UTC timezone offsets."""

    def test_non_utc_aware_timestamp_normalizes_to_utc_before_hashing(self):
        utc_now = datetime.now(timezone.utc).replace(microsecond=123456)
        ist_tz = timezone(timedelta(hours=5, minutes=30))
        ist_timestamp = utc_now.astimezone(ist_tz)

        admin = User(
            id="usr-tz-admin",
            username="tz_admin",
            email="tz_admin@example.test",
            hashed_password=hash_password("StrongPass123!"),
            full_name="TZ Admin",
            role="admin",
            is_active=True,
        )
        audit = AuditLog(
            id="aud-tz-001",
            operator="tz_admin",
            role="admin",
            action="TEST_TZ_CHECK",
            target="System",
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=ist_timestamp,
            verification_hash=compute_audit_hash(
                "aud-tz-001", "tz_admin", "TEST_TZ_CHECK", "System", utc_now.isoformat()
            ),
        )

        # Simulate PostgreSQL TIMESTAMPTZ returning a timezone-aware non-UTC datetime
        class _FakeScalars:
            def __init__(self, items):
                self._items = items

            def all(self):
                return self._items

        class _FakeResult:
            def __init__(self, items=None, scalar=0):
                self._items = items or []
                self._scalar = scalar

            def scalars(self):
                return _FakeScalars(self._items)

            def scalar_one(self):
                return self._scalar

        class _FakeSession:
            def execute(self, stmt):
                sql = str(stmt).lower()
                if "from audit_logs" in sql:
                    return _FakeResult([audit])
                if "from users" in sql:
                    return _FakeResult([admin])
                return _FakeResult(scalar=0)

            def add(self, _obj):
                pass

            def commit(self):
                pass

            def refresh(self, _obj):
                pass

        import json
        report = ReportGenerator(_FakeSession(), admin).generate(REPORT_COMPLIANCE_AUDIT, "json")
        payload = json.loads(report.content)
        assert payload["audit_integrity"]["tamper_detected_count"] == 0
        assert payload["audit_integrity"]["verification_rate_percent"] == 100.0


class TestMigrationUtilitySafeguards:
    """Verify migration utility rejects unsafe targets and supports dry-run read-only mode."""

    def test_migration_covers_all_13_models(self):
        assert {m.__table__.name for m in MIGRATION_MODELS} == set(Base.metadata.tables.keys())
        assert len(MIGRATION_MODELS) == 13

    def test_rejects_non_postgres_target(self, tmp_path):
        src = tmp_path / "src.db"
        src.touch()
        with pytest.raises(ValueError, match="PostgreSQL"):
            migrate_sqlite_to_target(src, "sqlite:///other.db", dry_run=True)

    def test_dry_run_reads_sqlite_without_modifying_it(self, tmp_path):
        src = tmp_path / "source.db"
        src_engine = create_engine(f"sqlite:///{src.as_posix()}")
        Base.metadata.create_all(src_engine)
        with src_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_logs "
                    "(id, operator, role, action, target, ip_address, status, verification_hash, timestamp) "
                    "VALUES ('a1', 'op', 'admin', 'ACT', 'TGT', '127.0.0.1', 'SUCCESS', 'hash', '2027-01-01 00:00:00')"
                )
            )
        src_engine.dispose()

        before_bytes = src.read_bytes()
        counts = migrate_sqlite_to_target(
            src,
            "postgres://user:pass@localhost:5432/unused",
            dry_run=True,
        )
        assert counts["audit_logs"] == 1
        assert counts["users"] == 0
        assert src.read_bytes() == before_bytes

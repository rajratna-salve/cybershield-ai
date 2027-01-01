"""
CyberShield AI — Safe SQLite-to-PostgreSQL Data Migration Utility

Transfers all 13 tables from a read-only SQLite database into a PostgreSQL
target database while preserving IDs, bcrypt hashes, timestamps (UTC),
audit logs, and SHA-256 verification digests.

Safety guarantees:
- Opens SQLite strictly in read-only mode (`mode=ro`).
- Requires an explicit `--target-url` (or `TARGET_DATABASE_URL` env var).
- Never prints database URLs or credentials.
- Inserts in strict parent-first foreign-key order inside ONE transaction
  so any failure triggers a complete rollback.
- Refuses to write into non-empty target tables unless `--allow-existing` is
  passed (prevents accidental duplicate/partial migration).
- Supports `--dry-run` to inspect planned row counts without writing.
"""

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from sqlalchemy import create_engine, func, select

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import resolve_database_url
from app.database import Base
from app.models import (
    AccountActionToken,
    AlertNotification,
    AuditLog,
    DetectionRule,
    GeneratedReport,
    Incident,
    IncidentNote,
    IntegrationConnector,
    RevokedToken,
    SecurityEvent,
    ThreatIndicator,
    User,
    UserPreference,
)

# Strict parent-before-child foreign-key order covering all 13 tables
MIGRATION_MODELS = [
    User,
    Incident,
    DetectionRule,
    SecurityEvent,
    AuditLog,
    ThreatIndicator,
    GeneratedReport,
    IntegrationConnector,
    RevokedToken,
    # Child tables
    UserPreference,
    IncidentNote,
    AlertNotification,
    AccountActionToken,
]


def _normalize_utc(value: Any) -> Any:
    """Attach UTC tzinfo to naive datetimes read from SQLite."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return value


def _build_readonly_sqlite_url(sqlite_path: Path) -> str:
    resolved = sqlite_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"SQLite source database not found: {resolved}")
    return f"sqlite:///file:{resolved.as_posix()}?mode=ro&uri=true"


def migrate_sqlite_to_target(
    sqlite_path: Path,
    target_url: str,
    dry_run: bool = True,
    allow_existing: bool = False,
) -> Dict[str, int]:
    """Read rows from SQLite (read-only) and copy into target DB transactionally."""
    normalized_target = resolve_database_url(target_url.strip())
    if not normalized_target.startswith("postgresql+psycopg://"):
        raise ValueError(
            "Target database URL must be a PostgreSQL URL "
            "(postgres://, postgresql://, or postgresql+psycopg://)."
        )

    source_url = _build_readonly_sqlite_url(sqlite_path)
    source_engine = create_engine(source_url, connect_args={"check_same_thread": False})
    planned_counts: Dict[str, int] = {}
    staged_rows: Dict[str, List[Dict[str, Any]]] = {}

    try:
        with source_engine.connect() as src_conn:
            for model in MIGRATION_MODELS:
                table = model.__table__
                rows = src_conn.execute(select(table)).mappings().all()
                table_rows: List[Dict[str, Any]] = []
                for row in rows:
                    clean = {k: _normalize_utc(v) for k, v in row.items()}
                    table_rows.append(clean)
                staged_rows[table.name] = table_rows
                planned_counts[table.name] = len(table_rows)
    finally:
        source_engine.dispose()

    if dry_run:
        return planned_counts

    target_engine = create_engine(normalized_target, pool_pre_ping=True)
    try:
        # Verify schema exists on target and guard against partial/duplicate writes
        with target_engine.begin() as tgt_conn:
            for model in MIGRATION_MODELS:
                table = model.__table__
                existing_count = tgt_conn.execute(
                    select(func.count()).select_from(table)
                ).scalar_one()
                if existing_count > 0 and not allow_existing:
                    raise RuntimeError(
                        f"Target table '{table.name}' is not empty ({existing_count} rows). "
                        "Aborting to prevent duplicate or partial migration."
                    )

            for model in MIGRATION_MODELS:
                table = model.__table__
                rows_to_insert = staged_rows[table.name]
                if rows_to_insert:
                    tgt_conn.execute(table.insert(), rows_to_insert)

            # Verify row counts match within the same transaction before commit
            for model in MIGRATION_MODELS:
                table = model.__table__
                target_count = tgt_conn.execute(
                    select(func.count()).select_from(table)
                ).scalar_one()
                expected_count = planned_counts[table.name]
                if not allow_existing and target_count != expected_count:
                    raise RuntimeError(
                        f"Row count mismatch on '{table.name}': "
                        f"expected {expected_count}, got {target_count}. Rolling back."
                    )
    finally:
        target_engine.dispose()

    return planned_counts


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely migrate CyberShield AI data from SQLite (read-only) to PostgreSQL."
    )
    parser.add_argument(
        "--sqlite-path",
        type=Path,
        default=BACKEND_DIR / "cybershield.db",
        help="Path to the source SQLite database file (opened read-only).",
    )
    parser.add_argument(
        "--target-url",
        type=str,
        default=os.environ.get("TARGET_DATABASE_URL", ""),
        help="PostgreSQL destination URL (or set TARGET_DATABASE_URL env var).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect source row counts without connecting to or modifying PostgreSQL.",
    )
    parser.add_argument(
        "--allow-existing",
        action="store_true",
        help="Allow writing into non-empty target tables (default: abort if non-empty).",
    )
    args = parser.parse_args()

    if not args.target_url:
        print("Error: --target-url or TARGET_DATABASE_URL is required.", file=sys.stderr)
        return 2

    counts = migrate_sqlite_to_target(
        sqlite_path=args.sqlite_path,
        target_url=args.target_url,
        dry_run=args.dry_run,
        allow_existing=args.allow_existing,
    )
    mode = "DRY-RUN" if args.dry_run else "MIGRATED"
    print(f"[{mode}] Table row counts:")
    for table_name, count in counts.items():
        print(f"  {table_name}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

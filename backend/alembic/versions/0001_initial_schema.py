"""Initial schema for all 13 CyberShield AI tables.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2027-01-01

Derived directly from app.models.Base.metadata. Preserves all primary keys,
foreign keys with ON DELETE CASCADE, unique indexes, composite index, and
nullability without inventing server defaults.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- Parent / standalone tables ---
    op.create_table(
        "security_events",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("source_location", sa.String(length=128), nullable=True),
        sa.Column("destination_ip", sa.String(length=64), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("event_type", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("mitre_tactic", sa.String(length=256), nullable=True),
        sa.Column("raw_payload", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_events_id", "security_events", ["id"], unique=False)
    op.create_index("ix_security_events_timestamp", "security_events", ["timestamp"], unique=False)
    op.create_index("ix_security_events_source_ip", "security_events", ["source_ip"], unique=False)
    op.create_index("ix_security_events_destination_ip", "security_events", ["destination_ip"], unique=False)
    op.create_index("ix_security_events_event_type", "security_events", ["event_type"], unique=False)
    op.create_index("ix_security_events_severity", "security_events", ["severity"], unique=False)
    op.create_index("ix_security_events_status", "security_events", ["status"], unique=False)
    op.create_index("ix_security_events_sev_stat", "security_events", ["severity", "status"], unique=False)

    op.create_table(
        "detection_rules",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("category", sa.String(length=128), nullable=False),
        sa.Column("mitre_id", sa.String(length=32), nullable=False),
        sa.Column("mitre_name", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("threshold", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("triggers_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_detection_rules_id", "detection_rules", ["id"], unique=False)
    op.create_index("ix_detection_rules_code", "detection_rules", ["code"], unique=True)
    op.create_index("ix_detection_rules_category", "detection_rules", ["category"], unique=False)
    op.create_index("ix_detection_rules_severity", "detection_rules", ["severity"], unique=False)
    op.create_index("ix_detection_rules_status", "detection_rules", ["status"], unique=False)

    op.create_table(
        "incidents",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("assignee_name", sa.String(length=128), nullable=True),
        sa.Column("assignee_role", sa.String(length=128), nullable=True),
        sa.Column("affected_asset", sa.String(length=256), nullable=False),
        sa.Column("events_count", sa.Integer(), nullable=False),
        sa.Column("mitre_tactic", sa.String(length=256), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incidents_id", "incidents", ["id"], unique=False)
    op.create_index("ix_incidents_severity", "incidents", ["severity"], unique=False)
    op.create_index("ix_incidents_status", "incidents", ["status"], unique=False)
    op.create_index("ix_incidents_created_at", "incidents", ["created_at"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("operator", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("target", sa.String(length=256), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("verification_hash", sa.String(length=128), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_id", "audit_logs", ["id"], unique=False)
    op.create_index("ix_audit_logs_operator", "audit_logs", ["operator"], unique=False)
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_index("ix_audit_logs_timestamp", "audit_logs", ["timestamp"], unique=False)

    op.create_table(
        "users",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=128), nullable=False),
        sa.Column("hashed_password", sa.String(length=256), nullable=False),
        sa.Column("full_name", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_users_id", "users", ["id"], unique=False)
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "revoked_tokens",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("jti", sa.String(length=64), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_revoked_tokens_id", "revoked_tokens", ["id"], unique=False)
    op.create_index("ix_revoked_tokens_jti", "revoked_tokens", ["jti"], unique=True)

    op.create_table(
        "threat_indicators",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=256), nullable=False),
        sa.Column("threat_score", sa.Integer(), nullable=False),
        sa.Column("adversary", sa.String(length=128), nullable=True),
        sa.Column("confidence", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=128), nullable=False),
        sa.Column("tags", sa.String(length=256), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_threat_indicators_id", "threat_indicators", ["id"], unique=False)
    op.create_index("ix_threat_indicators_indicator_type", "threat_indicators", ["indicator_type"], unique=False)
    op.create_index("ix_threat_indicators_value", "threat_indicators", ["value"], unique=True)
    op.create_index("ix_threat_indicators_status", "threat_indicators", ["status"], unique=False)

    op.create_table(
        "generated_reports",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("report_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("format", sa.String(length=16), nullable=False),
        sa.Column("period", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("file_size_bytes", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_role", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_generated_reports_id", "generated_reports", ["id"], unique=False)
    op.create_index("ix_generated_reports_report_type", "generated_reports", ["report_type"], unique=False)
    op.create_index("ix_generated_reports_created_at", "generated_reports", ["created_at"], unique=False)

    op.create_table(
        "integration_connectors",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("connector_type", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("config", sa.Text(), nullable=True),
        sa.Column("events_ingested_count", sa.Integer(), nullable=False),
        sa.Column("events_per_sec", sa.Integer(), nullable=False),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_role", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_integration_connectors_id", "integration_connectors", ["id"], unique=False)
    op.create_index("ix_integration_connectors_name", "integration_connectors", ["name"], unique=True)
    op.create_index("ix_integration_connectors_connector_type", "integration_connectors", ["connector_type"], unique=False)
    op.create_index("ix_integration_connectors_status", "integration_connectors", ["status"], unique=False)

    # --- Child tables (foreign keys with ON DELETE CASCADE) ---
    op.create_table(
        "incident_notes",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("incident_id", sa.String(length=64), nullable=False),
        sa.Column("author_name", sa.String(length=128), nullable=False),
        sa.Column("author_role", sa.String(length=128), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("note_type", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_notes_id", "incident_notes", ["id"], unique=False)
    op.create_index("ix_incident_notes_incident_id", "incident_notes", ["incident_id"], unique=False)
    op.create_index("ix_incident_notes_created_at", "incident_notes", ["created_at"], unique=False)

    op.create_table(
        "user_preferences",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("default_landing_page", sa.String(length=32), nullable=False),
        sa.Column("events_page_size", sa.Integer(), nullable=False),
        sa.Column("timezone", sa.String(length=64), nullable=False),
        sa.Column("default_report_format", sa.String(length=16), nullable=False),
        sa.Column("alert_min_severity", sa.String(length=16), nullable=False),
        sa.Column("compact_tables", sa.Boolean(), nullable=False),
        sa.Column("auto_refresh_events", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_user_preferences_id", "user_preferences", ["id"], unique=False)
    op.create_index("ix_user_preferences_user_id", "user_preferences", ["user_id"], unique=True)

    op.create_table(
        "account_action_tokens",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_by", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_account_action_tokens_id", "account_action_tokens", ["id"], unique=False)
    op.create_index("ix_account_action_tokens_user_id", "account_action_tokens", ["user_id"], unique=False)
    op.create_index("ix_account_action_tokens_purpose", "account_action_tokens", ["purpose"], unique=False)
    op.create_index("ix_account_action_tokens_token_hash", "account_action_tokens", ["token_hash"], unique=True)

    op.create_table(
        "alert_notifications",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("incident_id", sa.String(length=64), nullable=True),
        sa.Column("rule_code", sa.String(length=64), nullable=True),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("channel", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("target_asset", sa.String(length=256), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=True),
        sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("acknowledged_by", sa.String(length=128), nullable=True),
        sa.Column("acknowledged_role", sa.String(length=64), nullable=True),
        sa.Column("silence_reason", sa.String(length=256), nullable=True),
        sa.Column("silenced_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_notifications_id", "alert_notifications", ["id"], unique=False)
    op.create_index("ix_alert_notifications_incident_id", "alert_notifications", ["incident_id"], unique=False)
    op.create_index("ix_alert_notifications_rule_code", "alert_notifications", ["rule_code"], unique=False)
    op.create_index("ix_alert_notifications_severity", "alert_notifications", ["severity"], unique=False)
    op.create_index("ix_alert_notifications_channel", "alert_notifications", ["channel"], unique=False)
    op.create_index("ix_alert_notifications_status", "alert_notifications", ["status"], unique=False)
    op.create_index("ix_alert_notifications_created_at", "alert_notifications", ["created_at"], unique=False)


def downgrade() -> None:
    # Drop child tables before parent tables
    op.drop_table("alert_notifications")
    op.drop_table("account_action_tokens")
    op.drop_table("user_preferences")
    op.drop_table("incident_notes")
    # Drop parent / standalone tables
    op.drop_table("integration_connectors")
    op.drop_table("generated_reports")
    op.drop_table("threat_indicators")
    op.drop_table("revoked_tokens")
    op.drop_table("users")
    op.drop_table("audit_logs")
    op.drop_table("incidents")
    op.drop_table("detection_rules")
    op.drop_table("security_events")

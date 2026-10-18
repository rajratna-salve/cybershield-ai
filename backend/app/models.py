from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    String,
    Integer,
    Boolean,
    DateTime,
    Text,
    Index,
    ForeignKey,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.database import Base


class SecurityEvent(Base):
    """
    Normalized Security Ingestion Event model.
    Represents raw telemetry ingested across firewall, host, and network sensors.
    """

    __tablename__ = "security_events"

    id = Column(String(64), primary_key=True, index=True)
    timestamp = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    source_ip = Column(String(64), nullable=False, index=True)
    source_location = Column(String(128), nullable=True)
    destination_ip = Column(String(64), nullable=False, index=True)
    port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)
    event_type = Column(String(128), nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)  # critical, high, medium, low
    status = Column(String(16), nullable=False, index=True)    # blocked, flagged, allowed
    mitre_tactic = Column(String(256), nullable=True)
    raw_payload = Column(Text, nullable=True)  # Stored JSON string
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        Index("ix_security_events_sev_stat", "severity", "status"),
    )


class DetectionRule(Base):
    """
    Deterministic Threat Detection Rule model.
    Evaluates signature and velocity criteria against ingested events.
    """

    __tablename__ = "detection_rules"

    id = Column(String(64), primary_key=True, index=True)
    code = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(256), nullable=False)
    category = Column(String(128), nullable=False, index=True)
    mitre_id = Column(String(32), nullable=False)
    mitre_name = Column(String(128), nullable=False)
    severity = Column(String(16), nullable=False, index=True)
    status = Column(String(16), default="active", nullable=False, index=True)  # active, disabled, testing
    threshold = Column(String(128), nullable=False)
    description = Column(Text, nullable=False)
    triggers_count = Column(Integer, default=0, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class Incident(Base):
    """
    Cybersecurity Incident & Triage Case model.
    Created when deterministic rules or correlation engines exceed breach thresholds.
    """

    __tablename__ = "incidents"

    id = Column(String(64), primary_key=True, index=True)
    title = Column(String(256), nullable=False)
    severity = Column(String(16), nullable=False, index=True)  # critical, high, medium, low
    status = Column(
        String(32), default="new", nullable=False, index=True
    )  # new, investigating, contained, resolved, false_positive
    assignee_name = Column(String(128), nullable=True)
    assignee_role = Column(String(128), nullable=True)
    affected_asset = Column(String(256), nullable=False)
    events_count = Column(Integer, default=1, nullable=False)
    mitre_tactic = Column(String(256), nullable=True)
    summary = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    # Relationship to historical investigation notes & status transition records
    notes = relationship(
        "IncidentNote",
        back_populates="incident",
        order_by="IncidentNote.created_at.desc()",
        cascade="all, delete-orphan",
    )


class IncidentNote(Base):
    """
    Forensic investigation note and status audit entry attached to an incident.
    Preserves analyst findings, evidence logs, and lifecycle transitions.
    """

    __tablename__ = "incident_notes"

    id = Column(String(64), primary_key=True, index=True)
    incident_id = Column(
        String(64),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    author_name = Column(String(128), default="Rajratna", nullable=False)
    author_role = Column(String(128), default="Project Owner", nullable=False)
    content = Column(Text, nullable=False)
    note_type = Column(
        String(32), default="investigation_note", nullable=False
    )  # "investigation_note", "status_change"
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    incident = relationship("Incident", back_populates="notes")


class AuditLog(Base):
    """
    Immutable Operator & Analyst Action Audit Log model.
    Records operational decisions with a cryptographic digest for tamper verification.
    """

    __tablename__ = "audit_logs"

    id = Column(String(64), primary_key=True, index=True)
    operator = Column(String(128), nullable=False, index=True)
    role = Column(String(64), nullable=False)
    action = Column(String(128), nullable=False, index=True)
    target = Column(String(256), nullable=False)
    ip_address = Column(String(64), nullable=False)
    status = Column(String(16), default="SUCCESS", nullable=False)  # SUCCESS, DENIED, FLAGGED
    verification_hash = Column(String(128), nullable=False)
    timestamp = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class User(Base):
    """
    Operator and Analyst identity model for authentication and access control.
    Passwords are encrypted with bcrypt; plaintext credentials are never stored.
    """

    __tablename__ = "users"

    id = Column(String(64), primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False, index=True)
    hashed_password = Column(String(256), nullable=False)
    full_name = Column(String(128), default="Rajratna", nullable=False)
    role = Column(String(64), default="Project Owner", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_login_at = Column(DateTime(timezone=True), nullable=True)


class RevokedToken(Base):
    """
    Cryptographic token blacklist for terminated sessions and explicit logouts.
    Prevents replay of unexpired JWT tokens after analyst logout.
    """

    __tablename__ = "revoked_tokens"

    id = Column(String(64), primary_key=True, index=True)
    jti = Column(String(64), unique=True, nullable=False, index=True)
    revoked_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)


class ThreatIndicator(Base):
    """
    Curated Threat Intelligence Indicator (IOC) model.
    Stores simulated/curated indicators with source, type, confidence, and provenance.
    Strictly isolated from external networks unless a real integration is configured.
    """

    __tablename__ = "threat_indicators"

    id = Column(String(64), primary_key=True, index=True)
    indicator_type = Column(String(32), nullable=False, index=True)  # ip, domain, hash, cve
    value = Column(String(256), unique=True, nullable=False, index=True)
    threat_score = Column(Integer, default=70, nullable=False)
    adversary = Column(String(128), nullable=True)
    confidence = Column(String(32), default="High", nullable=False)  # Confirmed, High, Medium, Low
    status = Column(String(32), default="active", nullable=False, index=True)  # active, monitoring, blocked, retired
    source = Column(String(128), default="Simulated Threat Intelligence Feed", nullable=False)
    tags = Column(String(256), nullable=True)  # Comma-separated tags
    description = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_seen_at = Column(DateTime(timezone=True), nullable=True)

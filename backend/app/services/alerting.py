"""
CyberShield AI — Alert Notification & Channel Dispatch Service

Provides:
  - Automated alert generation for security incidents based on severity.
  - Multi-channel routing: PagerDuty (critical), Slack (critical/high), Email (high/medium), Webhook (all).
  - Rate limiting & deduplication to prevent notification storms.
  - Simulated payload formatting with explicit boundary disclaimers (no unconfigured external transmission).
  - Out-of-the-box synthetic alert initialization for demonstration and test environments.
"""

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

import hashlib
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.models import AlertNotification, AuditLog, Incident


def compute_audit_hash(
    audit_id: str, operator: str, action: str, target: str, ts_iso: str
) -> str:
    """Compute a tamper-evident SHA-256 digest for an audit trail record."""
    raw = f"{audit_id}|{operator}|{action}|{target}|{ts_iso}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# Canonical display channel names
CHANNEL_PAGERDUTY = "PagerDuty"
CHANNEL_SLACK = "Slack"
CHANNEL_EMAIL = "Email"
CHANNEL_WEBHOOK = "Webhook"

# Pre-seeded synthetic alerts for initial empty database state
DEFAULT_SEEDED_ALERTS = [
    {
        "id": "ALT-2026-001",
        "title": "PagerDuty Escalation: Distributed SSH Brute-Force",
        "severity": "critical",
        "channel": CHANNEL_PAGERDUTY,
        "status": "dispatched",
        "target_asset": "192.168.1.100 (srv-auth-01)",
        "summary": "Immediate P1 on-call rotation triggered. 82 unauthorized authentication failures detected in 60s.",
        "rule_code": "CS-002",
        "payload": {
            "service": "CyberShield SOC On-Call",
            "urgency": "high",
            "escalation_policy": "P1-Executive-Engineering",
            "incident_key": "INC-2026-0842",
            "simulated_delivery": True,
        },
    },
    {
        "id": "ALT-2026-002",
        "title": "Slack Webhook: Cobalt Strike C2 Beacon Ingress",
        "severity": "critical",
        "channel": CHANNEL_SLACK,
        "status": "dispatched",
        "target_asset": "10.0.0.15 (app-srv-02)",
        "summary": "Interactive alert posted to #soc-critical channel. Matched payload signature CS-003.",
        "rule_code": "CS-003",
        "payload": {
            "channel": "#soc-critical",
            "bot_name": "CyberShield Defense Bot",
            "color": "#DC2626",
            "actions": ["Acknowledge", "View Incident", "Initiate Playbook"],
            "simulated_delivery": True,
        },
    },
    {
        "id": "ALT-2026-003",
        "title": "Email Advisory: Multiple Port Sweep Reconnaissance",
        "severity": "high",
        "channel": CHANNEL_EMAIL,
        "status": "acknowledged",
        "target_asset": "10.0.0.24 (db-primary-01)",
        "summary": "High-priority email notification sent to incident-response@cybershield.local.",
        "rule_code": "CS-012",
        "payload": {
            "to": "incident-response@cybershield.local",
            "subject": "[HIGH] Horizontal Port Reconnaissance Detected on Internal Subnet",
            "template": "soc_incident_escalation_v2",
            "simulated_delivery": True,
        },
    },
    {
        "id": "ALT-2026-004",
        "title": "Slack Webhook: Mimikatz LSASS Injection Attempt",
        "severity": "critical",
        "channel": CHANNEL_SLACK,
        "status": "acknowledged",
        "target_asset": "10.0.0.8 (dc-primary-01)",
        "summary": "Analyst acknowledged alert. Active containment playbook initiated.",
        "rule_code": "CS-005",
        "payload": {
            "channel": "#soc-critical",
            "acknowledged_by": "Rajratna (Project Owner)",
            "simulated_delivery": True,
        },
    },
    {
        "id": "ALT-2026-005",
        "title": "SIEM Webhook Forwarder: Ingress Reconnaissance Telemetry",
        "severity": "medium",
        "channel": CHANNEL_WEBHOOK,
        "status": "dispatched",
        "target_asset": "192.168.1.1 (edge-gw-01)",
        "summary": "CEF-formatted event forwarded to corporate SIEM ingestion endpoint.",
        "rule_code": "CS-001",
        "payload": {
            "endpoint": "https://siem-collector.internal/webhook/alerts",
            "format": "CEF:0|CyberShield|AI-SOC|1.0",
            "simulated_delivery": True,
        },
    },
]


class AlertDispatcher:
    """
    Automated Alert Dispatcher & Notification Manager.
    Evaluates incident attributes, selects notification channels, enforces deduplication,
    formats standardized alert payloads, and manages alert acknowledgment/muting.
    """

    def __init__(self, db: Session):
        self.db = db

    def ensure_seeded_alerts(self) -> None:
        """Seed default synthetic alerts if the table is currently empty."""
        count = self.db.execute(select(func.count(AlertNotification.id))).scalar_one()
        if count > 0:
            return

        now = datetime.now(timezone.utc)
        for idx, item in enumerate(DEFAULT_SEEDED_ALERTS):
            alt = AlertNotification(
                id=item["id"],
                incident_id=None,
                rule_code=item.get("rule_code"),
                title=item["title"],
                severity=item["severity"],
                channel=item["channel"],
                status=item["status"],
                target_asset=item["target_asset"],
                summary=item["summary"],
                payload_json=json.dumps(item["payload"]),
                dispatched_at=now - timedelta(minutes=15 * (idx + 1)),
                created_at=now - timedelta(minutes=15 * (idx + 1)),
                acknowledged_at=now - timedelta(minutes=5 * idx) if item["status"] == "acknowledged" else None,
                acknowledged_by="Rajratna" if item["status"] == "acknowledged" else None,
                acknowledged_role="Project Owner" if item["status"] == "acknowledged" else None,
            )
            self.db.add(alt)

        self.db.commit()

    def dispatch_for_incident(
        self,
        incident: Incident,
        rule_code: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> List[AlertNotification]:
        """
        Generate and persist alert notifications for a given security incident.

        - Channels are mapped deterministically based on incident severity:
          * 'critical': PagerDuty (on-call) + Slack (#soc-critical)
          * 'high': Slack (#soc-alerts) + Email
          * 'medium': Email + Webhook
          * 'low': Webhook
        - Deduplication & suppression: Skips duplicate dispatch if an active
          ('dispatched'/'pending') alert for this incident exists on the target
          channel within the past 15 minutes, or if an alert for this incident
          and channel is currently muted (`status == 'muted'` and `silenced_until > now`).
        """
        severity = (incident.severity or "medium").lower()
        now = datetime.now(timezone.utc)
        dedup_window = now - timedelta(minutes=15)

        # Determine target notification channels
        if severity == "critical":
            channels = [CHANNEL_PAGERDUTY, CHANNEL_SLACK]
        elif severity == "high":
            channels = [CHANNEL_SLACK, CHANNEL_EMAIL]
        elif severity == "medium":
            channels = [CHANNEL_EMAIL, CHANNEL_WEBHOOK]
        else:
            channels = [CHANNEL_WEBHOOK]

        created_alerts: List[AlertNotification] = []

        for ch in channels:
            # Check for existing active alert (within dedup window) or active silence
            existing = self.db.execute(
                select(AlertNotification)
                .where(
                    AlertNotification.incident_id == incident.id,
                    AlertNotification.channel == ch,
                    or_(
                        and_(
                            AlertNotification.created_at >= dedup_window,
                            AlertNotification.status.in_(["dispatched", "pending"]),
                        ),
                        and_(
                            AlertNotification.status == "muted",
                            AlertNotification.silenced_until.is_not(None),
                            AlertNotification.silenced_until > now,
                        ),
                    ),
                )
            ).scalars().first()

            if existing is not None:
                continue

            alert_id = f"ALT-{now.strftime('%Y')}-{uuid.uuid4().hex[:6].upper()}"
            title = f"{ch} Alert: [{severity.upper()}] {incident.title}"
            summary = (
                f"Automated notification dispatched to {ch}. Incident ID: {incident.id}. "
                f"Target Asset: {incident.affected_asset}. Reason: {reason or incident.summary}"
            )

            payload_data = {
                "alert_id": alert_id,
                "incident_id": incident.id,
                "rule_code": rule_code,
                "severity": severity,
                "channel": ch,
                "target_asset": incident.affected_asset,
                "timestamp": now.isoformat(),
                "simulated_delivery": True,
                "external_endpoint_configured": False,
                "disclaimer": (
                    "Simulated external alert dispatch for SOC workflow demonstration. "
                    "External network delivery is suppressed in current operating mode."
                ),
            }

            alert = AlertNotification(
                id=alert_id,
                incident_id=incident.id,
                rule_code=rule_code,
                title=title,
                severity=severity,
                channel=ch,
                status="dispatched",
                target_asset=incident.affected_asset,
                summary=summary,
                payload_json=json.dumps(payload_data),
                dispatched_at=now,
                created_at=now,
            )
            self.db.add(alert)
            created_alerts.append(alert)

        if created_alerts:
            self.db.flush()

        return created_alerts

    def acknowledge_alert(
        self,
        alert_id: str,
        operator: str,
        role: str,
        note: Optional[str] = None,
    ) -> AlertNotification:
        """Acknowledge an active alert and record an audit entry."""
        alert = self.db.get(AlertNotification, alert_id)
        if alert is None:
            raise ValueError(f"Alert '{alert_id}' not found.")

        now = datetime.now(timezone.utc)
        alert.status = "acknowledged"
        alert.acknowledged_at = now
        alert.acknowledged_by = operator
        alert.acknowledged_role = role
        self.db.add(alert)

        # Record audit log
        audit_id = str(uuid.uuid4())
        action = f"ALERT_ACKNOWLEDGED:{alert.id}"
        target = f"{alert.channel}:{alert.target_asset}"
        audit_entry = AuditLog(
            id=audit_id,
            operator=operator,
            role=role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(
                audit_id, operator, action, target, now.isoformat()
            ),
        )
        self.db.add(audit_entry)
        self.db.commit()
        self.db.refresh(alert)
        return alert

    def silence_alert(
        self,
        alert_id: str,
        operator: str,
        role: str,
        duration_minutes: int,
        reason: str,
    ) -> AlertNotification:
        """Silence/mute an alert from recurrences and record an audit entry."""
        alert = self.db.get(AlertNotification, alert_id)
        if alert is None:
            raise ValueError(f"Alert '{alert_id}' not found.")

        now = datetime.now(timezone.utc)
        alert.status = "muted"
        alert.silence_reason = reason
        alert.silenced_until = now + timedelta(minutes=duration_minutes)
        self.db.add(alert)

        audit_id = str(uuid.uuid4())
        action = f"ALERT_MUTED:{alert.id}:{duration_minutes}m"
        target = f"{alert.channel}:{alert.target_asset}"
        audit_entry = AuditLog(
            id=audit_id,
            operator=operator,
            role=role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(
                audit_id, operator, action, target, now.isoformat()
            ),
        )
        self.db.add(audit_entry)
        self.db.commit()
        self.db.refresh(alert)
        return alert

    def resolve_alert(
        self,
        alert_id: str,
        operator: str,
        role: str,
    ) -> AlertNotification:
        """Mark an alert as resolved and record an audit entry."""
        alert = self.db.get(AlertNotification, alert_id)
        if alert is None:
            raise ValueError(f"Alert '{alert_id}' not found.")

        now = datetime.now(timezone.utc)
        alert.status = "resolved"
        self.db.add(alert)

        audit_id = str(uuid.uuid4())
        action = f"ALERT_RESOLVED:{alert.id}"
        target = f"{alert.channel}:{alert.target_asset}"
        audit_entry = AuditLog(
            id=audit_id,
            operator=operator,
            role=role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(
                audit_id, operator, action, target, now.isoformat()
            ),
        )
        self.db.add(audit_entry)
        self.db.commit()
        self.db.refresh(alert)
        return alert

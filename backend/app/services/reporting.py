"""
CyberShield AI — Multi-Format SOC Report Generator

Generates verified operational and compliance reports from actual database records:
  1. Executive Operations Report: MTTD/MTTR benchmarks, threat velocities, incident volume.
  2. Compliance Audit Evidence Summary: SOC 2 / ISO 27001 audit logs, SHA-256 hash validation rate, RBAC controls.
  3. MITRE ATT&CK Defensive Posture Report: Enterprise matrix coverage, covered vs uncovered techniques.
  4. Incident Post-Mortem Technical Dossier: Attack timeline, attested playbook steps, forensic notes.

Security & Safety:
  - Strict HTML escaping (`html.escape`) on all user/database content to prevent XSS.
  - Formula injection mitigation on all CSV exports (escapes `=,+,-,@,\t,\r` prefixes).
  - Explicit compliance disclaimers: Clarifies internal telemetry summary vs external independent certification.
  - Standalone print-friendly CSS for direct browser-to-PDF export.
"""

import csv
import html
import io
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models import AuditLog, DetectionRule, GeneratedReport, Incident, IncidentNote, RevokedToken, SecurityEvent, User
from app.services.detection import compute_audit_hash
from app.services.metrics import MetricsEngine
from app.services.mitre import MitreService


REPORT_EXECUTIVE_OPS = "executive_ops"
REPORT_COMPLIANCE_AUDIT = "compliance_audit"
REPORT_MITRE_POSTURE = "mitre_posture"
REPORT_INCIDENT_POSTMORTEM = "incident_postmortem"

VALID_REPORT_TYPES = {
    REPORT_EXECUTIVE_OPS: "Executive SOC Operations & MTTD/MTTR Benchmark Report",
    REPORT_COMPLIANCE_AUDIT: "SOC 2 Type II / ISO 27001 Internal Audit Evidence Summary",
    REPORT_MITRE_POSTURE: "MITRE ATT&CK Enterprise Defensive Posture Report",
    REPORT_INCIDENT_POSTMORTEM: "Incident Technical Post-Mortem Forensic Dossier",
}

VALID_FORMATS = {"json", "csv", "html"}

# Size and retention guardrails
MAX_REPORT_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB maximum per report file
DEFAULT_REPORT_RETENTION_DAYS = 90

# Regex patterns for redacting sensitive secrets/tokens from report payloads
SECRET_PATTERNS = [
    (re.compile(r"(?i)(bearer\s+)[a-zA-Z0-9_\-\.]{15,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"""(?i)(["']?(?:password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)["']?\s*[:=]\s*["'])([^"'\r\n\s]{3,})(["'])"""), r"\1[REDACTED_SECRET]\3"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
]


def redact_sensitive_text(val: Any) -> str:
    """Scrub sensitive credentials, passwords, tokens, and secret keys from text."""
    if val is None:
        return ""
    text = str(val)
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def safe_csv_val(val: Any) -> Any:
    """Escape CSV formula injection triggers (=, +, -, @, \\t, \\r)."""
    if val is None:
        return ""
    s = str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{s}"
    return s


def escape_html(val: Any) -> str:
    """Safely escape text for HTML embedding to prevent XSS."""
    if val is None:
        return ""
    return html.escape(str(val), quote=True)


class ReportGenerator:
    """Generates structured SOC reports across JSON, CSV, and standalone HTML formats."""

    def __init__(self, db: Session, user: User):
        self.db = db
        self.user = user

    def generate(
        self,
        report_type: str,
        fmt: str,
        incident_id: Optional[str] = None,
    ) -> GeneratedReport:
        """
        Generate a report from current database state, persist it, and log an audit entry.
        """
        report_type = report_type.lower().strip()
        fmt = fmt.lower().strip()

        if report_type not in VALID_REPORT_TYPES:
            raise ValueError(
                f"Invalid report_type '{report_type}'. Supported: {', '.join(sorted(VALID_REPORT_TYPES.keys()))}."
            )
        if fmt not in VALID_FORMATS:
            raise ValueError(
                f"Invalid format '{fmt}'. Supported: {', '.join(sorted(VALID_FORMATS))}."
            )

        title = VALID_REPORT_TYPES[report_type]
        now = datetime.now(timezone.utc)
        period = f"{now.strftime('%B %Y')} (Generated {now.strftime('%Y-%m-%d %H:%M UTC')})"

        # 1. Gather report data
        data, summary = self._gather_report_data(report_type, incident_id=incident_id)

        # 2. Format content
        if fmt == "json":
            content = json.dumps(data, indent=2, ensure_ascii=False)
        elif fmt == "csv":
            content = self._format_csv(report_type, data)
        elif fmt == "html":
            content = self._format_html(report_type, title, period, data)
        else:
            raise ValueError(f"Unsupported format '{fmt}'.")

        content_bytes = content.encode("utf-8")
        if len(content_bytes) > MAX_REPORT_SIZE_BYTES:
            raise ValueError(
                f"Generated report exceeds maximum allowed size ({len(content_bytes)} bytes > {MAX_REPORT_SIZE_BYTES} bytes)."
            )

        # 3. Create persistent model
        report_id = f"REP-{now.strftime('%Y%m')}-{uuid.uuid4().hex[:6].upper()}"
        report_record = GeneratedReport(
            id=report_id,
            report_type=report_type,
            title=title,
            format=fmt,
            period=period,
            summary=summary,
            content=content,
            file_size_bytes=len(content_bytes),
            created_by=self.user.full_name or self.user.username,
            created_role=self.user.role,
            created_at=now,
        )
        self.db.add(report_record)

        # 4. Record audit log
        audit_id = str(uuid.uuid4())
        action = f"REPORT_GENERATED:{report_id}:{report_type}:{fmt}"
        operator = self.user.full_name or self.user.username
        audit_entry = AuditLog(
            id=audit_id,
            operator=operator,
            role=self.user.role,
            action=action,
            target=f"Report:{report_type}",
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(
                audit_id, operator, action, f"Report:{report_type}", now.isoformat()
            ),
        )
        self.db.add(audit_entry)
        self.db.commit()
        self.db.refresh(report_record)

        return report_record

    def _gather_report_data(
        self, report_type: str, incident_id: Optional[str] = None
    ) -> Tuple[Dict[str, Any], str]:
        """Aggregate verified data for the requested report type."""
        now_iso = datetime.now(timezone.utc).isoformat()

        if report_type == REPORT_EXECUTIVE_OPS:
            metrics_engine = MetricsEngine(self.db)
            metrics = metrics_engine.compute_soc_metrics()

            rules_count = self.db.execute(select(func.count(DetectionRule.id))).scalar_one()
            events_count = self.db.execute(select(func.count(SecurityEvent.id))).scalar_one()

            summary = (
                f"Executive SOC operational overview covering {metrics['total_incidents']} incidents "
                f"({metrics['active_incidents']} active, {metrics['resolved_incidents']} resolved). "
                f"MTTD: {metrics['mttd_minutes']} min, MTTR: {metrics['mttr_minutes']} min across {events_count} ingested events."
            )

            data = {
                "report_id": f"REP-EXEC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}",
                "report_type": REPORT_EXECUTIVE_OPS,
                "generated_at": now_iso,
                "generator": {
                    "username": self.user.username,
                    "full_name": self.user.full_name,
                    "role": self.user.role,
                },
                "metrics": metrics,
                "rules_active": rules_count,
                "telemetry_events_ingested": events_count,
                "framework_alignment": "NIST CSF v2.0 (Detect & Respond)",
            }
            return data, summary

        elif report_type == REPORT_COMPLIANCE_AUDIT:
            # Audit log integrity verification rate
            audit_logs = list(
                self.db.execute(select(AuditLog).order_by(AuditLog.timestamp.desc())).scalars().all()
            )
            total_logs = len(audit_logs)
            verified_logs = 0
            for log in audit_logs:
                if log.timestamp:
                    ts_norm = (
                        log.timestamp.replace(tzinfo=timezone.utc)
                        if log.timestamp.tzinfo is None
                        else log.timestamp.astimezone(timezone.utc)
                    )
                    ts_iso = ts_norm.isoformat()
                else:
                    ts_iso = ""
                expected_hash = compute_audit_hash(
                    log.id, log.operator, log.action, log.target, ts_iso
                )
                if log.verification_hash == expected_hash:
                    verified_logs += 1

            users = list(self.db.execute(select(User)).scalars().all())
            active_users = sum(1 for u in users if u.is_active)
            revoked_tokens = self.db.execute(select(func.count(RevokedToken.id))).scalar_one()

            disclaimer = (
                "DISCLAIMER: This document is an automated internal audit evidence summary generated "
                "from CyberShield AI system logs and database state. It does not constitute an "
                "independent certified SOC 2 audit opinion, ISO/IEC 27001 certification, CPA attestation, "
                "or judicial proof of regulatory compliance."
            )

            summary = (
                f"Internal compliance audit evidence summary. Cryptographic audit log integrity: "
                f"{verified_logs}/{total_logs} ({100.0 if total_logs == 0 else round(verified_logs / total_logs * 100, 1)}% verified). "
                f"{active_users} active operators under strict RBAC."
            )

            data = {
                "report_id": f"REP-COMP-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}",
                "report_type": REPORT_COMPLIANCE_AUDIT,
                "generated_at": now_iso,
                "generator": {
                    "username": self.user.username,
                    "full_name": self.user.full_name,
                    "role": self.user.role,
                },
                "disclaimer": disclaimer,
                "audit_integrity": {
                    "total_audit_logs": total_logs,
                    "cryptographically_verified_logs": verified_logs,
                    "verification_rate_percent": (
                        100.0 if total_logs == 0 else round(verified_logs / total_logs * 100, 1)
                    ),
                    "hash_algorithm": "SHA-256 (Canonical Record Digest)",
                    "tamper_detected_count": total_logs - verified_logs,
                },
                "access_controls": {
                    "total_operators": len(users),
                    "active_operators": active_users,
                    "revoked_jwt_tokens": revoked_tokens,
                    "users_by_role": {
                        role: sum(1 for u in users if u.role == role)
                        for role in set(u.role for u in users)
                    },
                },
                "frameworks_referenced": [
                    "AICPA SOC 2 (Trust Services Criteria - Security)",
                    "ISO/IEC 27001:2022 Annex A Controls (A.9 Access Control, A.12 Operations)",
                ],
            }
            return data, summary

        elif report_type == REPORT_MITRE_POSTURE:
            mitre_service = MitreService(self.db)
            matrix = mitre_service.get_matrix()
            summary_info = matrix.get("summary", {}) if isinstance(matrix, dict) else getattr(matrix, "summary", {})
            tactics_list = matrix.get("tactics", []) if isinstance(matrix, dict) else getattr(matrix, "tactics", [])

            mapped_techniques = summary_info.get("mapped_techniques_count", 0) if isinstance(summary_info, dict) else getattr(summary_info, "mapped_techniques_count", 0)
            active_rules = summary_info.get("total_active_rules", 0) if isinstance(summary_info, dict) else getattr(summary_info, "total_active_rules", 0)
            overall_pct = summary_info.get("overall_coverage_pct", 0.0) if isinstance(summary_info, dict) else getattr(summary_info, "overall_coverage_pct", 0.0)
            total_incidents = summary_info.get("total_observed_incidents", 0) if isinstance(summary_info, dict) else getattr(summary_info, "total_observed_incidents", 0)

            summary = (
                f"MITRE ATT&CK Enterprise coverage analysis covering {mapped_techniques} "
                f"defensive techniques across {len(tactics_list)} core tactics with {active_rules} active detection rules."
            )

            tactics_summary = []
            for t in tactics_list:
                t_id = t.get("tactic_id") if isinstance(t, dict) else getattr(t, "tactic_id", "")
                t_name = t.get("tactic_name") if isinstance(t, dict) else getattr(t, "tactic_name", "")
                techs = t.get("techniques", []) if isinstance(t, dict) else getattr(t, "techniques", [])
                cov_count = sum(1 for tech in techs if (tech.get("is_covered") if isinstance(tech, dict) else getattr(tech, "is_covered", False)))
                tot_count = len(techs)
                pct = round((cov_count / tot_count * 100), 1) if tot_count else 0.0
                rules_cnt = t.get("mapped_rules_count", 0) if isinstance(t, dict) else getattr(t, "mapped_rules_count", 0)
                tactics_summary.append({
                    "tactic_id": t_id,
                    "name": t_name,
                    "covered_count": cov_count,
                    "total_count": tot_count,
                    "coverage_pct": pct,
                    "active_rules_count": rules_cnt,
                })

            data = {
                "report_id": f"REP-MITRE-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}",
                "report_type": REPORT_MITRE_POSTURE,
                "generated_at": now_iso,
                "generator": {
                    "username": self.user.username,
                    "full_name": self.user.full_name,
                    "role": self.user.role,
                },
                "disclaimer": (
                    "Mapped defensive coverage represents rule correlation capability against standard "
                    "ATT&CK technique patterns. It is distinguished from empirical detection efficacy in production."
                ),
                "total_tactics": len(tactics_list),
                "total_techniques_covered": mapped_techniques,
                "active_rules_count": active_rules,
                "total_incidents_mapped": total_incidents,
                "overall_coverage_pct": overall_pct,
                "tactics_summary": tactics_summary,
            }
            return data, summary

        elif report_type == REPORT_INCIDENT_POSTMORTEM:
            # Find requested incident or fallback to most recent critical incident
            incident = None
            if incident_id:
                incident = self.db.get(Incident, incident_id)

            if incident is None:
                incident = (
                    self.db.execute(
                        select(Incident)
                        .order_by(
                            Incident.severity == "critical",
                            Incident.created_at.desc(),
                        )
                    )
                    .scalars()
                    .first()
                )

            if incident is None:
                raise ValueError("No incidents found in the database for post-mortem generation.")

            # Fetch notes
            notes = list(
                self.db.execute(
                    select(IncidentNote)
                    .where(IncidentNote.incident_id == incident.id)
                    .order_by(IncidentNote.created_at.asc())
                )
                .scalars()
                .all()
            )

            # Fetch events
            asset = incident.affected_asset or ""
            asset_ip = asset.split(":")[0] if ":" in asset else asset
            events = list(
                self.db.execute(
                    select(SecurityEvent)
                    .where(
                        or_(
                            SecurityEvent.destination_ip == asset,
                            SecurityEvent.destination_ip == asset_ip,
                            SecurityEvent.source_ip == asset,
                            SecurityEvent.source_ip == asset_ip,
                        )
                    )
                    .order_by(SecurityEvent.timestamp.asc())
                    .limit(25)
                )
                .scalars()
                .all()
            )

            summary = (
                f"Forensic post-mortem technical analysis for incident {incident.id} "
                f"([{incident.severity.upper()}] {incident.title}). "
                f"{len(notes)} investigation notes and {len(events)} correlated events documented."
            )

            data = {
                "report_id": f"REP-PM-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}",
                "report_type": REPORT_INCIDENT_POSTMORTEM,
                "generated_at": now_iso,
                "generator": {
                    "username": self.user.username,
                    "full_name": self.user.full_name,
                    "role": self.user.role,
                },
                "incident": {
                    "id": incident.id,
                    "title": incident.title,
                    "severity": incident.severity,
                    "status": incident.status,
                    "affected_asset": incident.affected_asset,
                    "assignee": incident.assignee_name,
                    "mitre_tactic": incident.mitre_tactic,
                    "summary": redact_sensitive_text(incident.summary),
                    "created_at": incident.created_at.isoformat() if incident.created_at else None,
                    "updated_at": incident.updated_at.isoformat() if incident.updated_at else None,
                },
                "notes_count": len(notes),
                "notes": [
                    {
                        "id": n.id,
                        "author": n.author_name,
                        "role": n.author_role,
                        "type": n.note_type,
                        "content": redact_sensitive_text(n.content),
                        "created_at": n.created_at.isoformat() if n.created_at else None,
                    }
                    for n in notes
                ],
                "correlated_telemetry": [
                    {
                        "id": e.id,
                        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                        "source_ip": e.source_ip,
                        "destination_ip": e.destination_ip,
                        "port": e.port,
                        "protocol": e.protocol,
                        "event_type": e.event_type,
                        "severity": e.severity,
                    }
                    for e in events
                ],
                "framework_alignment": "SANS Incident Handler's Handbook (Identification & Containment)",
            }
            return data, summary

        raise ValueError(f"Unsupported report type '{report_type}'.")

    def _format_csv(self, report_type: str, data: Dict[str, Any]) -> str:
        """Format report data as safe tabular CSV with formula-injection mitigation."""
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")

        if report_type == REPORT_EXECUTIVE_OPS:
            writer.writerow(["Section", "Metric", "Value", "Unit / Context"])
            writer.writerow(["Metadata", "Report ID", safe_csv_val(data["report_id"]), ""])
            writer.writerow(["Metadata", "Generated At", safe_csv_val(data["generated_at"]), "UTC"])
            writer.writerow(["Metadata", "Framework", safe_csv_val(data["framework_alignment"]), ""])

            m = data["metrics"]
            writer.writerow(["Performance", "MTTD", safe_csv_val(m["mttd_minutes"]), "minutes (Mean Time to Detect)"])
            writer.writerow(["Performance", "MTTC", safe_csv_val(m["mttc_minutes"]), "minutes (Mean Time to Contain)"])
            writer.writerow(["Performance", "MTTR", safe_csv_val(m["mttr_minutes"]), "minutes (Mean Time to Resolve)"])
            writer.writerow(["Volume", "Total Incidents", safe_csv_val(m["total_incidents"]), "cases"])
            writer.writerow(["Volume", "Active Incidents", safe_csv_val(m["active_incidents"]), "open"])
            writer.writerow(["Volume", "Resolved Incidents", safe_csv_val(m["resolved_incidents"]), "closed"])

            for sev, cnt in m["severity_breakdown"].items():
                writer.writerow(["Severity Breakdown", sev.upper(), safe_csv_val(cnt), "incidents"])

            for asset in m["top_targeted_assets"]:
                writer.writerow(["Targeted Asset", safe_csv_val(asset["asset"]), safe_csv_val(asset["count"]), f"Max Sev: {asset['highest_severity']}"])

        elif report_type == REPORT_COMPLIANCE_AUDIT:
            writer.writerow(["Section", "Control / Evidence Item", "Status / Value", "Notes"])
            writer.writerow(["Header", "Disclaimer", safe_csv_val(data["disclaimer"]), "Internal Summary"])
            ai = data["audit_integrity"]
            writer.writerow(["Audit Logs", "Total Entries", safe_csv_val(ai["total_audit_logs"]), ""])
            writer.writerow(["Audit Logs", "Verified SHA-256 Digest Count", safe_csv_val(ai["cryptographically_verified_logs"]), ""])
            writer.writerow(["Audit Logs", "Verification Rate", f"{ai['verification_rate_percent']}%", "100% Target"])
            writer.writerow(["Audit Logs", "Tamper Incidents Detected", safe_csv_val(ai["tamper_detected_count"]), "Expected: 0"])

            ac = data["access_controls"]
            writer.writerow(["Access Control", "Total Operators", safe_csv_val(ac["total_operators"]), ""])
            writer.writerow(["Access Control", "Active Operators", safe_csv_val(ac["active_operators"]), ""])
            writer.writerow(["Access Control", "Revoked Token Blacklist", safe_csv_val(ac["revoked_jwt_tokens"]), "JTI Blacklist Entries"])

            for role, cnt in ac["users_by_role"].items():
                writer.writerow(["Role Breakdown", safe_csv_val(role), safe_csv_val(cnt), "assigned users"])

        elif report_type == REPORT_MITRE_POSTURE:
            writer.writerow(["Tactic ID", "Tactic Name", "Techniques Covered", "Total Techniques", "Coverage %", "Active Rules"])
            for t in data["tactics_summary"]:
                writer.writerow([
                    safe_csv_val(t["tactic_id"]),
                    safe_csv_val(t["name"]),
                    safe_csv_val(t["covered_count"]),
                    safe_csv_val(t["total_count"]),
                    f"{t['coverage_pct']}%",
                    safe_csv_val(t["active_rules_count"]),
                ])

        elif report_type == REPORT_INCIDENT_POSTMORTEM:
            inc = data["incident"]
            writer.writerow(["Field", "Value"])
            writer.writerow(["Incident ID", safe_csv_val(inc["id"])])
            writer.writerow(["Title", safe_csv_val(inc["title"])])
            writer.writerow(["Severity", safe_csv_val(inc["severity"])])
            writer.writerow(["Status", safe_csv_val(inc["status"])])
            writer.writerow(["Affected Asset", safe_csv_val(inc["affected_asset"])])
            writer.writerow(["Assignee", safe_csv_val(inc["assignee"])])
            writer.writerow(["Summary", safe_csv_val(inc["summary"])])
            writer.writerow(["Created At", safe_csv_val(inc["created_at"])])

            writer.writerow([])
            writer.writerow(["Note ID", "Author", "Role", "Note Type", "Timestamp", "Content"])
            for n in data["notes"]:
                writer.writerow([
                    safe_csv_val(n["id"]),
                    safe_csv_val(n["author"]),
                    safe_csv_val(n["role"]),
                    safe_csv_val(n["type"]),
                    safe_csv_val(n["created_at"]),
                    safe_csv_val(n["content"]),
                ])

        return buf.getvalue()

    def _format_html(
        self, report_type: str, title: str, period: str, data: Dict[str, Any]
    ) -> str:
        """Format report data as standalone HTML with secure XSS escaping and print CSS."""
        esc = escape_html
        body_content = ""

        if report_type == REPORT_EXECUTIVE_OPS:
            m = data["metrics"]
            body_content = f"""
            <div class="metrics-grid">
              <div class="metric-card">
                <div class="metric-label">Mean Time to Detect (MTTD)</div>
                <div class="metric-value">{m['mttd_minutes'] if m['mttd_minutes'] is not None else 'N/A'} <span class="unit">min</span></div>
                <div class="metric-sub">{m['mttd_sample_count']} verified samples</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Mean Time to Contain (MTTC)</div>
                <div class="metric-value">{m['mttc_minutes'] if m['mttc_minutes'] is not None else 'N/A'} <span class="unit">min</span></div>
                <div class="metric-sub">{m['mttc_sample_count']} containment samples</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Mean Time to Resolve (MTTR)</div>
                <div class="metric-value">{m['mttr_minutes'] if m['mttr_minutes'] is not None else 'N/A'} <span class="unit">min</span></div>
                <div class="metric-sub">{m['mttr_sample_count']} resolution samples</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Total Case Volume</div>
                <div class="metric-value">{m['total_incidents']} <span class="unit">cases</span></div>
                <div class="metric-sub">{m['active_incidents']} active / {m['resolved_incidents']} resolved</div>
              </div>
            </div>

            <h2>Incident Severity Breakdown</h2>
            <table>
              <thead>
                <tr><th>Severity</th><th>Count</th><th>Distribution</th></tr>
              </thead>
              <tbody>
                {''.join(f"<tr><td><span class='badge badge-{sev}'>{sev.upper()}</span></td><td>{cnt}</td><td>{round(cnt / max(1, m['total_incidents']) * 100, 1)}%</td></tr>" for sev, cnt in m['severity_breakdown'].items())}
              </tbody>
            </table>

            <h2>Top Targeted Assets</h2>
            <table>
              <thead>
                <tr><th>Target Coordinate</th><th>Incident Count</th><th>Peak Severity</th></tr>
              </thead>
              <tbody>
                {''.join(f"<tr><td><code>{esc(a['asset'])}</code></td><td>{a['count']}</td><td><span class='badge badge-{a['highest_severity']}'>{a['highest_severity'].upper()}</span></td></tr>" for a in m['top_targeted_assets'])}
              </tbody>
            </table>
            """

        elif report_type == REPORT_COMPLIANCE_AUDIT:
            ai = data["audit_integrity"]
            ac = data["access_controls"]
            body_content = f"""
            <div class="alert alert-warning">
              <strong>Compliance Disclaimer:</strong> {esc(data['disclaimer'])}
            </div>

            <h2>1. Cryptographic Audit Trail Verification</h2>
            <div class="metrics-grid">
              <div class="metric-card">
                <div class="metric-label">Total Audit Trail Entries</div>
                <div class="metric-value">{ai['total_audit_logs']}</div>
                <div class="metric-sub">Stored operational decisions</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Cryptographically Verified</div>
                <div class="metric-value">{ai['verification_rate_percent']}%</div>
                <div class="metric-sub">{ai['cryptographically_verified_logs']} valid SHA-256 digests</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Tamper Incidents Detected</div>
                <div class="metric-value" style="color: {'#16A34A' if ai['tamper_detected_count'] == 0 else '#DC2626'}">{ai['tamper_detected_count']}</div>
                <div class="metric-sub">Hash mismatch anomalies</div>
              </div>
            </div>

            <h2>2. Access Controls & Operator Roles</h2>
            <table>
              <thead>
                <tr><th>Role Identifier</th><th>Active Personnel Count</th><th>Privilege Scope</th></tr>
              </thead>
              <tbody>
                {''.join(f"<tr><td><strong>{esc(role)}</strong></td><td>{cnt}</td><td>Strict RBAC Controlled</td></tr>" for role, cnt in ac['users_by_role'].items())}
              </tbody>
            </table>
            <p><strong>Terminated Session Blacklist:</strong> {ac['revoked_jwt_tokens']} revoked token identifiers tracked in anti-replay table.</p>
            """

        elif report_type == REPORT_MITRE_POSTURE:
            body_content = f"""
            <div class="alert alert-info">
              <strong>Notice:</strong> {esc(data['disclaimer'])}
            </div>

            <div class="metrics-grid">
              <div class="metric-card">
                <div class="metric-label">Techniques Covered</div>
                <div class="metric-value">{data['total_techniques_covered']}</div>
                <div class="metric-sub">Across 14 Enterprise tactics</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Active Detection Rules</div>
                <div class="metric-value">{data['active_rules_count']}</div>
                <div class="metric-sub">Deterministic threat signatures</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Overall Coverage</div>
                <div class="metric-value">{data['overall_coverage_pct']}%</div>
                <div class="metric-sub">Enterprise ATT&CK matrix</div>
              </div>
            </div>

            <h2>Tactics Coverage Breakdown</h2>
            <table>
              <thead>
                <tr><th>Tactic ID</th><th>Tactic Name</th><th>Techniques</th><th>Coverage</th><th>Rules</th></tr>
              </thead>
              <tbody>
                {''.join(f"<tr><td><code>{esc(t['tactic_id'])}</code></td><td><strong>{esc(t['name'])}</strong></td><td>{t['covered_count']} / {t['total_count']}</td><td><div class='bar-container'><div class='bar' style='width:{t['coverage_pct']}%'></div></div> {t['coverage_pct']}%</td><td>{t['active_rules_count']}</td></tr>" for t in data['tactics_summary'])}
              </tbody>
            </table>
            """

        elif report_type == REPORT_INCIDENT_POSTMORTEM:
            inc = data["incident"]
            notes_html = "".join(
                f"""
                <div class="note-card">
                  <div class="note-header">
                    <strong>{esc(n['author'])}</strong> ({esc(n['role'])}) &bull; <span class="note-time">{esc(n['created_at'])}</span>
                  </div>
                  <pre class="note-content">{esc(n['content'])}</pre>
                </div>
                """
                for n in data["notes"]
            )

            body_content = f"""
            <div class="metrics-grid">
              <div class="metric-card">
                <div class="metric-label">Incident Case ID</div>
                <div class="metric-value" style="font-size:1.3rem">{esc(inc['id'])}</div>
                <div class="metric-sub">{esc(inc['status']).upper()}</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Severity Level</div>
                <div class="metric-value"><span class="badge badge-{inc['severity']}">{esc(inc['severity']).upper()}</span></div>
                <div class="metric-sub">Target: {esc(inc['affected_asset'])}</div>
              </div>
              <div class="metric-card">
                <div class="metric-label">Lead Investigator</div>
                <div class="metric-value" style="font-size:1.2rem">{esc(inc['assignee']) or 'Unassigned'}</div>
                <div class="metric-sub">SOC Incident Response</div>
              </div>
            </div>

            <h2>Case Title</h2>
            <p style="font-size: 1.1rem; font-weight: 700; margin-top: 0.25rem;">{esc(inc['title'])}</p>

            <h2>Incident Summary & Triage</h2>
            <p>{esc(inc['summary'])}</p>

            <h2>Chronological Forensic Investigation Notes & Attestations ({data['notes_count']})</h2>
            {notes_html if data['notes_count'] > 0 else '<p>No investigation notes recorded for this incident.</p>'}
            """

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>{esc(title)} — CyberShield AI</title>
  <style>
    :root {{
      --primary: #2563EB;
      --bg: #F8FAFC;
      --card-bg: #FFFFFF;
      --text: #0F172A;
      --text-muted: #64748B;
      --border: #E2E8F0;
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 2.5rem;
      margin: 0;
    }}
    .header {{
      border-bottom: 2px solid var(--border);
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }}
    h1 {{ margin: 0 0 0.5rem 0; font-size: 1.8rem; color: var(--text); }}
    .meta {{ font-size: 0.85rem; color: var(--text-muted); }}
    .metrics-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}
    .metric-card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.25rem;
    }}
    .metric-label {{ font-size: 0.75rem; text-transform: uppercase; color: var(--text-muted); font-weight: 600; }}
    .metric-value {{ font-size: 1.8rem; font-weight: 800; color: var(--text); margin: 0.25rem 0; }}
    .metric-sub {{ font-size: 0.75rem; color: var(--text-muted); }}
    .unit {{ font-size: 1rem; font-weight: 600; color: var(--text-muted); }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 1.5rem 0 2rem 0;
      background: var(--card-bg);
      border-radius: 8px;
      overflow: hidden;
      border: 1px solid var(--border);
    }}
    th, td {{
      padding: 0.75rem 1rem;
      text-align: left;
      border-bottom: 1px solid var(--border);
      font-size: 0.85rem;
    }}
    th {{ background: #F1F5F9; font-weight: 600; color: var(--text-muted); }}
    code {{ background: #F1F5F9; padding: 0.2rem 0.4rem; border-radius: 4px; font-family: monospace; font-size: 0.8rem; }}
    .badge {{
      display: inline-block;
      padding: 0.2rem 0.5rem;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: 700;
    }}
    .badge-critical {{ background: #FEE2E2; color: #DC2626; }}
    .badge-high {{ background: #FFEDD5; color: #EA580C; }}
    .badge-medium {{ background: #FEF3C7; color: #D97706; }}
    .badge-low {{ background: #DCFCE7; color: #16A34A; }}
    .alert {{
      padding: 1rem;
      border-radius: 8px;
      margin-bottom: 1.5rem;
      font-size: 0.85rem;
    }}
    .alert-warning {{ background: #FEF3C7; border-left: 4px solid #D97706; color: #92400E; }}
    .alert-info {{ background: #EFF6FF; border-left: 4px solid #2563EB; color: #1E40AF; }}
    .note-card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 1rem;
      margin-bottom: 0.75rem;
    }}
    .note-header {{ font-size: 0.8rem; color: var(--text-muted); margin-bottom: 0.5rem; }}
    .note-content {{ font-family: inherit; font-size: 0.85rem; margin: 0; white-space: pre-wrap; }}
    .bar-container {{
      display: inline-block;
      width: 100px;
      height: 8px;
      background: #E2E8F0;
      border-radius: 4px;
      overflow: hidden;
      vertical-align: middle;
      margin-right: 0.5rem;
    }}
    .bar {{ height: 100%; background: #2563EB; }}
    @media print {{
      body {{ background: #FFF; padding: 0; }}
      .metric-card, table, .note-card {{ border: 1px solid #CCC; box-shadow: none; }}
      @page {{ margin: 1.5cm; }}
    }}
  </style>
</head>
<body>
  <div class="header">
    <h1>{esc(title)}</h1>
    <div class="meta">
      <strong>CyberShield AI Enterprise SOC</strong> &bull; {esc(period)} &bull; Report ID: <code>{esc(data.get('report_id', ''))}</code>
    </div>
  </div>
  {body_content}
</body>
</html>
"""


def prune_expired_reports(
    db: Session,
    retention_days: int = DEFAULT_REPORT_RETENTION_DAYS,
    operator: str = "SYSTEM",
) -> int:
    """
    Safely purge generated reports older than retention_days.
    Records an immutable audit log entry documenting the purge count and threshold.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    expired = list(
        db.execute(select(GeneratedReport).where(GeneratedReport.created_at < cutoff)).scalars().all()
    )
    count = len(expired)
    if count > 0:
        for r in expired:
            db.delete(r)

        audit_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        action = f"REPORTS_RETENTION_PURGE:{count}_reports_older_than_{retention_days}d"
        db.add(
            AuditLog(
                id=audit_id,
                operator=operator,
                role="system" if operator == "SYSTEM" else "admin",
                action=action,
                target=f"GeneratedReport:retention_{retention_days}d",
                ip_address="127.0.0.1",
                status="SUCCESS",
                timestamp=now,
                verification_hash=compute_audit_hash(
                    audit_id, operator, action, f"GeneratedReport:retention_{retention_days}d", now.isoformat()
                ),
            )
        )
        db.commit()
    return count

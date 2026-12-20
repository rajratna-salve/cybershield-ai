"""
CyberShield AI — Empirical SOC Metrics Engine

Computes operational metrics from trustworthy database records and immutable timestamps:
  - MTTD (Mean Time to Detect): Average elapsed time between originating security event
    telemetry and corresponding incident creation.
  - MTTC (Mean Time to Contain / Respond): Average elapsed time between incident creation
    and first recorded transition to 'investigating' or 'contained'.
  - MTTR (Mean Time to Resolve): Average elapsed time between incident creation
    and recorded transition to 'resolved' or 'false_positive'.
  - Severity breakdown, status breakdown, top targeted assets, and analyst resolution velocity.

Strict Guarantees:
  - If no trustworthy transition records exist, metrics return None/null with an explicit
    'unavailable' status. Unverified zero-minute values are never fabricated.
  - Incident.updated_at is strictly NEVER used as a proxy for containment or resolution time.
  - Invalid, negative, or unassociated timestamp deltas are excluded from sample pools.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select, or_
from sqlalchemy.orm import Session

from app.models import AuditLog, Incident, IncidentNote, SecurityEvent


class MetricsEngine:
    """Calculates empirical SOC operational metrics from active database records."""

    def __init__(self, db: Session):
        self.db = db

    def compute_soc_metrics(self) -> Dict[str, Any]:
        """
        Compute empirical SOC metrics from verified database timestamps.
        Returns a structured dictionary of metrics, sample counts, and definitions.
        """
        incidents = list(
            self.db.execute(select(Incident).order_by(Incident.created_at.desc())).scalars().all()
        )

        total_incidents = len(incidents)
        active_statuses = {"new", "investigating", "contained"}
        resolved_statuses = {"resolved", "false_positive"}

        active_count = sum(1 for inc in incidents if (inc.status or "new").lower() in active_statuses)
        resolved_count = sum(1 for inc in incidents if (inc.status or "").lower() in resolved_statuses)

        # Severity breakdown
        severity_breakdown: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for inc in incidents:
            sev = (inc.severity or "medium").lower()
            severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

        # Status breakdown
        status_breakdown: Dict[str, int] = {
            "new": 0,
            "investigating": 0,
            "contained": 0,
            "resolved": 0,
            "false_positive": 0,
        }
        for inc in incidents:
            st = (inc.status or "new").lower()
            status_breakdown[st] = status_breakdown.get(st, 0) + 1

        # -------------------------------------------------------------------
        # 1. MTTD (Mean Time to Detect)
        # Delta: Incident.created_at - SecurityEvent.timestamp
        # -------------------------------------------------------------------
        mttd_samples: List[float] = []

        for inc in incidents:
            if not inc.created_at or not inc.affected_asset:
                continue

            asset = inc.affected_asset
            asset_ip = asset.split(":")[0] if ":" in asset else asset

            # Find matching events prior to or at incident creation
            matching_event = (
                self.db.execute(
                    select(SecurityEvent)
                    .where(
                        or_(
                            SecurityEvent.destination_ip == asset,
                            SecurityEvent.destination_ip == asset_ip,
                            SecurityEvent.source_ip == asset,
                            SecurityEvent.source_ip == asset_ip,
                        ),
                        SecurityEvent.timestamp <= inc.created_at,
                    )
                    .order_by(SecurityEvent.timestamp.desc())
                )
                .scalars()
                .first()
            )

            if matching_event and matching_event.timestamp:
                delta = (inc.created_at - matching_event.timestamp).total_seconds()
                # Exclude negative deltas or anomalies > 30 days
                if 0 <= delta <= 30 * 86400:
                    mttd_samples.append(delta)

        mttd_seconds: Optional[float] = None
        mttd_minutes: Optional[float] = None
        mttd_sample_count = len(mttd_samples)
        mttd_status = "available" if mttd_sample_count > 0 else "unavailable"

        if mttd_sample_count > 0:
            mttd_seconds = round(sum(mttd_samples) / mttd_sample_count, 1)
            mttd_minutes = round(mttd_seconds / 60.0, 1)

        # -------------------------------------------------------------------
        # 2. MTTC (Mean Time to Contain / Respond)
        # Delta: First transition to 'investigating' or 'contained' - Incident.created_at
        # Source: IncidentNote with note_type='status_change' OR AuditLog
        # -------------------------------------------------------------------
        mttc_samples: List[float] = []

        for inc in incidents:
            if not inc.created_at:
                continue

            # Query earliest status note transitioning to investigating or contained
            notes = list(
                self.db.execute(
                    select(IncidentNote)
                    .where(
                        IncidentNote.incident_id == inc.id,
                        IncidentNote.note_type == "status_change",
                        IncidentNote.created_at >= inc.created_at,
                    )
                    .order_by(IncidentNote.created_at.asc())
                )
                .scalars()
                .all()
            )

            containment_ts: Optional[datetime] = None
            for n in notes:
                c_upper = (n.content or "").upper()
                if "TO INVESTIGATING" in c_upper or "TO CONTAINED" in c_upper:
                    containment_ts = n.created_at
                    break

            # Fallback to AuditLog if no note found
            if containment_ts is None:
                audit_entry = (
                    self.db.execute(
                        select(AuditLog)
                        .where(
                            AuditLog.action.in_([
                                f"INCIDENT_STATUS_UPDATE:{inc.id}:investigating",
                                f"INCIDENT_STATUS_UPDATE:{inc.id}:contained",
                            ]),
                            AuditLog.timestamp >= inc.created_at,
                        )
                        .order_by(AuditLog.timestamp.asc())
                    )
                    .scalars()
                    .first()
                )
                if audit_entry and audit_entry.timestamp:
                    containment_ts = audit_entry.timestamp

            if containment_ts:
                delta = (containment_ts - inc.created_at).total_seconds()
                if 0 <= delta <= 30 * 86400:
                    mttc_samples.append(delta)

        mttc_seconds: Optional[float] = None
        mttc_minutes: Optional[float] = None
        mttc_sample_count = len(mttc_samples)
        mttc_status = "available" if mttc_sample_count > 0 else "unavailable"

        if mttc_sample_count > 0:
            mttc_seconds = round(sum(mttc_samples) / mttc_sample_count, 1)
            mttc_minutes = round(mttc_seconds / 60.0, 1)

        # -------------------------------------------------------------------
        # 3. MTTR (Mean Time to Resolve)
        # Delta: Transition to 'resolved' or 'false_positive' - Incident.created_at
        # Source: IncidentNote with note_type='status_change' OR AuditLog
        # -------------------------------------------------------------------
        mttr_samples: List[float] = []

        for inc in incidents:
            if not inc.created_at:
                continue

            notes = list(
                self.db.execute(
                    select(IncidentNote)
                    .where(
                        IncidentNote.incident_id == inc.id,
                        IncidentNote.note_type == "status_change",
                        IncidentNote.created_at >= inc.created_at,
                    )
                    .order_by(IncidentNote.created_at.asc())
                )
                .scalars()
                .all()
            )

            resolution_ts: Optional[datetime] = None
            for n in notes:
                c_upper = (n.content or "").upper()
                if "TO RESOLVED" in c_upper or "TO FALSE_POSITIVE" in c_upper:
                    resolution_ts = n.created_at
                    break

            if resolution_ts is None:
                audit_entry = (
                    self.db.execute(
                        select(AuditLog)
                        .where(
                            AuditLog.action.in_([
                                f"INCIDENT_STATUS_UPDATE:{inc.id}:resolved",
                                f"INCIDENT_STATUS_UPDATE:{inc.id}:false_positive",
                            ]),
                            AuditLog.timestamp >= inc.created_at,
                        )
                        .order_by(AuditLog.timestamp.asc())
                    )
                    .scalars()
                    .first()
                )
                if audit_entry and audit_entry.timestamp:
                    resolution_ts = audit_entry.timestamp

            if resolution_ts:
                delta = (resolution_ts - inc.created_at).total_seconds()
                if 0 <= delta <= 30 * 86400:
                    mttr_samples.append(delta)

        mttr_seconds: Optional[float] = None
        mttr_minutes: Optional[float] = None
        mttr_sample_count = len(mttr_samples)
        mttr_status = "available" if mttr_sample_count > 0 else "unavailable"

        if mttr_sample_count > 0:
            mttr_seconds = round(sum(mttr_samples) / mttr_sample_count, 1)
            mttr_minutes = round(mttr_seconds / 60.0, 1)

        # -------------------------------------------------------------------
        # 4. Top Targeted Assets
        # -------------------------------------------------------------------
        asset_map: Dict[str, Dict[str, Any]] = {}
        for inc in incidents:
            a = inc.affected_asset or "Unknown Asset"
            if a not in asset_map:
                asset_map[a] = {"asset": a, "count": 0, "highest_severity": "low"}
            asset_map[a]["count"] += 1
            # Severity rank comparison
            sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            cur_rank = sev_rank.get(inc.severity.lower() if inc.severity else "low", 1)
            high_rank = sev_rank.get(asset_map[a]["highest_severity"], 1)
            if cur_rank > high_rank:
                asset_map[a]["highest_severity"] = inc.severity.lower() if inc.severity else "low"

        top_assets = sorted(asset_map.values(), key=lambda x: x["count"], reverse=True)[:5]

        # -------------------------------------------------------------------
        # 5. Analyst Resolution Statistics
        # -------------------------------------------------------------------
        analyst_map: Dict[str, int] = {}
        for inc in incidents:
            if (inc.status or "").lower() in resolved_statuses and inc.assignee_name:
                analyst_map[inc.assignee_name] = analyst_map.get(inc.assignee_name, 0) + 1

        analyst_stats = [
            {"analyst": name, "resolved_count": cnt}
            for name, cnt in sorted(analyst_map.items(), key=lambda x: x[1], reverse=True)
        ]

        # -------------------------------------------------------------------
        # 6. Metric Definitions and Units
        # -------------------------------------------------------------------
        definitions = {
            "mttd": {
                "name": "Mean Time to Detect (MTTD)",
                "unit": "minutes",
                "definition": (
                    "Average elapsed time from originating security event timestamp to "
                    "the corresponding automated incident creation timestamp."
                ),
                "trustworthy_source": "SecurityEvent.timestamp -> Incident.created_at",
                "sample_count": mttd_sample_count,
                "status": mttd_status,
            },
            "mttc": {
                "name": "Mean Time to Contain / Respond (MTTC)",
                "unit": "minutes",
                "definition": (
                    "Average elapsed time from incident creation to the first verified "
                    "analyst transition to 'investigating' or 'contained'."
                ),
                "trustworthy_source": "Incident.created_at -> IncidentNote(status_change)",
                "sample_count": mttc_sample_count,
                "status": mttc_status,
            },
            "mttr": {
                "name": "Mean Time to Resolve (MTTR)",
                "unit": "minutes",
                "definition": (
                    "Average elapsed time from incident creation to the verified "
                    "analyst transition to 'resolved' or 'false_positive'."
                ),
                "trustworthy_source": "Incident.created_at -> IncidentNote(status_change)",
                "sample_count": mttr_sample_count,
                "status": mttr_status,
            },
        }

        return {
            "total_incidents": total_incidents,
            "active_incidents": active_count,
            "resolved_incidents": resolved_count,
            "mttd_minutes": mttd_minutes,
            "mttd_seconds": mttd_seconds,
            "mttd_sample_count": mttd_sample_count,
            "mttd_status": mttd_status,
            "mttc_minutes": mttc_minutes,
            "mttc_seconds": mttc_seconds,
            "mttc_sample_count": mttc_sample_count,
            "mttc_status": mttc_status,
            "mttr_minutes": mttr_minutes,
            "mttr_seconds": mttr_seconds,
            "mttr_sample_count": mttr_sample_count,
            "mttr_status": mttr_status,
            "severity_breakdown": severity_breakdown,
            "status_breakdown": status_breakdown,
            "top_targeted_assets": top_assets,
            "analyst_resolution_stats": analyst_stats,
            "definitions": definitions,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

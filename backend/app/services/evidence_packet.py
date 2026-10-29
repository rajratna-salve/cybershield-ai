"""
CyberShield AI — Phase 09, Step 4: Forensic Evidence Packet Generator

Provides:
  1. Evidence packet assembly: Gathers stored incident details, chronological
     telemetry, detection rules, MITRE ATT&CK references, threat intelligence,
     analyst notes, and audit log entries into an exportable structured packet.
  2. Cryptographic package integrity digest: Computes a deterministic SHA-256
     digest over a canonical representation of the packet payload.
  3. Tamper verification: Allows independent recomputation and validation of
     the packet's digest.
  4. Audit logging: Records export events in the immutable audit trail using
     established SHA-256 integrity hashing after packet assembly.

=============================================================================
CANONICAL REPRESENTATION SPECIFICATION
=============================================================================
The package integrity digest is computed over a canonical JSON serialization
of the packet payload. The canonical representation rules are:
  - The 'package_integrity' block (which contains the digest itself) is
    strictly excluded from the payload being hashed.
  - JSON object keys are recursively sorted in lexicographical order (sort_keys=True).
  - Whitespace is strictly eliminated between tokens: commas and colons have
    no surrounding spaces (separators=(',', ':')).
  - Character encoding is UTF-8 with unescaped Unicode characters (ensure_ascii=False).
  - Null values are normalized as literal 'null'; boolean values as 'true' / 'false'.
  - All timestamps are normalized to ISO 8601 strings in UTC format
    (YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00 or Z).
  - All lists of entities have deterministic, stable sort orders:
      * timeline: sorted chronologically by (timestamp, event_type, entry_id)
      * security_events: sorted by (timestamp, id)
      * detection_rules: sorted by rule code ascending
      * threat_indicators: sorted by (indicator_type, value, id)
      * investigation_notes: sorted by (created_at, id)
      * audit_trail: sorted by (timestamp, id)

DISCLAIMER:
This package integrity digest serves exclusively as a cryptographic
tamper-detection mechanism. It does not constitute legal certification,
court-ready chain-of-custody proof, or judicial admissibility validation.
"""

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import (
    AuditLog,
    DetectionRule,
    Incident,
    IncidentNote,
    SecurityEvent,
    ThreatIndicator,
    User,
)
from app.services.detection import compute_audit_hash


def to_iso_utc(dt: Optional[datetime]) -> Optional[str]:
    """
    Normalize any datetime object to a deterministic ISO 8601 UTC string.
    Ensures naive datetimes are treated as UTC and timezone offsets are standardized.
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def compute_canonical_digest(payload: Dict[str, Any]) -> str:
    """
    Compute a deterministic SHA-256 digest over the canonical JSON representation
    of the given payload dictionary.

    The payload must NOT contain the 'package_integrity' key.
    """
    filtered_payload = {k: v for k, v in payload.items() if k != "package_integrity"}
    canonical_bytes = json.dumps(
        filtered_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def verify_packet_digest(packet: Dict[str, Any]) -> bool:
    """
    Independently verify the cryptographic integrity of an evidence packet
    by recomputing its digest using the canonical representation specification.
    """
    integrity_block = packet.get("package_integrity")
    if not isinstance(integrity_block, dict):
        return False
    expected_digest = integrity_block.get("digest")
    if not expected_digest or not isinstance(expected_digest, str):
        return False

    computed = compute_canonical_digest(packet)
    return computed.lower() == expected_digest.lower()


class EvidencePacketGenerator:
    """
    Assembles a complete, forensic evidence packet from stored database records
    for a specified incident, signs it with a cryptographic package digest,
    and commits a tamper-evident audit log entry.
    """

    def __init__(self, db: Session, exporter: User):
        self.db = db
        self.exporter = exporter

    def generate(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """
        Generate and return the forensic evidence packet dictionary, or None
        if the incident does not exist.
        """
        incident = self.db.get(Incident, incident_id)
        if incident is None:
            return None

        export_now = datetime.now(timezone.utc)
        packet_id = f"PKT-{incident.id}-{uuid.uuid4().hex[:8].upper()}"

        # 1. Correlate associated records
        events_data, raw_events = self._correlate_security_events(incident)
        rules_data = self._correlate_detection_rules(incident, raw_events)
        indicators_data = self._correlate_threat_indicators(incident, raw_events)
        notes_data = self._fetch_investigation_notes(incident)
        audit_data = self._fetch_audit_trail(incident)

        # 2. Build deterministic timeline
        timeline_data = self._build_timeline(
            incident=incident,
            events=events_data,
            notes=notes_data,
            audit_logs=audit_data,
        )

        # 3. Assemble incident metadata
        incident_data = {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "assignee_name": incident.assignee_name,
            "assignee_role": incident.assignee_role,
            "affected_asset": incident.affected_asset,
            "events_count": incident.events_count,
            "mitre_tactic": incident.mitre_tactic,
            "summary": incident.summary,
            "created_at": to_iso_utc(incident.created_at),
            "updated_at": to_iso_utc(incident.updated_at),
        }

        # 4. Exporter information
        exporter_data = {
            "username": self.exporter.username,
            "full_name": self.exporter.full_name or self.exporter.username,
            "role": self.exporter.role,
        }

        # 5. Documented evidence metadata and association limitations
        asset_ip = (
            incident.affected_asset.split(":")[0]
            if ":" in incident.affected_asset
            else incident.affected_asset
        )
        evidence_metadata = {
            "association_methods": {
                "security_events": (
                    f"Correlated by telemetry matching affected asset IP address ({asset_ip}) "
                    f"or exact asset name ({incident.affected_asset})."
                ),
                "detection_rules": (
                    "Matched by rule code prefix extracted from incident title/summary "
                    "or MITRE ATT&CK tactic identifiers."
                ),
                "threat_indicators": (
                    "Correlated by indicator values matching the affected asset IP, "
                    "associated telemetry source IPs, or IOC identifiers mentioned in the incident summary."
                ),
                "investigation_notes": (
                    "Direct relational association via foreign key (incident_notes.incident_id)."
                ),
                "audit_trail": (
                    f"Filtered by immutable audit actions specifically referencing incident identifier '{incident.id}'."
                ),
            },
            "limitations": [
                "Security events are correlated heuristically using the destination asset identifier; the security_events table does not maintain a direct foreign key constraint to incidents.",
                "Threat indicators reflect curated SOC intelligence matching observed telemetry; external provenance is simulated.",
                "Detection rules are linked via rule code tags or MITRE tactics present in incident descriptions.",
            ],
            "export_audit_policy": (
                "The export action itself is recorded to the audit trail with action "
                f"'EVIDENCE_PACKET_EXPORTED:{incident.id}' immediately after packet assembly and "
                "integrity digest computation to avoid circular cryptographic dependencies."
            ),
        }

        # 6. Assemble digest payload (strictly excluding package_integrity)
        digest_payload: Dict[str, Any] = {
            "packet_id": packet_id,
            "export_timestamp": to_iso_utc(export_now),
            "exporter": exporter_data,
            "incident": incident_data,
            "timeline": timeline_data,
            "security_events": events_data,
            "detection_rules": rules_data,
            "threat_indicators": indicators_data,
            "investigation_notes": notes_data,
            "audit_trail": audit_data,
            "evidence_metadata": evidence_metadata,
        }

        # 7. Compute deterministic package integrity digest
        package_digest = compute_canonical_digest(digest_payload)

        # 8. Attach package integrity block
        packet = dict(digest_payload)
        packet["package_integrity"] = {
            "algorithm": "SHA-256",
            "digest": package_digest,
            "canonicalization": (
                "RFC-8785 JSON Canonicalization Scheme (sorted keys, compact separators, "
                "UTF-8 encoded, 'package_integrity' block excluded)"
            ),
            "verified_at": to_iso_utc(export_now),
            "disclaimer": (
                "This package integrity digest provides deterministic cryptographic tamper-detection. "
                "It does not constitute legal certification, chain-of-custody guarantee, or judicial admissibility proof."
            ),
        }

        # 9. Record export action in AuditLog AFTER assembly & digest computation
        self._record_export_audit(incident, export_now)

        return packet

    def _correlate_security_events(
        self, incident: Incident
    ) -> Tuple[List[Dict[str, Any]], List[SecurityEvent]]:
        """
        Fetch security events relevant to the incident's affected asset.
        Unrelated events from other assets are strictly excluded.
        """
        asset = incident.affected_asset
        asset_ip = asset.split(":")[0] if ":" in asset else asset

        # Query events where destination_ip matches asset_ip or exact asset string
        query = (
            select(SecurityEvent)
            .where(
                or_(
                    SecurityEvent.destination_ip == asset_ip,
                    SecurityEvent.destination_ip == asset,
                    SecurityEvent.source_ip == asset_ip,
                    SecurityEvent.source_ip == asset,
                )
            )
            .order_by(SecurityEvent.timestamp.asc(), SecurityEvent.id.asc())
        )
        raw_events = list(self.db.execute(query).scalars().all())

        events_data: List[Dict[str, Any]] = []
        for evt in raw_events:
            events_data.append(
                {
                    "id": evt.id,
                    "timestamp": to_iso_utc(evt.timestamp),
                    "source_ip": evt.source_ip,
                    "source_location": evt.source_location,
                    "destination_ip": evt.destination_ip,
                    "port": evt.port,
                    "protocol": evt.protocol,
                    "event_type": evt.event_type,
                    "severity": evt.severity,
                    "status": evt.status,
                    "mitre_tactic": evt.mitre_tactic,
                    "raw_payload": evt.raw_payload,
                    "created_at": to_iso_utc(evt.created_at),
                }
            )

        # Stable deterministic sort by (timestamp, id)
        events_data.sort(key=lambda x: (x["timestamp"] or "", x["id"]))
        return events_data, raw_events

    def _correlate_detection_rules(
        self, incident: Incident, events: List[SecurityEvent]
    ) -> List[Dict[str, Any]]:
        """
        Fetch detection rules referenced by the incident or matched in telemetry.
        """
        all_rules = list(
            self.db.execute(select(DetectionRule)).scalars().all()
        )

        # Extract explicit rule codes from incident title or summary
        title = incident.title or ""
        summary = incident.summary or ""
        mitre_tactic = incident.mitre_tactic or ""

        matched_rules: Dict[str, DetectionRule] = {}

        # 1. Check title bracket pattern [RULE_CODE]
        if "[" in title and "]" in title:
            extracted_code = title[title.find("[") + 1 : title.find("]")].strip()
            for r in all_rules:
                if r.code == extracted_code:
                    matched_rules[r.code] = r

        # 2. Check rule codes or names directly mentioned in summary or title
        for r in all_rules:
            if r.code in matched_rules:
                continue
            if r.code in title or r.code in summary:
                matched_rules[r.code] = r
            elif r.mitre_id and mitre_tactic and r.mitre_id.lower() in mitre_tactic.lower():
                matched_rules[r.code] = r

        # Serialize and sort deterministically by rule code
        rules_data: List[Dict[str, Any]] = []
        for r in matched_rules.values():
            rules_data.append(
                {
                    "id": r.id,
                    "code": r.code,
                    "name": r.name,
                    "category": r.category,
                    "mitre_id": r.mitre_id,
                    "mitre_name": r.mitre_name,
                    "severity": r.severity,
                    "status": r.status,
                    "threshold": r.threshold,
                    "description": r.description,
                }
            )

        rules_data.sort(key=lambda x: x["code"])
        return rules_data

    def _correlate_threat_indicators(
        self, incident: Incident, events: List[SecurityEvent]
    ) -> List[Dict[str, Any]]:
        """
        Fetch threat intelligence indicators correlated to the incident or associated telemetry.
        """
        asset = incident.affected_asset
        asset_ip = asset.split(":")[0] if ":" in asset else asset
        summary = (incident.summary or "").lower()

        # Collect candidate values: asset IP, exact asset, and event source IPs
        candidate_values: Set[str] = {asset_ip.lower(), asset.lower()}
        for evt in events:
            if evt.source_ip:
                candidate_values.add(evt.source_ip.lower())

        all_indicators = list(
            self.db.execute(select(ThreatIndicator)).scalars().all()
        )

        matched_iocs: Dict[str, ThreatIndicator] = {}
        for ioc in all_indicators:
            val_clean = (ioc.value or "").strip().lower().replace("[.]", ".")
            if not val_clean:
                continue
            if val_clean in candidate_values or (val_clean in summary and len(val_clean) >= 4):
                matched_iocs[ioc.id] = ioc

        indicators_data: List[Dict[str, Any]] = []
        for ioc in matched_iocs.values():
            indicators_data.append(
                {
                    "id": ioc.id,
                    "indicator_type": ioc.indicator_type,
                    "value": ioc.value,
                    "threat_score": ioc.threat_score,
                    "adversary": ioc.adversary,
                    "confidence": ioc.confidence,
                    "status": ioc.status,
                    "source": ioc.source,
                    "tags": ioc.tags,
                    "description": ioc.description,
                    "created_at": to_iso_utc(ioc.created_at),
                    "last_seen_at": to_iso_utc(ioc.last_seen_at),
                }
            )

        # Stable sort by (indicator_type, value, id)
        indicators_data.sort(key=lambda x: (x["indicator_type"], x["value"], x["id"]))
        return indicators_data

    def _fetch_investigation_notes(self, incident: Incident) -> List[Dict[str, Any]]:
        """
        Fetch analyst notes strictly associated with this incident via foreign key.
        """
        notes = list(
            self.db.execute(
                select(IncidentNote)
                .where(IncidentNote.incident_id == incident.id)
                .order_by(IncidentNote.created_at.asc(), IncidentNote.id.asc())
            )
            .scalars()
            .all()
        )

        notes_data: List[Dict[str, Any]] = []
        for n in notes:
            notes_data.append(
                {
                    "id": n.id,
                    "author_name": n.author_name,
                    "author_role": n.author_role,
                    "content": n.content,
                    "note_type": n.note_type,
                    "created_at": to_iso_utc(n.created_at),
                }
            )

        notes_data.sort(key=lambda x: (x["created_at"] or "", x["id"]))
        return notes_data

    def _fetch_audit_trail(self, incident: Incident) -> List[Dict[str, Any]]:
        """
        Fetch audit log entries strictly associated with this incident.
        Preserves original verification hashes without alteration.
        """
        # Find audit entries containing the incident ID in their action
        audit_entries = list(
            self.db.execute(
                select(AuditLog)
                .where(AuditLog.action.contains(incident.id))
                .order_by(AuditLog.timestamp.asc(), AuditLog.id.asc())
            )
            .scalars()
            .all()
        )

        audit_data: List[Dict[str, Any]] = []
        for a in audit_entries:
            audit_data.append(
                {
                    "id": a.id,
                    "operator": a.operator,
                    "role": a.role,
                    "action": a.action,
                    "target": a.target,
                    "ip_address": a.ip_address,
                    "status": a.status,
                    "verification_hash": a.verification_hash,
                    "timestamp": to_iso_utc(a.timestamp),
                }
            )

        audit_data.sort(key=lambda x: (x["timestamp"] or "", x["id"]))
        return audit_data

    def _build_timeline(
        self,
        incident: Incident,
        events: List[Dict[str, Any]],
        notes: List[Dict[str, Any]],
        audit_logs: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Construct a chronological, deterministic timeline of all evidence entries.
        """
        timeline: List[Dict[str, Any]] = []

        # 1. Incident creation
        inc_created_ts = to_iso_utc(incident.created_at)
        timeline.append(
            {
                "timestamp": inc_created_ts,
                "event_type": "incident_created",
                "entry_id": incident.id,
                "description": f"Incident '{incident.id}' opened: {incident.title}",
                "metadata": {
                    "severity": incident.severity,
                    "status": incident.status,
                    "affected_asset": incident.affected_asset,
                },
            }
        )

        # 2. Security events
        for evt in events:
            timeline.append(
                {
                    "timestamp": evt["timestamp"],
                    "event_type": "security_event",
                    "entry_id": evt["id"],
                    "description": (
                        f"Security event '{evt['event_type']}' ({evt['severity'].upper()}) "
                        f"from {evt['source_ip']} to {evt['destination_ip']}:{evt['port']}"
                    ),
                    "metadata": {
                        "action": evt["status"],
                        "protocol": evt["protocol"],
                    },
                }
            )

        # 3. Investigation notes
        for note in notes:
            timeline.append(
                {
                    "timestamp": note["created_at"],
                    "event_type": f"note_{note['note_type']}",
                    "entry_id": note["id"],
                    "description": f"Analyst note ({note['note_type']}) by {note['author_name']}: {note['content']}",
                    "metadata": {
                        "author": note["author_name"],
                        "role": note["author_role"],
                    },
                }
            )

        # 4. Audit trail
        for audit in audit_logs:
            timeline.append(
                {
                    "timestamp": audit["timestamp"],
                    "event_type": "audit_entry",
                    "entry_id": audit["id"],
                    "description": f"Audit log: {audit['action']} performed by {audit['operator']}",
                    "metadata": {
                        "status": audit["status"],
                        "verification_hash": audit["verification_hash"],
                    },
                }
            )

        # 5. Incident update (if different from creation)
        inc_updated_ts = to_iso_utc(incident.updated_at)
        if inc_updated_ts and inc_updated_ts != inc_created_ts:
            timeline.append(
                {
                    "timestamp": inc_updated_ts,
                    "event_type": "incident_updated",
                    "entry_id": incident.id,
                    "description": f"Incident '{incident.id}' updated (status: {incident.status.upper()})",
                    "metadata": {
                        "status": incident.status,
                    },
                }
            )

        # Stable sort by (timestamp, event_type, entry_id)
        timeline.sort(key=lambda x: (x["timestamp"] or "", x["event_type"], x["entry_id"]))
        return timeline

    def _record_export_audit(self, incident: Incident, timestamp: datetime) -> None:
        """
        Record the evidence packet export event in the immutable AuditLog
        using the project's SHA-256 audit-hashing implementation.
        """
        audit_id = str(uuid.uuid4())
        operator = self.exporter.full_name or self.exporter.username
        role = self.exporter.role
        action = f"EVIDENCE_PACKET_EXPORTED:{incident.id}"
        target = incident.affected_asset
        iso_ts = timestamp.isoformat()

        audit_entry = AuditLog(
            id=audit_id,
            operator=operator,
            role=role,
            action=action,
            target=target,
            ip_address="127.0.0.1",
            status="SUCCESS",
            timestamp=timestamp,
            verification_hash=compute_audit_hash(
                audit_id, operator, action, target, iso_ts
            ),
        )
        self.db.add(audit_entry)
        self.db.commit()

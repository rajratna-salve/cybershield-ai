"""
CyberShield AI — Detection Rule Simulator & Sigma YAML Export Engine

Provides:
  1. Rule simulation: evaluate a detection rule's conditions against stored
     security events and report matches, limitations, and unsupported logic.
  2. Sigma YAML export: convert supported detection rules into a valid
     Sigma-compatible YAML representation.

=============================================================================
SIMULATION ENGINE – SUPPORTED CONDITIONS
=============================================================================

Signature-based rules (CS-001, CS-003, CS-004, CS-005, CS-010):
  Supported: event_type keyword matching against stored events.
  Unsupported: raw payload deep inspection, heuristic correlation.

Velocity-based rules (CS-002 – SSH Brute Force):
  Supported: port/protocol/event_type matching for SSH indicators.
  Unsupported: full 10-minute rolling-window velocity aggregation
               (simulator scans individual events, not temporal windows).

Reconnaissance rules (CS-012 – Port Scan):
  Supported: port diversity counting per source IP.
  Unsupported: sliding window temporal aggregation across multiple events.

Other / custom rules:
  The simulator reports these as unsupported and never claims a full match.

=============================================================================
SIGMA EXPORT – COVERAGE
=============================================================================

Signature-based rules map cleanly to Sigma `detection` blocks with keyword
matching on `EventType`. Velocity and threshold rules cannot be faithfully
represented in Sigma's declarative format and are rejected with a clear error.

All Sigma rule IDs use a deterministic UUID5 derived from the rule code to
ensure stable, reproducible identifiers across exports.
"""

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DetectionRule, SecurityEvent


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Maximum events the simulator will scan to prevent unbounded queries
MAX_EVENTS_SCAN = 10_000

# Maximum matched events returned in the response
MAX_MATCHED_RESULTS = 100

# Deterministic Sigma UUID5 namespace (fixed for CyberShield AI)
SIGMA_UUID_NAMESPACE = uuid.UUID("a4e6c5d7-1b2f-4e8a-9c3d-5f7e8a9b0c1d")

# Signature patterns mirroring the DetectionEngine's Rule A definitions
SIGNATURE_RULE_PATTERNS: Dict[str, List[str]] = {
    "CS-001": ["tor exit", "tor_exit"],
    "CS-003": ["cobalt strike", "c2 beacon"],
    "CS-004": ["ransomware"],
    "CS-005": ["mimikatz", "lsass"],
    "CS-010": ["reverse shell"],
}

# Velocity / threshold rule codes that cannot be fully simulated
VELOCITY_RULE_CODES = {"CS-002", "CS-012"}

# Sigma logsource mapping per rule category
SIGMA_LOGSOURCE_MAP: Dict[str, Dict[str, str]] = {
    "CS-001": {"category": "proxy", "product": "any"},
    "CS-002": {"category": "authentication", "product": "any", "service": "sshd"},
    "CS-003": {"category": "network_connection", "product": "any"},
    "CS-004": {"category": "file_event", "product": "any"},
    "CS-005": {"category": "process_access", "product": "windows"},
    "CS-010": {"category": "network_connection", "product": "any"},
    "CS-012": {"category": "network_connection", "product": "any"},
}


class SimulationEngine:
    """
    Evaluates a single detection rule against stored security events.
    Reports matches, event counts, conditions evaluated, and known limitations.
    """

    def __init__(self, db: Session):
        self.db = db

    def _fetch_candidate_events(
        self,
        limit: Optional[int] = None,
        days_back: Optional[int] = None,
    ) -> List[SecurityEvent]:
        """
        Retrieve newest-first SecurityEvent rows bounded by optional UTC lookback window
        and scan cap (never exceeding MAX_EVENTS_SCAN).
        """
        effective_limit = min(limit, MAX_EVENTS_SCAN) if limit is not None else MAX_EVENTS_SCAN
        query = select(SecurityEvent)

        if days_back is not None:
            cutoff_utc = datetime.now(timezone.utc) - timedelta(days=days_back)
            dialect_name = self.db.bind.dialect.name if self.db.bind is not None else "sqlite"
            cutoff = cutoff_utc.replace(tzinfo=None) if dialect_name == "sqlite" else cutoff_utc
            query = query.where(SecurityEvent.timestamp >= cutoff)

        query = query.order_by(SecurityEvent.timestamp.desc()).limit(effective_limit)
        return list(self.db.execute(query).scalars().all())

    @staticmethod
    def _format_scope_note(
        limit: Optional[int] = None,
        days_back: Optional[int] = None,
    ) -> str:
        """Describe applied scan bounds transparently."""
        parts: List[str] = []
        if limit is not None:
            parts.append(f"limit={min(limit, MAX_EVENTS_SCAN)}")
        if days_back is not None:
            parts.append(f"days_back={days_back}")
        if not parts:
            return f"up to {MAX_EVENTS_SCAN} most recent events"
        return ", ".join(parts)

    def simulate(
        self,
        rule: DetectionRule,
        limit: Optional[int] = None,
        days_back: Optional[int] = None,
    ) -> dict:
        """
        Run the simulation for the given detection rule.
        Returns a dictionary matching the SimulationResult schema.
        """
        rule_code = rule.code.upper().strip()

        # Determine which conditions we can evaluate
        if rule_code in SIGNATURE_RULE_PATTERNS:
            return self._simulate_signature_rule(
                rule, rule_code, limit=limit, days_back=days_back
            )
        elif rule_code in VELOCITY_RULE_CODES:
            return self._simulate_velocity_rule(
                rule, rule_code, limit=limit, days_back=days_back
            )
        else:
            return self._simulate_unsupported_rule(rule, rule_code)

    # ------------------------------------------------------------------
    # Signature-based rules (full support)
    # ------------------------------------------------------------------
    def _simulate_signature_rule(
        self,
        rule: DetectionRule,
        code: str,
        limit: Optional[int] = None,
        days_back: Optional[int] = None,
    ) -> dict:
        keywords = SIGNATURE_RULE_PATTERNS[code]
        events = self._fetch_candidate_events(limit=limit, days_back=days_back)
        scope_note = self._format_scope_note(limit=limit, days_back=days_back)

        matched_events = []
        for ev in events:
            etype = (ev.event_type or "").lower()
            if any(kw in etype for kw in keywords):
                matched_events.append({
                    "event_id": ev.id,
                    "event_type": ev.event_type,
                    "source_ip": ev.source_ip,
                    "severity": ev.severity,
                    "timestamp": (ev.timestamp or ev.created_at).isoformat(),
                })

        # Truncate to max results
        returned_events = matched_events[:MAX_MATCHED_RESULTS]

        return {
            "rule_id": rule.id,
            "rule_code": rule.code,
            "events_scanned": len(events),
            "match_count": len(matched_events),
            "matched_events": returned_events,
            "conditions_evaluated": [
                f"event_type keyword match: {keywords}",
                f"scan scope: {scope_note}",
            ],
            "unsupported_conditions": [],
            "is_full_simulation": True,
            "evaluation_notes": (
                f"Signature-based rule '{rule.code}' fully evaluated against "
                f"{len(events)} stored events ({scope_note}). "
                f"{len(matched_events)} event(s) matched keyword patterns {keywords}."
            ),
            "disclaimer": (
                "Simulation evaluates stored security events only. "
                "Results reflect historical telemetry and do not guarantee "
                "real-time detection efficacy."
            ),
        }

    # ------------------------------------------------------------------
    # Velocity / threshold-based rules (partial support)
    # ------------------------------------------------------------------
    def _simulate_velocity_rule(
        self,
        rule: DetectionRule,
        code: str,
        limit: Optional[int] = None,
        days_back: Optional[int] = None,
    ) -> dict:
        if code == "CS-002":
            return self._simulate_ssh_brute_force(
                rule, limit=limit, days_back=days_back
            )
        elif code == "CS-012":
            return self._simulate_port_scan(
                rule, limit=limit, days_back=days_back
            )
        return self._simulate_unsupported_rule(rule, code)

    def _simulate_ssh_brute_force(
        self,
        rule: DetectionRule,
        limit: Optional[int] = None,
        days_back: Optional[int] = None,
    ) -> dict:
        """
        Partial simulation for CS-002: identifies SSH-related events
        but cannot replicate the full 10-minute rolling window velocity check.
        """
        events = self._fetch_candidate_events(limit=limit, days_back=days_back)
        scope_note = self._format_scope_note(limit=limit, days_back=days_back)

        matched_events = []
        for ev in events:
            is_ssh = (
                ev.port == 22
                or (ev.protocol or "").upper() == "SSH"
                or "ssh" in (ev.event_type or "").lower()
                or "brute" in (ev.event_type or "").lower()
            )
            if is_ssh:
                matched_events.append({
                    "event_id": ev.id,
                    "event_type": ev.event_type,
                    "source_ip": ev.source_ip,
                    "severity": ev.severity,
                    "timestamp": (ev.timestamp or ev.created_at).isoformat(),
                })

        returned_events = matched_events[:MAX_MATCHED_RESULTS]

        return {
            "rule_id": rule.id,
            "rule_code": rule.code,
            "events_scanned": len(events),
            "match_count": len(matched_events),
            "matched_events": returned_events,
            "conditions_evaluated": [
                "port == 22 OR protocol == SSH OR event_type contains 'ssh' or 'brute'",
                f"scan scope: {scope_note}",
            ],
            "unsupported_conditions": [
                "Velocity threshold (>= 5 attempts within 10-minute rolling window) "
                "cannot be fully replicated in static simulation. Matched events "
                "represent SSH-related indicators, not confirmed brute-force sequences."
            ],
            "is_full_simulation": False,
            "evaluation_notes": (
                f"Partial simulation for velocity rule '{rule.code}'. "
                f"Identified {len(matched_events)} SSH-related event(s) from "
                f"{len(events)} scanned ({scope_note}). The 10-minute rolling window velocity "
                f"threshold (>= 5 attempts per source IP) was NOT evaluated. "
                f"Matched events are SSH indicators, not confirmed brute-force sequences."
            ),
            "disclaimer": (
                "This is a PARTIAL simulation. The velocity/threshold condition "
                "requires temporal aggregation that the simulator does not perform. "
                "Matched events indicate SSH-related activity but do not confirm "
                "the brute-force threshold was breached."
            ),
        }

    def _simulate_port_scan(
        self,
        rule: DetectionRule,
        limit: Optional[int] = None,
        days_back: Optional[int] = None,
    ) -> dict:
        """
        Partial simulation for CS-012: identifies multi-port activity
        but cannot replicate the full sliding window aggregation.
        """
        events = self._fetch_candidate_events(limit=limit, days_back=days_back)
        scope_note = self._format_scope_note(limit=limit, days_back=days_back)

        # Group events by source IP and count distinct ports
        ip_ports: Dict[str, set] = {}
        ip_events: Dict[str, list] = {}
        for ev in events:
            ip_ports.setdefault(ev.source_ip, set()).add(ev.port)
            ip_events.setdefault(ev.source_ip, []).append(ev)

        matched_events = []
        for src_ip, ports in ip_ports.items():
            if len(ports) >= 5:
                for ev in ip_events[src_ip]:
                    matched_events.append({
                        "event_id": ev.id,
                        "event_type": ev.event_type,
                        "source_ip": ev.source_ip,
                        "severity": ev.severity,
                        "timestamp": (ev.timestamp or ev.created_at).isoformat(),
                    })

        returned_events = matched_events[:MAX_MATCHED_RESULTS]

        return {
            "rule_id": rule.id,
            "rule_code": rule.code,
            "events_scanned": len(events),
            "match_count": len(matched_events),
            "matched_events": returned_events,
            "conditions_evaluated": [
                "source_ip targeting >= 5 distinct destination ports",
                f"scan scope: {scope_note}",
            ],
            "unsupported_conditions": [
                "10-minute sliding window temporal constraint not evaluated. "
                "Port diversity is computed across all scanned events regardless "
                "of time window."
            ],
            "is_full_simulation": False,
            "evaluation_notes": (
                f"Partial simulation for reconnaissance rule '{rule.code}'. "
                f"Identified {len(matched_events)} event(s) from source IPs "
                f"targeting >= 5 distinct ports across {len(events)} scanned events ({scope_note}). "
                f"The 10-minute window constraint was NOT applied."
            ),
            "disclaimer": (
                "This is a PARTIAL simulation. The sliding time-window constraint "
                "is not evaluated. Results indicate multi-port activity across "
                "the entire event history, not within a 10-minute window."
            ),
        }

    # ------------------------------------------------------------------
    # Unsupported / custom rules
    # ------------------------------------------------------------------
    def _simulate_unsupported_rule(self, rule: DetectionRule, code: str) -> dict:
        return {
            "rule_id": rule.id,
            "rule_code": rule.code,
            "events_scanned": 0,
            "match_count": 0,
            "matched_events": [],
            "conditions_evaluated": [],
            "unsupported_conditions": [
                f"Rule '{rule.code}' ({rule.name}) uses conditions that the "
                f"simulation engine does not currently support. No events were "
                f"evaluated."
            ],
            "is_full_simulation": False,
            "evaluation_notes": (
                f"Rule '{rule.code}' cannot be simulated. The engine currently "
                f"supports signature-based pattern matching (CS-001, CS-003, CS-004, "
                f"CS-005, CS-010) and partial velocity checks (CS-002, CS-012). "
                f"Custom or unrecognized rule conditions are not evaluated."
            ),
            "disclaimer": (
                "No simulation was performed. The rule's conditions are not "
                "supported by the current simulation engine."
            ),
        }


class SigmaExporter:
    """
    Converts CyberShield AI detection rules into Sigma-compatible YAML.
    Only signature-based rules with clear keyword matching can be faithfully
    represented. Velocity/threshold rules are rejected with a clear error.
    """

    # Rule codes whose logic maps cleanly to Sigma keyword detection
    EXPORTABLE_CODES = set(SIGNATURE_RULE_PATTERNS.keys())

    @staticmethod
    def can_export(rule: DetectionRule) -> Tuple[bool, str]:
        """Check whether a rule can be exported to Sigma format."""
        code = rule.code.upper().strip()
        if code in SigmaExporter.EXPORTABLE_CODES:
            return True, ""
        if code in VELOCITY_RULE_CODES:
            return False, (
                f"Rule '{rule.code}' uses velocity/threshold conditions "
                f"(threshold: '{rule.threshold}') that cannot be faithfully "
                f"represented in Sigma's declarative YAML format. Sigma does not "
                f"support temporal aggregation or sliding window thresholds."
            )
        return False, (
            f"Rule '{rule.code}' ({rule.name}) uses custom detection logic "
            f"that cannot be mapped to a standard Sigma rule. Exporting would "
            f"produce misleading detection criteria."
        )

    @staticmethod
    def export(rule: DetectionRule) -> dict:
        """
        Export a detection rule to Sigma YAML.
        Returns a dictionary matching the SigmaExportResponse schema.
        Raises ValueError if the rule cannot be exported.
        """
        can, reason = SigmaExporter.can_export(rule)
        if not can:
            raise ValueError(reason)

        code = rule.code.upper().strip()
        keywords = SIGNATURE_RULE_PATTERNS[code]

        # Deterministic UUID5 for stable Sigma identifiers
        sigma_id = str(uuid.uuid5(SIGMA_UUID_NAMESPACE, rule.code))

        # Determine Sigma status from rule status
        sigma_status_map = {
            "active": "stable",
            "testing": "test",
            "disabled": "experimental",
        }
        sigma_status = sigma_status_map.get(rule.status, "experimental")

        # Build logsource
        logsource = SIGMA_LOGSOURCE_MAP.get(code, {"category": "generic", "product": "any"})

        # Build detection section with keyword matching
        # Sigma uses keyword lists under a selection condition
        detection = {
            "selection": {
                "EventType|contains": keywords if len(keywords) > 1 else keywords[0]
            },
            "condition": "selection"
        }

        # Build the Sigma rule document
        sigma_doc = {
            "title": _safe_yaml_string(rule.name),
            "id": sigma_id,
            "status": sigma_status,
            "description": _safe_yaml_string(rule.description),
            "author": "CyberShield AI Detection Engine",
            "date": (rule.created_at or datetime.now(timezone.utc)).strftime("%Y/%m/%d"),
            "references": [
                f"https://attack.mitre.org/techniques/{rule.mitre_id}/"
            ],
            "tags": [
                f"attack.{rule.mitre_name.lower().replace(' ', '_')}",
                f"attack.{rule.mitre_id.lower()}",
            ],
            "logsource": logsource,
            "detection": detection,
            "level": _sigma_level(rule.severity),
            "falsepositives": [
                "Legitimate security testing tools or authorized penetration tests"
            ],
        }

        # Serialize to YAML with safe dumping
        sigma_yaml = yaml.dump(
            sigma_doc,
            default_flow_style=False,
            allow_unicode=True,
            sort_keys=False,
            width=120,
        )

        return {
            "rule_id": rule.id,
            "rule_code": rule.code,
            "sigma_yaml": sigma_yaml,
            "export_notes": (
                f"Sigma rule generated for signature-based detection rule '{rule.code}' "
                f"({rule.name}). Detection uses EventType keyword matching for patterns: "
                f"{keywords}. MITRE ATT&CK technique: {rule.mitre_id} ({rule.mitre_name})."
            ),
            "disclaimer": (
                "Exported Sigma YAML reflects the keyword-matching logic of the "
                "CyberShield AI detection rule. Field names and logsource mappings may "
                "require adaptation for specific SIEM platforms. This export does not "
                "include velocity, threshold, or correlation conditions."
            ),
        }


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _safe_yaml_string(text: str) -> str:
    """
    Sanitize a string for safe inclusion in YAML output.
    Removes control characters and normalizes whitespace.
    """
    if not text:
        return ""
    # Replace common problematic characters
    cleaned = text.replace("\x00", "").replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    # Collapse multiple spaces
    cleaned = " ".join(cleaned.split())
    return cleaned


def _sigma_level(severity: str) -> str:
    """Map CyberShield severity to Sigma level."""
    mapping = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
    }
    return mapping.get(severity.lower(), "medium")

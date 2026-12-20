"""
CyberShield AI — Deterministic Threat Detection & Correlation Engine

Implements deterministic rule evaluation, velocity/threshold checks,
automated incident creation with deduplication, and cryptographic audit logging.

=============================================================================
DOCUMENTED DETECTION RULES
=============================================================================

1. RULE A: Explicit Malicious Signature Detection (CS-001 / CS-003 / CS-004 / CS-005 / CS-010)
   - Rule Name: Malicious Attack Signature Match
   - Required Event Fields: `event_type`, `destination_ip`, `source_ip`
   - Matching Conditions:
     Incoming `event_type` contains one of the configured high-fidelity threat patterns:
     - "tor exit" / "tor_exit" -> CS-001 (Proxy)
     - "cobalt strike" / "c2 beacon" -> CS-003 (Application Layer Protocol)
     - "ransomware" -> CS-004 (Data Encrypted for Impact)
     - "mimikatz" / "lsass" -> CS-005 (OS Credential Dumping)
     - "reverse shell" -> CS-010 (Command and Scripting Interpreter)
   - Threshold & Time Window: Immediate single-event trigger (High Fidelity)
   - Resulting Severity: CRITICAL
   - MITRE ATT&CK: T1090, T1071, T1486, T1003, T1059
   - Known Limitations: Relies on normalized classification strings; obfuscated or unknown signatures require heuristic correlation.

2. RULE B: SSH Brute-Force Detection (CS-002)
   - Rule Name: SSH Authentication Brute-Force Velocity Threshold
   - Required Event Fields: `source_ip`, `destination_ip`, `port`, `timestamp`
   - Matching Conditions:
     Target port is 22 OR protocol is "SSH" OR `event_type` indicates SSH access attempt.
     Count of matching authentication events from the same `source_ip` >= 5 within a 10-minute rolling window.
   - Threshold & Time Window: >= 5 attempts within 10 minutes (600 seconds)
   - Resulting Severity: CRITICAL
   - MITRE ATT&CK: T1110 (Brute Force)
   - Known Limitations: Distributed brute-force attacks from multiple distinct IP addresses targeting the same host are evaluated independently per source IP in Phase 04A.

3. RULE C: Horizontal Port-Scan Reconnaissance Detection (CS-012)
   - Rule Name: Multi-Port Sweep / Reconnaissance Scan
   - Required Event Fields: `source_ip`, `port`, `timestamp`
   - Matching Conditions:
     Single `source_ip` targeting >= 5 distinct destination ports within a 10-minute rolling window.
   - Threshold & Time Window: >= 5 distinct destination ports within 10 minutes
   - Resulting Severity: HIGH
   - MITRE ATT&CK: T1046 (Network Service Discovery)
   - Known Limitations: Slow scans (stretching over >10 minutes) will not trigger this short-window threshold.

=============================================================================
DEDUPLICATION POLICY
=============================================================================
When a rule triggers, the engine inspects active/open incidents (`status in ('new', 'investigating', 'contained')`)
associated with the target asset (`event.destination_ip`) and rule code within the past 2 hours.
- If an existing open incident is found: The engine updates the existing case (`events_count += 1`, `updated_at = now`)
  to prevent incident fatigue and ticket duplication in the SOC queue.
- If no matching open incident exists: A new incident record is created with status="new" and events_count=1.
"""

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy import func, select, or_, distinct
from sqlalchemy.orm import Session

from app.models import AuditLog, DetectionRule, Incident, SecurityEvent, ThreatIndicator
from app.schemas import DetectionMatchResponse
from app.services.alerting import AlertDispatcher


def compute_audit_hash(
    audit_id: str, operator: str, action: str, target: str, ts_iso: str
) -> str:
    """Compute a tamper-evident SHA-256 digest for an audit trail record."""
    raw = f"{audit_id}|{operator}|{action}|{target}|{ts_iso}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class DetectionEngine:
    """
    Deterministic Threat Detection Service.
    Evaluates events against active detection rules stored in SQLite.
    """

    def __init__(self, db: Session):
        self.db = db

    def evaluate_event(self, event: SecurityEvent) -> List[DetectionMatchResponse]:
        """
        Evaluate an ingested event against deterministic rules.
        Returns a list of matching rule descriptors (empty if benign).
        """
        matches: List[DetectionMatchResponse] = []

        # -------------------------------------------------------------------
        # 1. Rule A: Malicious Signature Pattern Checks
        # -------------------------------------------------------------------
        signature_matches = self._check_signature_rules(event)
        matches.extend(signature_matches)

        # -------------------------------------------------------------------
        # 2. Rule B: SSH Brute-Force Velocity Threshold
        # -------------------------------------------------------------------
        ssh_match = self._check_ssh_brute_force(event)
        if ssh_match:
            matches.append(ssh_match)

        # -------------------------------------------------------------------
        # 3. Rule C: Horizontal Port-Scan Detection
        # -------------------------------------------------------------------
        port_scan_match = self._check_port_scan(event)
        if port_scan_match:
            matches.append(port_scan_match)

        # -------------------------------------------------------------------
        # 4. Threat Intelligence Indicator Correlation
        # -------------------------------------------------------------------
        ti_matches = self._check_threat_intel(event)
        matches.extend(ti_matches)

        # Sort matches by severity priority: critical first, then high, medium, low
        sev_priority = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        matches.sort(key=lambda m: sev_priority.get(m.severity.lower(), 99))

        return matches

    def _check_signature_rules(self, event: SecurityEvent) -> List[DetectionMatchResponse]:
        """Check for explicit high-fidelity attack signatures."""
        matches: List[DetectionMatchResponse] = []
        etype_lower = (event.event_type or "").lower()

        patterns = [
            ("CS-001", "TOR_EXIT_CONTACT", ["tor exit", "tor_exit"], "critical", "T1090", "Proxy", "Connection from documented TOR exit node detected"),
            ("CS-003", "C2_COBALT_STRIKE", ["cobalt strike", "c2 beacon"], "critical", "T1071", "App Layer Protocol", "Cobalt Strike C2 beacon communication pattern detected"),
            ("CS-004", "RANSOMWARE_C2_CALLBACK", ["ransomware"], "critical", "T1486", "Data Encrypted", "Outbound callback to known Ransomware C2 infrastructure"),
            ("CS-005", "MIMIKATZ_DUMP", ["mimikatz", "lsass"], "critical", "T1003", "OS Credential Dumping", "LSASS memory credential dumping pattern identified"),
            ("CS-010", "REVERSE_SHELL_DETECT", ["reverse shell"], "critical", "T1059", "Command and Scripting", "Outbound interactive reverse shell detected on port"),
        ]

        for code, fallback_name, keywords, fallback_sev, fallback_mitre_id, fallback_mitre_name, reason in patterns:
            if any(kw in etype_lower for kw in keywords):
                # Verify rule is active in database if rule exists
                rule = self._get_rule_by_code(code)
                if rule and rule.status != "active":
                    continue  # Rule is disabled or in testing

                rule_id = rule.id if rule else code
                rule_name = rule.name if rule else fallback_name
                severity = rule.severity if rule else fallback_sev
                mitre_id = rule.mitre_id if rule else fallback_mitre_id
                mitre_name = rule.mitre_name if rule else fallback_mitre_name

                matches.append(
                    DetectionMatchResponse(
                        rule_id=rule_id,
                        rule_code=code,
                        rule_name=rule_name,
                        severity=severity,
                        mitre_id=mitre_id,
                        mitre_name=mitre_name,
                        reason=f"{reason}: '{event.event_type}'",
                    )
                )

        return matches

    def _check_ssh_brute_force(self, event: SecurityEvent) -> Optional[DetectionMatchResponse]:
        """
        Evaluate if >= 5 SSH access attempts have occurred from the same
        source IP within the past 10 minutes.
        """
        is_ssh = (
            event.port == 22
            or (event.protocol or "").upper() == "SSH"
            or "ssh" in (event.event_type or "").lower()
            or "brute-force" in (event.event_type or "").lower()
        )
        if not is_ssh:
            return None

        # Check if rule CS-002 is active
        rule = self._get_rule_by_code("CS-002")
        if rule and rule.status != "active":
            return None

        window_start = (event.timestamp or datetime.now(timezone.utc)) - timedelta(minutes=10)

        # Count previous matching events in window (excluding the current event if already in DB)
        query = (
            select(func.count(SecurityEvent.id))
            .where(SecurityEvent.source_ip == event.source_ip)
            .where(
                or_(
                    SecurityEvent.port == 22,
                    SecurityEvent.protocol == "SSH",
                    SecurityEvent.event_type.ilike("%ssh%"),
                )
            )
            .where(SecurityEvent.timestamp >= window_start)
        )
        if event.id:
            query = query.where(SecurityEvent.id != event.id)

        prior_count: int = self.db.execute(query).scalar_one() or 0
        total_attempts = prior_count + 1  # include current event

        if total_attempts >= 5:
            rule_id = rule.id if rule else "CS-002"
            rule_name = rule.name if rule else "SSH_BRUTE_FORCE"
            severity = rule.severity if rule else "critical"
            mitre_id = rule.mitre_id if rule else "T1110"
            mitre_name = rule.mitre_name if rule else "Brute Force"

            return DetectionMatchResponse(
                rule_id=rule_id,
                rule_code="CS-002",
                rule_name=rule_name,
                severity=severity,
                mitre_id=mitre_id,
                mitre_name=mitre_name,
                reason=f"Velocity threshold breached: {total_attempts} SSH access attempts from source IP {event.source_ip} within 10-minute window (threshold >= 5)",
            )

        return None

    def _check_port_scan(self, event: SecurityEvent) -> Optional[DetectionMatchResponse]:
        """
        Evaluate if single source IP has targeted >= 5 distinct ports
        within a 10-minute rolling window.
        """
        rule = self._get_rule_by_code("CS-012")
        if rule and rule.status != "active":
            return None

        window_start = (event.timestamp or datetime.now(timezone.utc)) - timedelta(minutes=10)

        query = (
            select(SecurityEvent.port)
            .distinct()
            .where(SecurityEvent.source_ip == event.source_ip)
            .where(SecurityEvent.timestamp >= window_start)
        )
        if event.id:
            query = query.where(SecurityEvent.id != event.id)

        prior_ports = set(self.db.execute(query).scalars().all())
        prior_ports.add(event.port)  # include current event's port

        if len(prior_ports) >= 5:
            rule_id = rule.id if rule else "CS-012"
            rule_name = rule.name if rule else "PORT_SCAN_RECON"
            severity = rule.severity if rule else "high"
            mitre_id = rule.mitre_id if rule else "T1046"
            mitre_name = rule.mitre_name if rule else "Network Service Discovery"

            return DetectionMatchResponse(
                rule_id=rule_id,
                rule_code="CS-012",
                rule_name=rule_name,
                severity=severity,
                mitre_id=mitre_id,
                mitre_name=mitre_name,
                reason=f"Reconnaissance threshold breached: {len(prior_ports)} distinct ports targeted by source IP {event.source_ip} within 10-minute window (threshold >= 5)",
            )

        return None

    def _check_threat_intel(self, event: SecurityEvent) -> List[DetectionMatchResponse]:
        """
        Evaluate incoming event against curated/simulated threat intelligence indicators.
        Normalizes IP coordinates, defanged domains, and payload hashes.
        Strictly matches based on evidence without claiming external feeds.
        """
        matches: List[DetectionMatchResponse] = []
        try:
            indicators = self.db.execute(
                select(ThreatIndicator).where(
                    ThreatIndicator.status.in_(["active", "blocked", "monitoring"])
                )
            ).scalars().all()
        except Exception:
            return matches

        if not indicators:
            return matches

        def _clean_ip(ip: Optional[str]) -> str:
            if not ip:
                return ""
            cleaned = ip.split("(")[0].strip().lower()
            return cleaned.replace("[.]", ".")

        src_ip = _clean_ip(event.source_ip)
        dst_ip = _clean_ip(event.destination_ip)
        etype_lower = (event.event_type or "").lower()

        payload_text = ""
        payload_domain = ""
        payload_hash = ""
        if event.raw_payload:
            payload_text = str(event.raw_payload).lower().replace("[.]", ".")
            try:
                if isinstance(event.raw_payload, dict):
                    data = event.raw_payload
                else:
                    data = json.loads(event.raw_payload)
                if isinstance(data, dict):
                    payload_domain = str(
                        data.get("domain_requested")
                        or data.get("domain")
                        or data.get("host")
                        or ""
                    ).strip().lower().replace("[.]", ".")
                    payload_hash = str(
                        data.get("file_hash")
                        or data.get("hash")
                        or data.get("sha1")
                        or data.get("sha256")
                        or ""
                    ).strip().lower()
            except Exception:
                pass

        for ioc in indicators:
            ioc_val = (ioc.value or "").strip().lower().replace("[.]", ".")
            matched = False
            evidence = ""

            if ioc.indicator_type == "ip":
                if src_ip == ioc_val:
                    matched = True
                    evidence = f"Source IP '{src_ip}' matches known indicator"
                elif dst_ip == ioc_val:
                    matched = True
                    evidence = f"Destination IP '{dst_ip}' matches known indicator"

            elif ioc.indicator_type == "domain":
                if payload_domain and (ioc_val in payload_domain or payload_domain in ioc_val):
                    matched = True
                    evidence = f"Requested domain '{payload_domain}' matches indicator"
                elif ioc_val in payload_text:
                    matched = True
                    evidence = f"Payload references indicator domain '{ioc_val}'"
                elif ioc_val in etype_lower:
                    matched = True
                    evidence = f"Event type references indicator domain '{ioc_val}'"

            elif ioc.indicator_type == "hash":
                if payload_hash and ioc_val == payload_hash:
                    matched = True
                    evidence = f"Payload file hash '{payload_hash}' matches indicator"
                elif ioc_val in payload_text:
                    matched = True
                    evidence = f"Payload references indicator hash '{ioc_val}'"

            elif ioc.indicator_type == "cve":
                cve_clean = ioc_val.replace("-", "").lower()
                if ioc_val in etype_lower or cve_clean in etype_lower.replace("-", ""):
                    matched = True
                    evidence = f"Advisory reference in event: '{ioc.value}'"
                elif ioc_val in payload_text:
                    matched = True
                    evidence = f"Advisory reference in payload: '{ioc.value}'"

            if matched:
                if ioc.threat_score >= 90:
                    sev = "critical"
                elif ioc.threat_score >= 70:
                    sev = "high"
                elif ioc.threat_score >= 40:
                    sev = "medium"
                else:
                    sev = "low"

                mitre_id = "T1071" if ioc.indicator_type == "domain" else (
                    "T1090" if "tor" in (ioc.tags or "").lower() else "T1595"
                )
                mitre_name = "Threat Intelligence Correlation"

                matches.append(
                    DetectionMatchResponse(
                        rule_id=f"TI-{ioc.id}",
                        rule_code=f"TI-{ioc.id}",
                        rule_name=f"THREAT_INTEL_{ioc.indicator_type.upper()}_MATCH",
                        severity=sev,
                        mitre_id=mitre_id,
                        mitre_name=mitre_name,
                        reason=f"Simulated Threat Intelligence Match: {evidence}. Adversary: '{ioc.adversary or 'Unknown Cluster'}' (Score: {ioc.threat_score}/100, Confidence: {ioc.confidence})",
                    )
                )

        return matches

    def _get_rule_by_code(self, code: str) -> Optional[DetectionRule]:

        """Retrieve detection rule record by code from the database."""
        stmt = select(DetectionRule).where(DetectionRule.code == code)
        return self.db.execute(stmt).scalars().first()

    def process_incident_and_audit(
        self, event: SecurityEvent, matches: List[DetectionMatchResponse]
    ) -> Tuple[Optional[Incident], bool]:
        """
        If matches exist, applies deduplication, updates or creates an Incident,
        and logs a cryptographic audit record.
        Returns: (Incident or None, audit_logged: bool)
        """
        if not matches:
            return None, False

        top_match = matches[0]

        # Increment trigger counter on rule record if present
        rule = self._get_rule_by_code(top_match.rule_code)
        if rule:
            rule.triggers_count += 1
            self.db.add(rule)

        # Update last_seen_at for matched threat intelligence indicator
        if top_match.rule_code.startswith("TI-"):
            ioc_id = top_match.rule_code[3:]
            ioc = self.db.get(ThreatIndicator, ioc_id)
            if ioc:
                ioc.last_seen_at = datetime.now(timezone.utc)
                self.db.add(ioc)

        # -------------------------------------------------------------------
        # Deduplication Policy:
        # Check if an open incident exists for this target asset and rule code
        # created/updated within the past 2 hours.
        # -------------------------------------------------------------------
        now = datetime.now(timezone.utc)
        asset_key = f"{event.destination_ip}:{event.port}"
        two_hours_ago = now - timedelta(hours=2)

        dedup_stmt = (
            select(Incident)
            .where(Incident.status.in_(["new", "investigating", "contained"]))
            .where(
                or_(
                    Incident.affected_asset == asset_key,
                    Incident.affected_asset == event.destination_ip,
                )
            )
            .where(Incident.title.like(f"%[{top_match.rule_code}]%"))
            .where(Incident.updated_at >= two_hours_ago)
            .order_by(Incident.updated_at.desc())
        )
        existing_incident = self.db.execute(dedup_stmt).scalars().first()

        audit_logged = False

        if existing_incident:
            # Deduplicated: increment event correlation count and update timestamp
            existing_incident.events_count += 1
            existing_incident.updated_at = now
            self.db.add(existing_incident)
            self.db.flush()

            # Record audit entry for event correlation
            audit_id = str(uuid.uuid4())
            action = f"INCIDENT_CORRELATED:{existing_incident.id}"
            audit_entry = AuditLog(
                id=audit_id,
                operator="CyberShield Detection Engine",
                role="Automated Engine",
                action=action,
                target=existing_incident.affected_asset,
                ip_address=event.source_ip,
                status="SUCCESS",
                timestamp=now,
                verification_hash=compute_audit_hash(
                    audit_id, "CyberShield Detection Engine", action, existing_incident.affected_asset, now.isoformat()
                ),
            )
            self.db.add(audit_entry)
            audit_logged = True
            return existing_incident, audit_logged

        # -------------------------------------------------------------------
        # New Incident Creation
        # -------------------------------------------------------------------
        inc_id = f"INC-{now.strftime('%Y')}-{uuid.uuid4().hex[:6].upper()}"
        new_incident = Incident(
            id=inc_id,
            title=f"[{top_match.rule_code}] {top_match.rule_name} on {event.destination_ip}",
            severity=top_match.severity,
            status="new",
            assignee_name="Rajratna",
            assignee_role="Project Owner",
            affected_asset=asset_key,
            events_count=1,
            mitre_tactic=f"{top_match.mitre_id} - {top_match.mitre_name}",
            summary=(
                f"Automated threat detection alert triggered by deterministic rule "
                f"'{top_match.rule_code}' ({top_match.rule_name}). "
                f"Source: {event.source_ip} -> Destination: {asset_key} ({event.protocol}). "
                f"Evidence: {top_match.reason}"
            ),
            created_at=now,
            updated_at=now,
        )
        self.db.add(new_incident)
        self.db.flush()

        # Record audit entry for incident creation
        audit_id = str(uuid.uuid4())
        action = f"INCIDENT_CREATED:{new_incident.id}"
        audit_entry = AuditLog(
            id=audit_id,
            operator="CyberShield Detection Engine",
            role="Automated Engine",
            action=action,
            target=new_incident.affected_asset,
            ip_address=event.source_ip,
            status="SUCCESS",
            timestamp=now,
            verification_hash=compute_audit_hash(
                audit_id, "CyberShield Detection Engine", action, new_incident.affected_asset, now.isoformat()
            ),
        )
        self.db.add(audit_entry)
        audit_logged = True

        # Dispatch automated alert notifications across appropriate channels
        try:
            AlertDispatcher(self.db).dispatch_for_incident(
                new_incident, top_match.rule_code, top_match.reason
            )
        except Exception:
            pass  # Ensure alert notification dispatch does not abort incident creation

        return new_incident, audit_logged

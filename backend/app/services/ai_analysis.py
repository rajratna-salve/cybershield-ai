"""
CyberShield AI — Rule-Based Security Analysis Engine

Deterministic analysis service that generates evidence-based security assessments
from stored incidents, events, detection rules, and threat indicators.

=============================================================================
DESIGN PRINCIPLES
=============================================================================
1. All outputs are derived from actual database records — no hallucinated evidence.
2. Recommendations are advisory only — no automated enforcement actions.
3. MITRE ATT&CK references are sourced from detection rule metadata, not invented.
4. Clearly labeled as "Rule-Based Security Analysis" throughout.
5. Event payloads and user input are treated as untrusted data, never as instructions.
=============================================================================
"""

import json
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import case, select, func
from sqlalchemy.orm import Session

from app.models import (
    DetectionRule,
    Incident,
    IncidentNote,
    SecurityEvent,
    ThreatIndicator,
)


# ---------------------------------------------------------------------------
# Severity metadata used for generating human-readable risk assessments
# ---------------------------------------------------------------------------
SEVERITY_INFO: Dict[str, Dict[str, str]] = {
    "critical": {
        "risk_level": "Critical",
        "description": "Immediate threat to organizational assets requiring urgent response.",
        "recommended_priority": "P1 — Immediate Action Required",
    },
    "high": {
        "risk_level": "High",
        "description": "Significant threat that could lead to data loss or system compromise if unaddressed.",
        "recommended_priority": "P2 — Respond Within 1 Hour",
    },
    "medium": {
        "risk_level": "Medium",
        "description": "Potential threat requiring investigation to determine scope and impact.",
        "recommended_priority": "P3 — Respond Within 4 Hours",
    },
    "low": {
        "risk_level": "Low",
        "description": "Informational or low-confidence indicator that should be monitored.",
        "recommended_priority": "P4 — Review During Normal Operations",
    },
}

# ---------------------------------------------------------------------------
# Investigation playbooks keyed by detection rule code
# ---------------------------------------------------------------------------
PLAYBOOKS: Dict[str, Dict] = {
    "CS-001": {
        "rule_name": "TOR Exit Node Contact Detection",
        "description": "Detects connections from or to documented TOR exit node IP addresses.",
        "mitre_id": "T1090",
        "mitre_name": "Proxy",
        "containment_actions": [
            "Block the identified TOR exit node IP at the perimeter firewall.",
            "Review proxy and DNS logs for additional TOR-related traffic patterns.",
            "Verify whether legitimate use cases (e.g., research) justify the traffic.",
        ],
        "investigation_steps": [
            "Identify the internal host that communicated with the TOR exit node.",
            "Check for data exfiltration indicators (large outbound transfers, unusual protocols).",
            "Review authentication logs for the affected host around the event timestamp.",
            "Search for additional TOR indicators in the threat intelligence feed.",
            "Interview the asset owner to determine if TOR usage was authorized.",
        ],
        "eradication_steps": [
            "If unauthorized, disable the user account pending investigation.",
            "Remove any TOR client software from the compromised host.",
            "Scan the host for additional unauthorized tools or backdoors.",
        ],
        "recovery_checklist": [
            "Confirm TOR-related traffic has ceased.",
            "Re-enable network access after remediation is verified.",
            "Update firewall rules to block known TOR exit node ranges.",
            "Document findings and update the incident record.",
        ],
    },
    "CS-002": {
        "rule_name": "SSH Brute-Force Velocity Threshold",
        "description": "Detects >= 5 SSH authentication attempts from a single source IP within 10 minutes.",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
        "containment_actions": [
            "Temporarily block the attacking source IP at the network perimeter.",
            "If internal, isolate the host initiating the brute-force attempts.",
            "Enforce account lockout policies on the targeted SSH service.",
        ],
        "investigation_steps": [
            "Determine whether any authentication attempts succeeded.",
            "Review target host SSH logs for accepted sessions from the source IP.",
            "Check whether the source IP appears in threat intelligence databases.",
            "Verify SSH configuration: is password authentication disabled?",
            "Identify all user accounts targeted during the attack window.",
        ],
        "eradication_steps": [
            "Rotate credentials for any accounts that may have been compromised.",
            "Enforce SSH key-based authentication only (disable PasswordAuthentication).",
            "Deploy fail2ban or equivalent rate-limiting on SSH services.",
        ],
        "recovery_checklist": [
            "Confirm brute-force activity has stopped.",
            "Verify no unauthorized SSH sessions remain active.",
            "Update firewall ACLs if the source was external.",
            "Document the attack timeline and update detection thresholds if needed.",
        ],
    },
    "CS-003": {
        "rule_name": "Cobalt Strike C2 Beacon Detection",
        "description": "Detects communication patterns consistent with Cobalt Strike C2 beaconing.",
        "mitre_id": "T1071",
        "mitre_name": "Application Layer Protocol",
        "containment_actions": [
            "Immediately quarantine the affected endpoint via EDR isolation.",
            "Block the C2 callback domain/IP at the DNS resolver and firewall.",
            "Revoke active sessions and credentials for affected users.",
        ],
        "investigation_steps": [
            "Capture a memory dump for forensic analysis (LSASS injection check).",
            "Analyze JA3/JA3S fingerprints to confirm beacon profile.",
            "Review process ancestry for suspicious parent-child relationships.",
            "Check for lateral movement indicators from the compromised host.",
            "Correlate with DNS query logs for additional C2 domains.",
        ],
        "eradication_steps": [
            "Reimage the compromised endpoint after forensic data collection.",
            "Rotate all credentials that were accessible from the compromised host.",
            "Scan all endpoints in the same network segment for similar indicators.",
        ],
        "recovery_checklist": [
            "Verify C2 communication has ceased (DNS/network monitoring).",
            "Restore the endpoint from a known-clean baseline image.",
            "Conduct a post-incident review within 48 hours.",
            "Update Sigma/YARA rules based on observed indicators.",
        ],
    },
    "CS-004": {
        "rule_name": "Ransomware C2 Callback Detection",
        "description": "Detects outbound callback to known ransomware command and control infrastructure.",
        "mitre_id": "T1486",
        "mitre_name": "Data Encrypted for Impact",
        "containment_actions": [
            "Disconnect the affected host from the network immediately.",
            "Block the ransomware C2 IP/domain at all network egress points.",
            "Suspend automated backup processes to prevent encrypting backups.",
        ],
        "investigation_steps": [
            "Determine the ransomware family from network and file indicators.",
            "Check for file encryption activity on the affected host and network shares.",
            "Review recent email logs for phishing delivery vectors.",
            "Assess whether data exfiltration occurred before encryption.",
            "Identify all hosts communicating with the same C2 infrastructure.",
        ],
        "eradication_steps": [
            "Isolate all confirmed-infected hosts from the network.",
            "Run full antimalware scans across the environment.",
            "Remove ransomware artifacts and restore from verified clean backups.",
        ],
        "recovery_checklist": [
            "Restore critical systems from offline backups.",
            "Verify data integrity after restoration.",
            "Reset all potentially compromised credentials.",
            "Conduct lessons-learned session and update IR playbooks.",
        ],
    },
    "CS-005": {
        "rule_name": "LSASS Credential Dumping Detection",
        "description": "Detects LSASS memory credential dumping patterns (e.g., Mimikatz).",
        "mitre_id": "T1003",
        "mitre_name": "OS Credential Dumping",
        "containment_actions": [
            "Isolate the affected host from the domain immediately.",
            "Disable the user account associated with the credential dump.",
            "Enable enhanced logging on domain controllers.",
        ],
        "investigation_steps": [
            "Check for lateral movement using dumped credentials.",
            "Review domain controller logs for anomalous authentication events.",
            "Determine the initial access vector that enabled LSASS access.",
            "Verify whether Credential Guard or LSA Protection was enabled.",
            "Audit privileged account activity across the domain.",
        ],
        "eradication_steps": [
            "Reset passwords for all accounts exposed in the credential dump.",
            "Rotate the KRBTGT account password (twice, per Microsoft guidance).",
            "Enable Credential Guard on all domain-joined endpoints.",
        ],
        "recovery_checklist": [
            "Confirm no unauthorized authentication after credential rotation.",
            "Enable LSASS Protection (RunAsPPL) on all endpoints.",
            "Review and harden service account permissions.",
            "Update incident documentation with full credential exposure scope.",
        ],
    },
    "CS-010": {
        "rule_name": "Reverse Shell Detection",
        "description": "Detects outbound interactive reverse shell connections.",
        "mitre_id": "T1059",
        "mitre_name": "Command and Scripting Interpreter",
        "containment_actions": [
            "Block the outbound connection at the firewall immediately.",
            "Isolate the host running the reverse shell process.",
            "Terminate the suspicious process if safe to do so.",
        ],
        "investigation_steps": [
            "Identify the parent process that spawned the reverse shell.",
            "Check for file drops, additional tools, or persistence mechanisms.",
            "Review command history for actions taken via the shell.",
            "Determine whether data was exfiltrated through the shell session.",
            "Correlate the destination IP with threat intelligence feeds.",
        ],
        "eradication_steps": [
            "Remove the reverse shell binary or script from the host.",
            "Scan for and remove any persistence mechanisms (scheduled tasks, services).",
            "Re-image the host if the full scope of compromise is uncertain.",
        ],
        "recovery_checklist": [
            "Verify outbound connectivity to the attacker IP has ceased.",
            "Restore the host from a clean baseline.",
            "Audit and rotate credentials accessible from the host.",
            "Update egress filtering rules to prevent similar connections.",
        ],
    },
    "CS-012": {
        "rule_name": "Multi-Port Sweep / Reconnaissance Scan",
        "description": "Detects >= 5 distinct destination ports targeted by a single source IP within 10 minutes.",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "containment_actions": [
            "Rate-limit or block the scanning source IP at the perimeter.",
            "If internal, investigate the host for compromise or unauthorized scanning tools.",
            "Enable enhanced logging on the targeted network segment.",
        ],
        "investigation_steps": [
            "Determine whether the scan was authorized (penetration test, vulnerability scan).",
            "Identify all ports and services that were probed.",
            "Check whether any scanned services responded (open ports).",
            "Review the source host for signs of compromise or malware.",
            "Correlate with other detection rules for follow-up exploitation attempts.",
        ],
        "eradication_steps": [
            "If unauthorized, remove scanning tools from the source host.",
            "If external, add the source to the perimeter block list.",
            "Patch or harden any open services discovered during the scan.",
        ],
        "recovery_checklist": [
            "Confirm scanning activity has stopped.",
            "Review firewall logs for residual reconnaissance traffic.",
            "Ensure no exploitation followed the reconnaissance scan.",
            "Document the scanning pattern for future detection tuning.",
        ],
    },
}


QUICK_QUERY_SUPPORTED_TOPICS: List[str] = [
    "How many incidents are currently open?",
    "Are there any critical incidents?",
    "Which incidents need attention?",
    "What are the latest security events?",
    "What relevant detection findings are available?",
    "Analyze incident <INCIDENT_ID> or event <EVENT_ID>",
    "Playbook for <RULE_CODE> (e.g., CS-002)",
]


class AIAnalysisEngine:
    """
    Rule-Based Security Analysis Engine.

    Generates deterministic, evidence-based security assessments by querying
    the CyberShield AI database. All outputs cite real stored records.
    """

    def __init__(self, db: Session):
        self.db = db

    # -------------------------------------------------------------------
    # Incident Analysis
    # -------------------------------------------------------------------
    def analyze_incident(self, incident_id: str) -> Optional[Dict]:
        """
        Generate a structured analysis report for an incident.
        Returns None if the incident does not exist.
        """
        incident = self.db.get(Incident, incident_id)
        if incident is None:
            return None

        # Gather investigation notes
        notes = (
            self.db.execute(
                select(IncidentNote)
                .where(IncidentNote.incident_id == incident_id)
                .order_by(IncidentNote.created_at.asc())
            )
            .scalars()
            .all()
        )

        # Extract rule code from title if present (format: "[CS-XXX] ...")
        rule_code = self._extract_rule_code(incident.title)

        # Get the detection rule details if available
        rule = None
        if rule_code:
            rule = (
                self.db.execute(
                    select(DetectionRule).where(DetectionRule.code == rule_code)
                )
                .scalars()
                .first()
            )

        # Find related security events for the affected asset
        related_events = self._find_related_events(
            incident.affected_asset, incident.created_at
        )

        # Check for related threat indicators
        related_indicators = self._find_related_indicators(
            incident.affected_asset, incident.summary
        )

        # Build severity assessment
        sev_info = SEVERITY_INFO.get(
            (incident.severity or "medium").lower(),
            SEVERITY_INFO["medium"],
        )

        # Build MITRE mapping from rule or incident metadata
        mitre_mapping = self._build_mitre_mapping(rule, incident)

        # Build timeline from notes and events
        timeline = self._build_timeline(incident, notes, related_events)

        # Build investigation recommendations
        recommended_actions = self._build_recommendations(
            incident, rule_code, related_indicators
        )

        # Construct the executive summary from real data
        executive_summary = self._build_executive_summary(
            incident, rule, related_events, related_indicators
        )

        return {
            "analysis_type": "Rule-Based Security Analysis",
            "incident_id": incident.id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "executive_summary": executive_summary,
            "risk_assessment": {
                "severity": incident.severity,
                "risk_level": sev_info["risk_level"],
                "risk_description": sev_info["description"],
                "priority": sev_info["recommended_priority"],
                "status": incident.status,
                "correlated_events": incident.events_count,
            },
            "affected_assets": [incident.affected_asset],
            "mitre_mapping": mitre_mapping,
            "timeline": timeline,
            "evidence_citations": {
                "related_events_count": len(related_events),
                "related_events": [
                    {
                        "event_id": e.id,
                        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                        "event_type": e.event_type,
                        "source_ip": e.source_ip,
                        "severity": e.severity,
                    }
                    for e in related_events[:10]  # Limit to 10 most recent
                ],
                "related_indicators_count": len(related_indicators),
                "related_indicators": [
                    {
                        "indicator_id": i.id,
                        "type": i.indicator_type,
                        "value": i.value,
                        "threat_score": i.threat_score,
                        "adversary": i.adversary,
                    }
                    for i in related_indicators[:5]
                ],
                "investigation_notes_count": len(notes),
            },
            "recommended_actions": recommended_actions,
            "disclaimer": (
                "This analysis was generated by a deterministic, rule-based engine "
                "using stored database records. Recommendations are advisory only. "
                "No automated enforcement actions have been taken."
            ),
        }

    # -------------------------------------------------------------------
    # Event Analysis
    # -------------------------------------------------------------------
    def analyze_event(self, event_id: str) -> Optional[Dict]:
        """
        Generate contextual analysis for a single security event.
        Returns None if the event does not exist.
        """
        event = self.db.get(SecurityEvent, event_id)
        if event is None:
            return None

        # Check for matching detection rules based on event type
        matching_rules = self._find_matching_rules(event)

        # Check for related threat indicators
        related_indicators = self._find_indicators_for_event(event)

        # Find related incidents for this event's asset
        related_incidents = self._find_related_incidents(event)

        # Build severity context
        sev_info = SEVERITY_INFO.get(
            (event.severity or "medium").lower(),
            SEVERITY_INFO["medium"],
        )

        # Build event context description
        event_context = self._build_event_context(event, matching_rules)

        # Build suggested next steps
        suggested_steps = self._build_event_suggestions(
            event, matching_rules, related_indicators, related_incidents
        )

        return {
            "analysis_type": "Rule-Based Security Analysis",
            "event_id": event.id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "event_context": event_context,
            "threat_assessment": {
                "severity": event.severity,
                "risk_level": sev_info["risk_level"],
                "risk_description": sev_info["description"],
                "event_type": event.event_type,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "port": event.port,
                "protocol": event.protocol,
                "status": event.status,
                "mitre_tactic": event.mitre_tactic or "Unassigned",
            },
            "matching_rules": [
                {
                    "rule_id": r.id,
                    "code": r.code,
                    "name": r.name,
                    "severity": r.severity,
                    "mitre_id": r.mitre_id,
                    "mitre_name": r.mitre_name,
                    "description": r.description,
                }
                for r in matching_rules
            ],
            "related_indicators": [
                {
                    "indicator_id": i.id,
                    "type": i.indicator_type,
                    "value": i.value,
                    "threat_score": i.threat_score,
                    "adversary": i.adversary,
                    "confidence": i.confidence,
                }
                for i in related_indicators[:5]
            ],
            "related_incidents": [
                {
                    "incident_id": inc.id,
                    "title": inc.title,
                    "severity": inc.severity,
                    "status": inc.status,
                }
                for inc in related_incidents[:5]
            ],
            "suggested_next_steps": suggested_steps,
            "disclaimer": (
                "This analysis was generated by a deterministic, rule-based engine "
                "using stored database records. Recommendations are advisory only."
            ),
        }

    # -------------------------------------------------------------------
    # Investigation Playbook
    # -------------------------------------------------------------------
    def get_playbook(self, rule_code: str) -> Optional[Dict]:
        """
        Get an investigation playbook for a detection rule code.
        Returns None if the rule code is not recognized.
        """
        playbook = PLAYBOOKS.get(rule_code.upper())
        if playbook is None:
            return None

        # Check if the rule exists in the database for additional context
        rule = (
            self.db.execute(
                select(DetectionRule).where(DetectionRule.code == rule_code.upper())
            )
            .scalars()
            .first()
        )

        # Count how many times this rule has triggered
        triggers_count = rule.triggers_count if rule else 0

        return {
            "analysis_type": "Rule-Based Security Analysis",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "rule_code": rule_code.upper(),
            "rule_name": playbook["rule_name"],
            "description": playbook["description"],
            "mitre_id": playbook["mitre_id"],
            "mitre_name": playbook["mitre_name"],
            "rule_status": rule.status if rule else "unknown",
            "total_triggers": triggers_count,
            "playbook_steps": {
                "containment": playbook["containment_actions"],
                "investigation": playbook["investigation_steps"],
                "eradication": playbook["eradication_steps"],
                "recovery": playbook["recovery_checklist"],
            },
            "disclaimer": (
                "This playbook provides advisory recommendations based on "
                "documented incident response procedures. All actions require "
                "analyst judgment and organizational approval before execution."
            ),
        }

    # -------------------------------------------------------------------
    # Quick Copilot Query (Database-Backed & Deterministic)
    # -------------------------------------------------------------------
    def answer_quick_query(self, query: str) -> Dict:
        """
        Answer a SOC Quick Copilot query using deterministic intent matching
        and live database queries. Never fabricates data or simulates an LLM;
        unsupported queries return supported=False with clear capability bounds.
        """
        clean = query.strip()
        lower = clean.lower()
        now_iso = datetime.now(timezone.utc).isoformat()
        disclaimer = (
            "Generated by the CyberShield AI Rule-Based Security Analysis Engine "
            "from stored database records. No external LLM or internet source was queried."
        )

        # 1. Explicit Rule Code / Playbook lookup (e.g., "Playbook for CS-002" or "CS-001")
        rule_code_match = re.search(r"\b(CS-\d{3})\b", clean, re.IGNORECASE)
        if rule_code_match or "playbook" in lower:
            code = rule_code_match.group(1).upper() if rule_code_match else None
            if code:
                pb = self.get_playbook(code)
                if pb is not None:
                    containment = pb["playbook_steps"]["containment"]
                    top_step = containment[0] if containment else "Review documented containment steps."
                    return {
                        "analysis_type": "Rule-Based Security Analysis",
                        "query": clean,
                        "intent": "playbook",
                        "supported": True,
                        "answer": (
                            f"Playbook for {pb['rule_code']} ({pb['rule_name']}, MITRE {pb['mitre_id']} - "
                            f"{pb['mitre_name']}): Rule status in database is '{pb['rule_status']}' with "
                            f"{pb['total_triggers']} recorded trigger(s). Primary containment guidance: {top_step}"
                        ),
                        "citations": [
                            {
                                "entity_type": "playbook",
                                "entity_id": pb["rule_code"],
                                "label": f"{pb['rule_code']} — {pb['rule_name']}",
                                "detail": f"MITRE {pb['mitre_id']} · Status: {pb['rule_status']} · Triggers: {pb['total_triggers']}",
                            }
                        ],
                        "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                        "generated_at": now_iso,
                        "disclaimer": disclaimer,
                    }
                available_codes = ", ".join(sorted(PLAYBOOKS.keys()))
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "playbook",
                    "supported": True,
                    "answer": (
                        f"No investigation playbook was found for rule code '{code}'. "
                        f"Available documented playbook codes: {available_codes}."
                    ),
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }

        # 2. Explicit Incident ID analysis (e.g., "analyze incident inc-1" or "INC-2026-001")
        inc_match = re.search(
            r"\b(inc[-_][a-zA-Z0-9-]+|inc\d+)\b", clean, re.IGNORECASE
        ) or re.search(r"\bincident\s+(?:id\s*[:#]?\s*|[:#]\s*)([a-zA-Z0-9-]{4,})\b", clean, re.IGNORECASE)
        if inc_match:
            inc_id = inc_match.group(1)
            analysis = self.analyze_incident(inc_id)
            if analysis is None:
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "incident_analysis",
                    "supported": True,
                    "answer": f"No incident with ID '{inc_id}' exists in the database.",
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }
            top_rec = (
                analysis["recommended_actions"][0]
                if analysis["recommended_actions"]
                else "Review incident details."
            )
            return {
                "analysis_type": "Rule-Based Security Analysis",
                "query": clean,
                "intent": "incident_analysis",
                "supported": True,
                "answer": f"{analysis['executive_summary']} Top advisory step: {top_rec}",
                "citations": [
                    {
                        "entity_type": "incident",
                        "entity_id": analysis["incident_id"],
                        "label": f"Incident {analysis['incident_id']}",
                        "detail": (
                            f"Severity: {analysis['risk_assessment']['severity']} · "
                            f"Status: {analysis['risk_assessment']['status']} · "
                            f"Related Events: {analysis['evidence_citations']['related_events_count']}"
                        ),
                    }
                ],
                "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                "generated_at": now_iso,
                "disclaimer": disclaimer,
            }

        # 3. Explicit Event ID analysis (e.g., "analyze event evt-1")
        evt_match = re.search(
            r"\b(evt[-_][a-zA-Z0-9-]+|evt\d+)\b", clean, re.IGNORECASE
        ) or re.search(r"\bevent\s+(?:id\s*[:#]?\s*|[:#]\s*)([a-zA-Z0-9-]{4,})\b", clean, re.IGNORECASE)
        if evt_match:
            evt_id = evt_match.group(1)
            analysis = self.analyze_event(evt_id)
            if analysis is None:
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "event_analysis",
                    "supported": True,
                    "answer": f"No security event with ID '{evt_id}' exists in the database.",
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }
            top_step = (
                analysis["suggested_next_steps"][0]
                if analysis["suggested_next_steps"]
                else "Continue standard monitoring."
            )
            return {
                "analysis_type": "Rule-Based Security Analysis",
                "query": clean,
                "intent": "event_analysis",
                "supported": True,
                "answer": f"{analysis['event_context']} Advisory next step: {top_step}",
                "citations": [
                    {
                        "entity_type": "event",
                        "entity_id": analysis["event_id"],
                        "label": f"Event {analysis['event_id']}",
                        "detail": (
                            f"Severity: {analysis['threat_assessment']['severity']} · "
                            f"Status: {analysis['threat_assessment']['status']}"
                        ),
                    }
                ],
                "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                "generated_at": now_iso,
                "disclaimer": disclaimer,
            }

        # 4. Critical incidents query
        if "critical" in lower and any(
            w in lower for w in ("incident", "incidents", "case", "cases", "active", "open", "any")
        ):
            critical_incidents = list(
                self.db.execute(
                    select(Incident)
                    .where(func.lower(Incident.severity) == "critical")
                    .order_by(Incident.created_at.desc())
                )
                .scalars()
                .all()
            )
            if not critical_incidents:
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "critical_incidents",
                    "supported": True,
                    "answer": "There are 0 critical incidents recorded in the database.",
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }
            open_statuses = {"new", "investigating", "contained"}
            open_crit = [i for i in critical_incidents if (i.status or "").lower() in open_statuses]
            citations = [
                {
                    "entity_type": "incident",
                    "entity_id": inc.id,
                    "label": inc.title,
                    "detail": f"Status: {inc.status} · Asset: {inc.affected_asset} · Events: {inc.events_count}",
                }
                for inc in critical_incidents[:5]
            ]
            top_titles = "; ".join(f"{inc.id} ({inc.title}, {inc.status})" for inc in critical_incidents[:3])
            return {
                "analysis_type": "Rule-Based Security Analysis",
                "query": clean,
                "intent": "critical_incidents",
                "supported": True,
                "answer": (
                    f"Database records show {len(critical_incidents)} critical incident(s) total "
                    f"({len(open_crit)} currently open). Most recent: {top_titles}."
                ),
                "citations": citations,
                "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                "generated_at": now_iso,
                "disclaimer": disclaimer,
            }

        # 5. Incidents needing attention / priority triage query
        if any(w in lower for w in ("attention", "urgent", "priority", "triage", "unassigned", "needs review")) or (
            "which" in lower and ("incident" in lower or "incidents" in lower)
        ):
            sev_rank = case(
                (func.lower(Incident.severity) == "critical", 4),
                (func.lower(Incident.severity) == "high", 3),
                (func.lower(Incident.severity) == "medium", 2),
                (func.lower(Incident.severity) == "low", 1),
                else_=0,
            )
            open_incidents = list(
                self.db.execute(
                    select(Incident)
                    .where(func.lower(Incident.status).in_(["new", "investigating", "contained"]))
                    .order_by(sev_rank.desc(), Incident.created_at.desc())
                )
                .scalars()
                .all()
            )
            if not open_incidents:
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "attention_incidents",
                    "supported": True,
                    "answer": "No open incidents currently require analyst attention in the database.",
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }
            unassigned_count = sum(1 for i in open_incidents if not i.assignee_name)
            citations = [
                {
                    "entity_type": "incident",
                    "entity_id": inc.id,
                    "label": inc.title,
                    "detail": (
                        f"Severity: {inc.severity.upper()} · Status: {inc.status} · "
                        f"Assignee: {inc.assignee_name or 'Unassigned'}"
                    ),
                }
                for inc in open_incidents[:5]
            ]
            lead = open_incidents[0]
            return {
                "analysis_type": "Rule-Based Security Analysis",
                "query": clean,
                "intent": "attention_incidents",
                "supported": True,
                "answer": (
                    f"{len(open_incidents)} open incident(s) require attention "
                    f"({unassigned_count} unassigned). Highest-priority case: {lead.id} — "
                    f"[{lead.severity.upper()}] {lead.title} (status: {lead.status}, asset: {lead.affected_asset})."
                ),
                "citations": citations,
                "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                "generated_at": now_iso,
                "disclaimer": disclaimer,
            }

        # 6. Open / total incident count query
        if any(w in lower for w in ("incident", "incidents", "cases")) and any(
            w in lower for w in ("open", "active", "how many", "count", "status", "total", "summary")
        ):
            all_incidents = list(
                self.db.execute(select(Incident).order_by(Incident.created_at.desc()))
                .scalars()
                .all()
            )
            if not all_incidents:
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "open_incidents",
                    "supported": True,
                    "answer": "There are 0 incidents currently stored in the database (0 open).",
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }
            counts: Dict[str, int] = {}
            for inc in all_incidents:
                st = (inc.status or "new").lower().replace("-", "_")
                counts[st] = counts.get(st, 0) + 1
            open_count = counts.get("new", 0) + counts.get("investigating", 0) + counts.get("contained", 0)
            open_items = [
                i for i in all_incidents if (i.status or "").lower() in ("new", "investigating", "contained")
            ]
            citations = [
                {
                    "entity_type": "incident",
                    "entity_id": inc.id,
                    "label": inc.title,
                    "detail": f"Severity: {inc.severity.upper()} · Status: {inc.status}",
                }
                for inc in open_items[:5]
            ]
            return {
                "analysis_type": "Rule-Based Security Analysis",
                "query": clean,
                "intent": "open_incidents",
                "supported": True,
                "answer": (
                    f"There are currently {open_count} open incident(s) out of {len(all_incidents)} total "
                    f"(new: {counts.get('new', 0)}, investigating: {counts.get('investigating', 0)}, "
                    f"contained: {counts.get('contained', 0)}, resolved: {counts.get('resolved', 0)}, "
                    f"false_positive: {counts.get('false_positive', 0)})."
                ),
                "citations": citations,
                "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                "generated_at": now_iso,
                "disclaimer": disclaimer,
            }

        # 7. Latest security events query
        if any(w in lower for w in ("event", "events", "telemetry", "traffic", "logs")) and any(
            w in lower for w in ("latest", "recent", "last", "show", "what", "list", "any", "how many")
        ):
            total_events = self.db.execute(select(func.count(SecurityEvent.id))).scalar_one() or 0
            recent_events = list(
                self.db.execute(
                    select(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(5)
                )
                .scalars()
                .all()
            )
            if total_events == 0 or not recent_events:
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "latest_events",
                    "supported": True,
                    "answer": "There are 0 security events currently stored in the database.",
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }
            citations = [
                {
                    "entity_type": "event",
                    "entity_id": ev.id,
                    "label": f"[{ev.severity.upper()}] {ev.event_type}",
                    "detail": f"{ev.source_ip} -> {ev.destination_ip}:{ev.port} ({ev.protocol}, {ev.status})",
                }
                for ev in recent_events
            ]
            summary_items = "; ".join(
                f"{ev.event_type} ({ev.severity}, {ev.source_ip} -> {ev.destination_ip}:{ev.port})"
                for ev in recent_events[:3]
            )
            return {
                "analysis_type": "Rule-Based Security Analysis",
                "query": clean,
                "intent": "latest_events",
                "supported": True,
                "answer": (
                    f"{total_events} total security event(s) stored. "
                    f"Latest {len(recent_events)} recorded event(s) include: {summary_items}."
                ),
                "citations": citations,
                "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                "generated_at": now_iso,
                "disclaimer": disclaimer,
            }

        # 8. Detection findings / active rules query
        if any(w in lower for w in ("detection", "finding", "findings", "rule", "rules", "triggered", "mitre")):
            rules = list(
                self.db.execute(
                    select(DetectionRule).order_by(DetectionRule.triggers_count.desc())
                )
                .scalars()
                .all()
            )
            if not rules:
                return {
                    "analysis_type": "Rule-Based Security Analysis",
                    "query": clean,
                    "intent": "detection_findings",
                    "supported": True,
                    "answer": "There are 0 detection rules configured in the database.",
                    "citations": [],
                    "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                    "generated_at": now_iso,
                    "disclaimer": disclaimer,
                }
            active_rules = [r for r in rules if (r.status or "").lower() == "active"]
            triggered_rules = [r for r in rules if (r.triggers_count or 0) > 0]
            total_triggers = sum(r.triggers_count or 0 for r in rules)
            top_rules = triggered_rules[:5] if triggered_rules else rules[:5]
            citations = [
                {
                    "entity_type": "detection_rule",
                    "entity_id": r.id,
                    "label": f"{r.code} — {r.name}",
                    "detail": f"MITRE {r.mitre_id} · Severity: {r.severity} · Status: {r.status} · Triggers: {r.triggers_count}",
                }
                for r in top_rules
            ]
            top_summary = ", ".join(
                f"{r.code} ({r.triggers_count} triggers, {r.mitre_id})" for r in top_rules[:3]
            )
            return {
                "analysis_type": "Rule-Based Security Analysis",
                "query": clean,
                "intent": "detection_findings",
                "supported": True,
                "answer": (
                    f"Database contains {len(rules)} detection rule(s) ({len(active_rules)} active) "
                    f"with {total_triggers} cumulative trigger(s). Top rules: {top_summary}."
                ),
                "citations": citations,
                "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
                "generated_at": now_iso,
                "disclaimer": disclaimer,
            }

        # 9. Unsupported query — refuse honestly without fabricating an answer
        return {
            "analysis_type": "Rule-Based Security Analysis",
            "query": clean,
            "intent": "unsupported",
            "supported": False,
            "answer": (
                "Unsupported query: Quick Copilot uses the deterministic Rule-Based Security Analysis "
                "Engine over stored CyberShield AI database records and cannot answer general or "
                "external questions. Try one of the supported SOC queries listed below."
            ),
            "citations": [],
            "supported_topics": QUICK_QUERY_SUPPORTED_TOPICS,
            "generated_at": now_iso,
            "disclaimer": disclaimer,
        }

    # -------------------------------------------------------------------
    # Private Helper Methods
    # -------------------------------------------------------------------

    def _extract_rule_code(self, title: str) -> Optional[str]:
        """Extract rule code like CS-001 from incident title format '[CS-001] ...'."""
        if not title:
            return None
        if "[" in title and "]" in title:
            start = title.index("[") + 1
            end = title.index("]")
            code = title[start:end].strip()
            if code:
                return code
        return None

    def _find_related_events(
        self, affected_asset: str, since: datetime
    ) -> List[SecurityEvent]:
        """Find security events related to the affected asset."""
        # affected_asset is typically "ip:port" or just "ip"
        asset_ip = affected_asset.split(":")[0] if ":" in affected_asset else affected_asset

        events = (
            self.db.execute(
                select(SecurityEvent)
                .where(SecurityEvent.destination_ip == asset_ip)
                .order_by(SecurityEvent.timestamp.desc())
                .limit(20)
            )
            .scalars()
            .all()
        )
        return list(events)

    def _find_related_indicators(
        self, affected_asset: str, summary: str
    ) -> List[ThreatIndicator]:
        """Find threat indicators related to the incident's asset or summary."""
        asset_ip = affected_asset.split(":")[0] if ":" in affected_asset else affected_asset
        indicators: List[ThreatIndicator] = []

        try:
            # Check for IP-based indicators matching the asset
            ip_indicators = (
                self.db.execute(
                    select(ThreatIndicator)
                    .where(ThreatIndicator.indicator_type == "ip")
                    .where(ThreatIndicator.status.in_(["active", "blocked", "monitoring"]))
                )
                .scalars()
                .all()
            )
            for ioc in ip_indicators:
                clean_val = (ioc.value or "").strip().lower().replace("[.]", ".")
                if clean_val == asset_ip.lower():
                    indicators.append(ioc)

            # Also check for any indicators mentioned in the summary
            if summary:
                summary_lower = summary.lower()
                all_indicators = (
                    self.db.execute(
                        select(ThreatIndicator)
                        .where(ThreatIndicator.status.in_(["active", "blocked", "monitoring"]))
                    )
                    .scalars()
                    .all()
                )
                for ioc in all_indicators:
                    if ioc not in indicators:
                        clean_val = (ioc.value or "").strip().lower().replace("[.]", ".")
                        if clean_val and clean_val in summary_lower:
                            indicators.append(ioc)
        except Exception:
            pass

        return indicators

    def _find_matching_rules(self, event: SecurityEvent) -> List[DetectionRule]:
        """Find detection rules that could match this event's characteristics."""
        rules: List[DetectionRule] = []
        etype_lower = (event.event_type or "").lower()

        all_rules = (
            self.db.execute(
                select(DetectionRule).where(DetectionRule.status == "active")
            )
            .scalars()
            .all()
        )

        # Pattern matching: check if event type relates to any rule
        rule_keywords = {
            "CS-001": ["tor", "tor_exit"],
            "CS-002": ["ssh", "brute"],
            "CS-003": ["cobalt", "c2", "beacon"],
            "CS-004": ["ransomware"],
            "CS-005": ["mimikatz", "lsass", "credential"],
            "CS-010": ["reverse shell", "reverse_shell"],
            "CS-012": ["scan", "recon", "port scan"],
        }

        for rule in all_rules:
            keywords = rule_keywords.get(rule.code, [])
            if any(kw in etype_lower for kw in keywords):
                rules.append(rule)

        # If event targets SSH port, add brute-force rule
        if event.port == 22 or "ssh" in etype_lower:
            for rule in all_rules:
                if rule.code == "CS-002" and rule not in rules:
                    rules.append(rule)

        return rules

    def _find_indicators_for_event(
        self, event: SecurityEvent
    ) -> List[ThreatIndicator]:
        """Find threat indicators that match the event's IPs or payload."""
        indicators: List[ThreatIndicator] = []
        try:
            all_indicators = (
                self.db.execute(
                    select(ThreatIndicator)
                    .where(ThreatIndicator.status.in_(["active", "blocked", "monitoring"]))
                )
                .scalars()
                .all()
            )

            src_ip = (event.source_ip or "").strip().lower()
            dst_ip = (event.destination_ip or "").strip().lower()

            for ioc in all_indicators:
                clean_val = (ioc.value or "").strip().lower().replace("[.]", ".")
                if ioc.indicator_type == "ip":
                    if clean_val in (src_ip, dst_ip):
                        indicators.append(ioc)
                elif ioc.indicator_type == "domain" and event.raw_payload:
                    payload_str = str(event.raw_payload).lower()
                    if clean_val in payload_str:
                        indicators.append(ioc)
        except Exception:
            pass

        return indicators

    def _find_related_incidents(self, event: SecurityEvent) -> List[Incident]:
        """Find incidents related to the event's destination IP."""
        dst_ip = event.destination_ip or ""
        incidents = (
            self.db.execute(
                select(Incident)
                .where(Incident.affected_asset.like(f"{dst_ip}%"))
                .order_by(Incident.created_at.desc())
                .limit(5)
            )
            .scalars()
            .all()
        )
        return list(incidents)

    def _build_mitre_mapping(
        self, rule: Optional[DetectionRule], incident: Incident
    ) -> List[Dict[str, str]]:
        """Build MITRE ATT&CK mapping from available rule and incident data."""
        mappings = []

        if rule:
            mappings.append({
                "technique_id": rule.mitre_id,
                "technique_name": rule.mitre_name,
                "source": f"Detection Rule {rule.code}",
            })

        # Parse mitre_tactic field if present (format: "T1234 - Name")
        if incident.mitre_tactic and " - " in incident.mitre_tactic:
            parts = incident.mitre_tactic.split(" - ", 1)
            existing_ids = {m["technique_id"] for m in mappings}
            if parts[0].strip() not in existing_ids:
                mappings.append({
                    "technique_id": parts[0].strip(),
                    "technique_name": parts[1].strip(),
                    "source": "Incident Metadata",
                })

        return mappings

    def _build_timeline(
        self,
        incident: Incident,
        notes: List[IncidentNote],
        events: List[SecurityEvent],
    ) -> List[Dict[str, str]]:
        """Build a chronological timeline from incident, notes, and events."""
        timeline = []

        # Incident creation
        timeline.append({
            "timestamp": incident.created_at.isoformat() if incident.created_at else "Unknown",
            "event": "Incident Created",
            "detail": f"Detection engine created incident {incident.id} with severity {incident.severity}.",
        })

        # Related events (limited to first 5 for readability)
        for evt in events[:5]:
            timeline.append({
                "timestamp": evt.timestamp.isoformat() if evt.timestamp else "Unknown",
                "event": f"Security Event: {evt.event_type}",
                "detail": f"Source {evt.source_ip} → {evt.destination_ip}:{evt.port} ({evt.protocol}), Status: {evt.status}.",
            })

        # Investigation notes
        for note in notes:
            timeline.append({
                "timestamp": note.created_at.isoformat() if note.created_at else "Unknown",
                "event": f"{'Status Change' if note.note_type == 'status_change' else 'Investigation Note'}",
                "detail": note.content[:200],  # Truncate long notes safely
            })

        # Sort by timestamp
        timeline.sort(key=lambda t: t.get("timestamp", ""))

        return timeline

    def _build_recommendations(
        self,
        incident: Incident,
        rule_code: Optional[str],
        related_indicators: List[ThreatIndicator],
    ) -> List[str]:
        """Build investigation recommendations based on incident context."""
        recommendations = []

        # Status-based recommendations
        status_lower = (incident.status or "").lower()
        if status_lower == "new":
            recommendations.append(
                "Change incident status to 'Investigating' to indicate active triage has begun."
            )
        elif status_lower == "investigating":
            recommendations.append(
                "Continue investigation. If root cause is identified and contained, transition to 'Contained'."
            )
        elif status_lower == "contained":
            recommendations.append(
                "Verify containment is effective. Proceed to eradication and recovery steps."
            )

        # Playbook-based recommendations
        if rule_code and rule_code in PLAYBOOKS:
            playbook = PLAYBOOKS[rule_code]
            recommendations.append(
                f"Review the investigation playbook for {playbook['rule_name']} "
                f"(MITRE {playbook['mitre_id']} — {playbook['mitre_name']})."
            )
            # Add top containment action
            if playbook["containment_actions"]:
                recommendations.append(
                    f"Suggested containment: {playbook['containment_actions'][0]}"
                )

        # Indicator-based recommendations
        if related_indicators:
            recommendations.append(
                f"{len(related_indicators)} threat intelligence indicator(s) are associated "
                f"with this incident. Review the indicators for additional context."
            )

        # High event count recommendation
        if incident.events_count > 10:
            recommendations.append(
                f"This incident has correlated {incident.events_count} events, "
                f"suggesting sustained or recurring activity. Consider priority escalation."
            )

        # Always add the advisory note
        recommendations.append(
            "All recommendations are advisory. Verify findings before taking any enforcement action."
        )

        return recommendations

    def _build_executive_summary(
        self,
        incident: Incident,
        rule: Optional[DetectionRule],
        related_events: List[SecurityEvent],
        related_indicators: List[ThreatIndicator],
    ) -> str:
        """Build a concise executive summary from real evidence."""
        parts = []

        # Core incident description
        parts.append(
            f"Incident {incident.id} was created with {incident.severity.upper()} severity "
            f"targeting asset {incident.affected_asset}."
        )

        # Rule context
        if rule:
            parts.append(
                f"Triggered by detection rule {rule.code} ({rule.name}), "
                f"which maps to MITRE ATT&CK technique {rule.mitre_id} ({rule.mitre_name})."
            )

        # Event correlation count
        if incident.events_count > 1:
            parts.append(
                f"The detection engine has correlated {incident.events_count} security events "
                f"to this incident via deduplication."
            )

        # Threat intel context
        if related_indicators:
            adversaries = [
                i.adversary for i in related_indicators
                if i.adversary and i.adversary.lower() != "unknown"
            ]
            if adversaries:
                unique_adversaries = list(set(adversaries))
                parts.append(
                    f"Threat intelligence indicators are linked to: {', '.join(unique_adversaries)}."
                )
            else:
                parts.append(
                    f"{len(related_indicators)} threat intelligence indicator(s) were found "
                    f"matching the incident scope."
                )

        # Status context
        parts.append(f"Current status: {incident.status}.")

        return " ".join(parts)

    def _build_event_context(
        self, event: SecurityEvent, matching_rules: List[DetectionRule]
    ) -> str:
        """Build human-readable context description for a security event."""
        parts = []

        parts.append(
            f"Security event '{event.event_type}' observed from source {event.source_ip} "
            f"targeting {event.destination_ip}:{event.port} via {event.protocol}."
        )

        parts.append(
            f"Event severity: {event.severity.upper()}. Status: {event.status}."
        )

        if matching_rules:
            rule_names = [f"{r.code} ({r.name})" for r in matching_rules]
            parts.append(
                f"This event matches {len(matching_rules)} active detection rule(s): "
                f"{', '.join(rule_names)}."
            )
        else:
            parts.append(
                "No active detection rules directly match this event's classification."
            )

        if event.mitre_tactic:
            parts.append(f"MITRE ATT&CK association: {event.mitre_tactic}.")

        return " ".join(parts)

    def _build_event_suggestions(
        self,
        event: SecurityEvent,
        matching_rules: List[DetectionRule],
        related_indicators: List[ThreatIndicator],
        related_incidents: List[Incident],
    ) -> List[str]:
        """Build suggested next steps for a security event."""
        suggestions = []

        if related_incidents:
            suggestions.append(
                f"This event's target asset has {len(related_incidents)} associated incident(s). "
                f"Review existing incidents to avoid duplicate investigations."
            )

        for rule in matching_rules:
            if rule.code in PLAYBOOKS:
                suggestions.append(
                    f"Investigation playbook available for {rule.code} — "
                    f"{PLAYBOOKS[rule.code]['rule_name']}."
                )

        if related_indicators:
            suggestions.append(
                f"{len(related_indicators)} threat intelligence indicator(s) match this event. "
                f"Cross-reference with the Threat Intelligence page."
            )

        sev_lower = (event.severity or "").lower()
        if sev_lower in ("critical", "high"):
            suggestions.append(
                "Given the elevated severity, consider escalating to a senior analyst or incident commander."
            )

        if event.status == "allowed":
            suggestions.append(
                "This event was allowed through. Verify whether a blocking action is warranted."
            )

        if not suggestions:
            suggestions.append(
                "No immediate escalation indicators found. Continue standard monitoring."
            )

        suggestions.append(
            "All suggestions are advisory. Verify context before taking action."
        )

        return suggestions

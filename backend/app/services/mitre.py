"""
CyberShield AI — MITRE ATT&CK Enterprise Matrix Service

Defines the 14 standard MITRE ATT&CK Enterprise Tactics, catalogs core techniques,
and maps CyberShield detection rules and observed incidents to techniques.

=============================================================================
DESIGN PRINCIPLES
=============================================================================
1. Mapped coverage is strictly separated from empirical detection efficacy.
   Having an active rule mapped to a technique does not guarantee detection
   against novel or obfuscated adversary variants.
2. All technique assignments cite explicit mapping rationale based on rule
   detection criteria.
3. Observed incident counts derive directly from database incident records.
4. Techniques and tactics with zero mapped rules are clearly designated as
   uncovered (is_covered=False).
=============================================================================
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DetectionRule, Incident


# ---------------------------------------------------------------------------
# MITRE ATT&CK Enterprise Taxonomy (14 Core Tactics & Curated Techniques)
# ---------------------------------------------------------------------------

MITRE_TACTIC_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "TA0043",
        "name": "Reconnaissance",
        "description": "The adversary is trying to gather information they can use to plan future operations.",
        "techniques": [
            {
                "id": "T1595",
                "name": "Active Scanning",
                "rationale": "Detects network scanning probes, host sweeps, and Shodan reconnaissance.",
            },
            {
                "id": "T1592",
                "name": "Gather Victim Host Information",
                "rationale": "Detects systematic enumeration of victim host configurations and software versions.",
            },
        ],
    },
    {
        "id": "TA0042",
        "name": "Resource Development",
        "description": "The adversary is trying to establish resources they can use to support operations.",
        "techniques": [
            {
                "id": "T1583",
                "name": "Acquire Infrastructure",
                "rationale": "Adversary purchases or leases domains, virtual servers, or IP ranges to support attacks.",
            },
            {
                "id": "T1587",
                "name": "Develop Capabilities",
                "rationale": "Adversary authors or customizes malware, exploits, and payload payloads.",
            },
        ],
    },
    {
        "id": "TA0001",
        "name": "Initial Access",
        "description": "The adversary is trying to get into your network.",
        "techniques": [
            {
                "id": "T1190",
                "name": "Exploit Public-Facing Application",
                "rationale": "Detects exploits against perimeter web services, database ports, or desync vulnerabilities.",
            },
            {
                "id": "T1566",
                "name": "Phishing",
                "rationale": "Detects malicious inbound email attachments and credential-harvesting links.",
            },
            {
                "id": "T1078",
                "name": "Valid Accounts",
                "rationale": "Detects unauthorized authentication via default, anonymous, or compromised credentials.",
            },
        ],
    },
    {
        "id": "TA0002",
        "name": "Execution",
        "description": "The adversary is trying to run malicious code.",
        "techniques": [
            {
                "id": "T1059",
                "name": "Command and Scripting Interpreter",
                "rationale": "Detects interactive reverse shells and unauthorized shell execution.",
            },
            {
                "id": "T1204",
                "name": "User Execution",
                "rationale": "Detects execution triggered by user interaction with untrusted links or attachments.",
            },
        ],
    },
    {
        "id": "TA0003",
        "name": "Persistence",
        "description": "The adversary is trying to maintain their foothold.",
        "techniques": [
            {
                "id": "T1098",
                "name": "Account Manipulation",
                "rationale": "Detects modifications to account access, credentials, or SSH key authorization.",
            },
            {
                "id": "T1053",
                "name": "Scheduled Task/Job",
                "rationale": "Detects persistence created via cron jobs, scheduled tasks, or system timers.",
            },
        ],
    },
    {
        "id": "TA0004",
        "name": "Privilege Escalation",
        "description": "The adversary is trying to gain higher-level permissions.",
        "techniques": [
            {
                "id": "T1068",
                "name": "Exploitation for Privilege Escalation",
                "rationale": "Detects kernel or service vulnerabilities exploited to gain root or admin rights.",
            },
            {
                "id": "T1548",
                "name": "Abuse Elevation Control Mechanism",
                "rationale": "Detects bypass of sudo, UAC, or elevation controls to gain administrative privileges.",
            },
        ],
    },
    {
        "id": "TA0005",
        "name": "Defense Evasion",
        "description": "The adversary is trying to avoid being detected.",
        "techniques": [
            {
                "id": "T1090",
                "name": "Proxy",
                "rationale": "Detects network connections routed through anonymization networks including Tor exit nodes.",
            },
            {
                "id": "T1562",
                "name": "Impair Defenses",
                "rationale": "Detects disabling or tampering with security agents, firewalls, and audit loggers.",
            },
        ],
    },
    {
        "id": "TA0006",
        "name": "Credential Access",
        "description": "The adversary is trying to steal account names and passwords.",
        "techniques": [
            {
                "id": "T1110",
                "name": "Brute Force",
                "rationale": "Detects velocity thresholds of failed authentication attempts against SSH or login services.",
            },
            {
                "id": "T1003",
                "name": "OS Credential Dumping",
                "rationale": "Detects LSASS process memory scraping, Mimikatz signatures, or SAM file extraction.",
            },
            {
                "id": "T1550",
                "name": "Use Alternate Authentication Material",
                "rationale": "Detects pass-the-hash attacks and token replay across disparate IP addresses.",
            },
        ],
    },
    {
        "id": "TA0007",
        "name": "Discovery",
        "description": "The adversary is trying to figure out your environment.",
        "techniques": [
            {
                "id": "T1046",
                "name": "Network Service Discovery",
                "rationale": "Detects multi-port reconnaissance sweeps and probing of critical ports (e.g., RDP 3389).",
            },
            {
                "id": "T1018",
                "name": "Remote System Discovery",
                "rationale": "Detects automated ICMP host sweeps and internal IP range mapping.",
            },
        ],
    },
    {
        "id": "TA0008",
        "name": "Lateral Movement",
        "description": "The adversary is trying to move through your environment.",
        "techniques": [
            {
                "id": "T1021",
                "name": "Remote Services",
                "rationale": "Detects lateral movement across internal subnets via SMB, RDP, or SSH.",
            },
            {
                "id": "T1570",
                "name": "Lateral Tool Transfer",
                "rationale": "Detects staging and file transfers of attack tooling between internal workstations.",
            },
        ],
    },
    {
        "id": "TA0009",
        "name": "Collection",
        "description": "The adversary is trying to gather data of interest to their goal.",
        "techniques": [
            {
                "id": "T1560",
                "name": "Archive Collected Data",
                "rationale": "Detects staging and compression (zip/tar/7z) of sensitive files prior to exfiltration.",
            },
            {
                "id": "T1114",
                "name": "Email Collection",
                "rationale": "Detects automated mailbox harvesting or forwarding rules configured on exchange accounts.",
            },
        ],
    },
    {
        "id": "TA0011",
        "name": "Command and Control",
        "description": "The adversary is trying to communicate with compromised systems to control them.",
        "techniques": [
            {
                "id": "T1071",
                "name": "Application Layer Protocol",
                "rationale": "Detects Cobalt Strike watermarks, malleable C2 profiles, and regular HTTP/HTTPS beaconing.",
            },
            {
                "id": "T1568",
                "name": "Dynamic Resolution",
                "rationale": "Detects high-entropy Domain Generation Algorithms (DGA) and fast-flux DNS queries.",
            },
            {
                "id": "T1573",
                "name": "Encrypted Channel",
                "rationale": "Detects C2 sessions secured with untrusted, self-signed, or rogue SSL/TLS certificates.",
            },
        ],
    },
    {
        "id": "TA0010",
        "name": "Exfiltration",
        "description": "The adversary is trying to steal data.",
        "techniques": [
            {
                "id": "T1048",
                "name": "Exfiltration Over Alternative Protocol",
                "rationale": "Detects exfiltration tunneled over DNS queries, ICMP payloads, or non-standard ports.",
            },
            {
                "id": "T1567",
                "name": "Exfiltration Over Web Service",
                "rationale": "Detects bulk outbound data transfers to public cloud repositories or CDN endpoints.",
            },
        ],
    },
    {
        "id": "TA0040",
        "name": "Impact",
        "description": "The adversary is trying to manipulate, interrupt, or destroy your systems and data.",
        "techniques": [
            {
                "id": "T1486",
                "name": "Data Encrypted for Impact",
                "rationale": "Detects ransomware binary execution, file extension alterations, and ransom note drops.",
            },
            {
                "id": "T1489",
                "name": "Service Stop",
                "rationale": "Detects intentional termination of critical business services, databases, or daemon processes.",
            },
        ],
    },
]


class MitreService:
    """
    Evaluates defensive coverage against the MITRE ATT&CK Enterprise Matrix.
    Aggregates active rules and correlates observed incidents from SQLite.
    """

    def __init__(self, db: Session):
        self.db = db

    def get_matrix(self) -> Dict[str, Any]:
        """
        Generate the complete MITRE ATT&CK Enterprise coverage matrix.

        Returns:
            Dict containing catalog tactics, technique coverages, mapped rule counts,
            observed incident counts, and overall coverage metrics.
        """
        # Fetch all detection rules from database
        rules = self.db.execute(select(DetectionRule)).scalars().all()
        # Group active rules by mitre_id (normalize uppercase and stripped)
        active_rules_by_mitre: Dict[str, List[DetectionRule]] = {}
        all_rules_by_mitre: Dict[str, List[DetectionRule]] = {}

        for rule in rules:
            m_id = (rule.mitre_id or "").strip().upper()
            if not m_id:
                continue
            if m_id not in all_rules_by_mitre:
                all_rules_by_mitre[m_id] = []
            all_rules_by_mitre[m_id].append(rule)

            if (rule.status or "").lower() == "active":
                if m_id not in active_rules_by_mitre:
                    active_rules_by_mitre[m_id] = []
                active_rules_by_mitre[m_id].append(rule)

        # Fetch incidents and count occurrences by MITRE technique ID
        incidents = self.db.execute(select(Incident)).scalars().all()
        incident_counts_by_mitre: Dict[str, int] = {}

        for inc in incidents:
            tech_id = self._extract_technique_id(inc)
            if tech_id:
                incident_counts_by_mitre[tech_id] = (
                    incident_counts_by_mitre.get(tech_id, 0) + 1
                )

        # Build matrix hierarchy
        tactics_output: List[Dict[str, Any]] = []
        total_catalog_techniques = 0
        total_covered_techniques = 0
        covered_tactics_count = 0

        for tactic in MITRE_TACTIC_CATALOG:
            tactic_techniques = tactic.get("techniques", [])
            techniques_output: List[Dict[str, Any]] = []
            tactic_active_rule_count = 0
            tactic_incident_count = 0

            for tech in tactic_techniques:
                total_catalog_techniques += 1
                t_id = tech["id"].strip().upper()
                active_rules = active_rules_by_mitre.get(t_id, [])
                mapped_rules = all_rules_by_mitre.get(t_id, [])
                is_covered = len(active_rules) > 0

                if is_covered:
                    total_covered_techniques += 1

                tactic_active_rule_count += len(active_rules)
                observed_incidents = incident_counts_by_mitre.get(t_id, 0)
                tactic_incident_count += observed_incidents

                techniques_output.append({
                    "technique_id": t_id,
                    "technique_name": tech["name"],
                    "is_covered": is_covered,
                    "mapped_rules_count": len(active_rules),
                    "mapped_rules": [
                        {
                            "id": r.id,
                            "code": r.code,
                            "name": r.name,
                            "severity": r.severity,
                            "status": r.status,
                            "triggers_count": r.triggers_count or 0,
                        }
                        for r in mapped_rules
                    ],
                    "observed_incidents_count": observed_incidents,
                    "mapping_rationale": tech.get("rationale"),
                })

            tactic_is_covered = tactic_active_rule_count > 0
            if tactic_is_covered:
                covered_tactics_count += 1

            tactics_output.append({
                "tactic_id": tactic["id"],
                "tactic_name": tactic["name"],
                "description": tactic["description"],
                "is_covered": tactic_is_covered,
                "mapped_rules_count": tactic_active_rule_count,
                "observed_incidents_count": tactic_incident_count,
                "techniques": techniques_output,
            })

        overall_coverage_pct = (
            round((total_covered_techniques / total_catalog_techniques) * 100, 1)
            if total_catalog_techniques > 0
            else 0.0
        )

        total_active_rules = sum(
            len(r_list) for r_list in active_rules_by_mitre.values()
        )
        total_observed_incidents = sum(incident_counts_by_mitre.values())

        return {
            "matrix_type": "MITRE ATT&CK Enterprise Matrix",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_tactics": len(MITRE_TACTIC_CATALOG),
                "covered_tactics": covered_tactics_count,
                "total_techniques_catalog": total_catalog_techniques,
                "mapped_techniques_count": total_covered_techniques,
                "overall_coverage_pct": overall_coverage_pct,
                "total_active_rules": total_active_rules,
                "total_observed_incidents": total_observed_incidents,
                "disclaimer": (
                    "Defensive coverage indicates deterministic rule mapping only. "
                    "It does not certify empirical detection efficacy or guarantee "
                    "prevention against novel evasion techniques."
                ),
            },
            "tactics": tactics_output,
        }

    def _extract_technique_id(self, incident: Incident) -> Optional[str]:
        """Extract standardized technique ID (e.g. T1110) from incident metadata."""
        if not incident:
            return None

        # Check incident.mitre_tactic field (e.g. "T1110", "T1110 - Brute Force")
        if incident.mitre_tactic:
            raw = incident.mitre_tactic.strip().upper()
            if raw.startswith("T") and len(raw) >= 5 and raw[1:5].isdigit():
                return raw[:5]
            # Search for T-pattern in string
            for part in raw.replace("-", " ").replace(":", " ").split():
                if part.startswith("T") and len(part) >= 5 and part[1:5].isdigit():
                    return part[:5]

        # Check if title has rule code e.g. [CS-002] and lookup rule's mitre_id
        if incident.title and "[" in incident.title and "]" in incident.title:
            try:
                start = incident.title.index("[") + 1
                end = incident.title.index("]")
                code = incident.title[start:end].strip().upper()
                rule = (
                    self.db.execute(
                        select(DetectionRule).where(DetectionRule.code == code)
                    )
                    .scalars()
                    .first()
                )
                if rule and rule.mitre_id:
                    return rule.mitre_id.strip().upper()
            except Exception:
                pass

        return None

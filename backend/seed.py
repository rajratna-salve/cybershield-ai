# -*- coding: utf-8 -*-
"""
CyberShield AI — Database Seed Script (Phase 02)

Populates the database with realistic synthetic cybersecurity data for
portfolio demonstrations and local development.

Usage (from the backend/ directory, with .venv active):
    python seed.py

The script is idempotent: it clears existing rows before re-inserting.
"""

import argparse
import json
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

# Ensure UTF-8 output on Windows so emoji print without encoding errors
if hasattr(sys.stdout, "reconfigure") and getattr(sys.stdout, "encoding", None) != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Ensure the app package is importable even when run directly
# ---------------------------------------------------------------------------
if "." not in sys.path:
    sys.path.insert(0, ".")

from sqlalchemy.orm import Session

from app.database import engine, SessionLocal, Base
from app.models import (
    AlertNotification,
    AuditLog,
    DetectionRule,
    GeneratedReport,
    Incident,
    IncidentNote,
    IntegrationConnector,
    RevokedToken,
    SecurityEvent,
    ThreatIndicator,
    User,
    UserPreference,
)
from app.services.auth import hash_password
from app.services.detection import compute_audit_hash
from app.routers.threat_intel import ensure_default_indicators

DEMO_USERNAMES = ("rajratna", "analyst_marcus", "auditor_elena")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _uid() -> str:
    return str(uuid.uuid4())


def _ts(hours_ago: float = 0) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours_ago)


# ---------------------------------------------------------------------------
# Seed data definitions
# ---------------------------------------------------------------------------

EVENTS_RAW = [
    # (source_ip, dest_ip, port, protocol, event_type, severity, status, mitre_tactic, hours_ago)
    ("185.220.101.47", "10.0.1.15",   443, "TCP",  "TOR Exit Node Contact",                      "critical", "blocked",  "T1090 - Proxy",                    0.1),
    ("203.0.113.72",  "10.0.2.30",   22,  "TCP",  "SSH Brute-Force (247 attempts)",              "critical", "blocked",  "T1110 - Brute Force",              0.3),
    ("198.51.100.14", "10.0.0.5",    3389,"TCP",  "RDP Scan Port Sweep",                         "high",     "blocked",  "T1046 - Network Service Discovery",0.5),
    ("45.142.212.100","10.0.3.44",   80,  "HTTP", "HTTP Request Smuggling Attempt",              "high",     "flagged",  "T1190 - Exploit Public-Facing App", 0.8),
    ("10.0.5.88",     "10.0.1.15",   445, "SMB",  "Lateral Movement via SMB",                    "critical", "flagged",  "T1021 - Remote Services",          1.0),
    ("162.55.36.12",  "10.0.4.20",   443, "TCP",  "C2 Beacon Detected (Cobalt Strike pattern)",  "critical", "blocked",  "T1071 - App Layer Protocol",       1.5),
    ("10.0.1.15",     "185.199.108.153",443,"TCP","Exfiltration to GitHub CDN",                  "high",     "flagged",  "T1567 - Exfiltration Over Web",    2.0),
    ("91.215.153.200","10.0.2.12",   21,  "FTP",  "FTP Anonymous Login",                         "medium",   "flagged",  "T1078 - Valid Accounts",           2.5),
    ("10.0.3.55",     "10.0.1.1",    53,  "DNS",  "DNS Tunneling - High Volume Queries",          "high",     "flagged",  "T1048 - Exfiltration Over Alt Protocol",3.0),
    ("172.16.0.200",  "10.0.5.10",   8080,"HTTP","PowerShell Empire HTTP Stager",                "critical", "blocked",  "T1059 - Command and Scripting",    3.5),
    ("10.0.2.30",     "10.0.1.5",    139, "SMB",  "Pass-the-Hash Authentication",                "critical", "flagged",  "T1550 - Use Alternate Auth",       4.0),
    ("194.165.16.78", "10.0.4.5",    443, "TCP",  "Malicious SSL Certificate (expired CA)",      "medium",   "flagged",  "T1573 - Encrypted Channel",        5.0),
    ("10.0.1.20",     "8.8.8.8",     53,  "DNS",  "Suspicious DNS Query (DGA domain)",           "high",     "flagged",  "T1568 - Dynamic Resolution",       6.0),
    ("10.0.4.44",     "10.0.1.15",   445, "SMB",  "SMB NULL Session Enumeration",                "medium",   "blocked",  "T1135 - Network Share Discovery",  7.0),
    ("77.88.55.60",   "10.0.3.20",   8443,"HTTPS","Credential Stuffing Attack (API)",            "high",     "blocked",  "T1110 - Brute Force",              8.0),
    ("10.0.5.30",     "10.0.2.10",   3306,"TCP",  "MySQL Unauthorised Access Attempt",            "medium",   "blocked",  "T1190 - Exploit Public-Facing App",9.0),
    ("185.156.73.12", "10.0.1.100",  443, "TCP",  "Ransomware C2 Callback",                      "critical", "blocked",  "T1486 - Data Encrypted for Impact",10.0),
    ("10.0.3.44",     "10.0.0.1",    0,   "ICMP", "ICMP Ping Sweep (254 hosts)",                 "low",      "allowed",  "T1018 - Remote System Discovery",  11.0),
    ("209.85.167.99", "10.0.2.5",    587, "SMTP", "Email Phishing Campaign Origin",              "high",     "flagged",  "T1566 - Phishing",                 12.0),
    ("10.0.1.15",     "45.142.212.100",4444,"TCP","Reverse Shell Connection",                    "critical", "blocked",  "T1059 - Command and Scripting",    13.0),
    ("192.0.2.45",    "10.0.4.60",   443, "TCP",  "JWT Token Replay Attack",                     "medium",   "blocked",  "T1550 - Use Alternate Auth",       14.0),
    ("10.0.2.10",     "10.0.3.5",    22,  "TCP",  "SSH Key Injection Attempt",                   "high",     "flagged",  "T1098 - Account Manipulation",     15.0),
    ("5.188.86.172",  "10.0.1.5",    443, "TCP",  "Automated Scanner (Shodan probe)",            "low",      "blocked",  "T1595 - Active Scanning",          16.0),
    ("10.0.5.15",     "10.0.1.20",   445, "SMB",  "Mimikatz Credential Dumping",                 "critical", "flagged",  "T1003 - OS Credential Dumping",    17.0),
    ("185.220.101.1", "10.0.2.30",   22,  "TCP",  "Tor Hidden Service SSH Probe",                "high",     "blocked",  "T1090 - Proxy",                    18.0),
]

RULES_RAW = [
    ("CS-001", "TOR_EXIT_CONTACT",        "Network",    "T1090", "Proxy",                "critical", "active",   ">= 1 connection/30min from TOR exit node list",      142),
    ("CS-002", "SSH_BRUTE_FORCE",         "Auth",       "T1110", "Brute Force",          "critical", "active",   ">= 100 failed SSH attempts in 5 min",                89),
    ("CS-003", "C2_COBALT_STRIKE",        "Malware",    "T1071", "App Layer Protocol",   "critical", "active",   "Cobalt Strike default beacon pattern match",          67),
    ("CS-004", "RANSOMWARE_C2_CALLBACK",  "Malware",    "T1486", "Data Encrypted",       "critical", "active",   "Known ransomware C2 IP/domain match",                 34),
    ("CS-005", "MIMIKATZ_DUMP",           "Credential", "T1003", "OS Credential Dumping","critical", "active",   "Mimikatz LSASS dump process signature",              28),
    ("CS-006", "LATERAL_SMB_MOVEMENT",    "Lateral",    "T1021", "Remote Services",      "high",     "active",   "SMB connections between internal hosts > 10/min",    55),
    ("CS-007", "DNS_TUNNELING",           "Exfil",      "T1048", "Exfil over Alt Proto", "high",     "active",   "DNS query volume > 500/min per host",                41),
    ("CS-008", "HTTP_REQUEST_SMUGGLING",  "Web",        "T1190", "Exploit Public App",   "high",     "active",   "HTTP/1.1 CL-TE desync pattern detected",             22),
    ("CS-009", "PASS_THE_HASH",           "Credential", "T1550", "Use Alternate Auth",   "critical", "active",   "NTLM hash reuse from non-domain source",             19),
    ("CS-010", "REVERSE_SHELL_DETECT",    "Malware",    "T1059", "Command and Scripting","critical", "active",   "Outbound connection on port 4444/4445 + shell",      31),
    ("CS-011", "DATA_EXFIL_GITHUB_CDN",   "Exfil",      "T1567", "Exfil Over Web Svc",  "high",     "active",   "Upload to githubusercontent.com > 5MB in 10 min",      17),
    ("CS-012", "RDP_PORT_SCAN",           "Recon",      "T1046", "Network Service Disc", "high",     "active",   "Port 3389 scanned from single external IP > 50 hosts",36),
    ("CS-013", "PHISHING_CAMPAIGN",       "Email",      "T1566", "Phishing",             "high",     "active",   "SMTP header anomaly + URL analysis score > 0.85",    24),
    ("CS-014", "JWT_REPLAY_ATTACK",       "Auth",       "T1550", "Use Alternate Auth",   "medium",   "active",   "Same JWT used from 2+ distinct IPs within 5 min",    13),
    ("CS-015", "DGA_DOMAIN_QUERY",        "Network",    "T1568", "Dynamic Resolution",   "high",     "testing",  "ML entropy model score > 0.82 on DNS query",         8),
    ("CS-016", "ICMP_HOST_SWEEP",         "Recon",      "T1018", "Remote System Disc",   "low",      "active",   ">= 50 ICMP echo requests from single IP in 60s",     62),
    ("CS-017", "FTP_ANON_LOGIN",          "Auth",       "T1078", "Valid Accounts",       "medium",   "active",   "FTP anonymous authentication accepted",               7),
    ("CS-018", "MALICIOUS_SSL_CERT",      "Network",    "T1573", "Encrypted Channel",    "medium",   "active",   "SSL certificate signed by known malicious CA",        11),
    ("CS-019", "SHODAN_SCANNER_PROBE",    "Recon",      "T1595", "Active Scanning",      "low",      "disabled", "Shodan scanner IP range contact",                    103),
    ("CS-020", "MYSQL_UNAUTH_ACCESS",     "Web",        "T1190", "Exploit Public App",   "medium",   "active",   "MySQL port 3306 connection from external IP",         9),
]

INCIDENTS_RAW = [
    ("Ransomware Deployment — Finance Cluster",      "critical", "investigating", "Rajratna",   "Project Owner", "10.0.5.0/24 — Finance VLAN",        87, "T1486",  "Multiple hosts in the Finance VLAN contacted a known ransomware C2 server. Endpoint telemetry shows LSASS dump preceding file encryption. Containment zone activated. Forensic capture in progress."),
    ("Cobalt Strike C2 Beacon — DevOps Host",         "critical", "contained",    "Rajratna",   "Project Owner", "dev-ops-host-07 (10.0.3.44)",        34, "T1071",  "Cobalt Strike default watermark and beacon interval detected on outbound HTTPS to 162.55.36.12. Host isolated from production network. Memory dump acquired for analysis."),
    ("Credential Dump via Mimikatz",                  "critical", "new",          None,         None,            "dc-primary-01 (10.0.5.15)",          19, "T1003",  "LSASS process accessed by non-system binary matching Mimikatz PE hash. Full domain credential compromise possible. Requires immediate analyst assignment."),
    ("SSH Brute-Force from TOR Exit Node",            "high",     "resolved",     "Rajratna",   "Project Owner", "linux-api-gw-02 (10.0.2.30)",         8, "T1110",  "247 failed SSH authentication attempts over 4 minutes originating from TOR exit IP. Firewall rule updated. No successful authentication confirmed."),
    ("Lateral Movement — SMB Relay",                  "high",     "investigating", "Rajratna",   "Project Owner", "win-dev-05 (10.0.1.15)",             22, "T1021",  "Internal host 10.0.5.88 initiating SMB relay attempts against multiple workstations. Indicates prior foothold. Network segmentation applied."),
    ("DNS Tunneling — Suspected Data Exfiltration",   "high",     "investigating", "Rajratna",   "Project Owner", "eng-ws-03 (10.0.3.55)",               5, "T1048",  "Engineering workstation generating >500 DNS queries/min to rotating subdomains. Payload bytes suggest tunneling framework (dnscat2 signature). Packet capture initiated."),
    ("Phishing Campaign — Email Credential Harvest",  "high",     "false-positive","Rajratna",  "Project Owner", "mail-relay-01",                       3, "T1566",  "Flagged email batch from 209.85.167.99 showed URL redirect pattern. After sandbox analysis, determined to be a legitimate marketing campaign from approved vendor. Allowlisted."),
    ("RDP Scan — External Recon Phase",               "medium",   "resolved",     "Rajratna",   "Project Owner", "Perimeter Firewall (WAN)",            6, "T1046",  "Port scan of 3389 across 198.51.100.14 targeting 47 perimeter IPs. All blocked by firewall ruleset. External IP added to threat blocklist."),
    ("JWT Replay Attack — API Gateway",               "medium",   "new",          None,         None,            "api-gateway-prod",                   2, "T1550",  "Same JWT bearer token observed from 4 distinct source IPs within 3 minutes. Token likely stolen via XSS. Invalidation required."),
    ("Reverse Shell — Compromised Web Server",        "critical", "contained",    "Rajratna",   "Project Owner", "web-srv-01 (10.0.1.5)",              12, "T1059",  "Outbound TCP connection on port 4444 from web server process (apache2). Reverse shell session terminated. Web application patched. Server reimaged."),
]

AUDIT_ENTRIES = [
    ("Rajratna", "Project Owner", "INCIDENT_ASSIGN",      "INC-003",              "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "RULE_DISABLE",         "CS-019 SHODAN_SCANNER","10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "INCIDENT_STATUS_UPD",  "INC-004 → resolved",  "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "EVENT_EXPORT",         "Events 2024-01 batch", "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "API_KEY_ROTATE",       "integration-splunk-01","10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "INCIDENT_COMMENT",     "INC-001 — note added", "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "RULE_ENABLE",          "CS-015 DGA_DOMAIN",    "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "TEAM_INVITE",          "analyst@corp.local",   "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "SETTINGS_UPDATE",      "Retention → 180 days", "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "REPORT_GENERATE",      "SOC Weekly 2024-W42",  "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "BLOCKLIST_ADD",        "185.220.101.47",       "10.0.1.1", "SUCCESS"),
    ("Rajratna", "Project Owner", "INCIDENT_CLOSE",       "INC-007 → false-pos",  "10.0.1.1", "SUCCESS"),
]


# ---------------------------------------------------------------------------
# Seed function
# ---------------------------------------------------------------------------
def seed(db: Optional[Session] = None, reset_all_users: bool = False):
    print("⚙️  CyberShield AI — Database Seed Script")
    owns_session = db is None
    if owns_session:
        print(f"   Database: {engine.url}\n")
        Base.metadata.create_all(bind=engine)
        db = SessionLocal()

    try:
        # ---- Clear existing synthetic/demo data (FK-safe child-first order) ----
        print("🗑️  Clearing existing synthetic rows...")
        db.query(AlertNotification).delete()
        db.query(IncidentNote).delete()
        db.query(Incident).delete()
        db.query(GeneratedReport).delete()
        db.query(IntegrationConnector).delete()
        db.query(RevokedToken).delete()
        if reset_all_users:
            db.query(UserPreference).delete()
            db.query(User).delete()
        else:
            # Preserve any non-demo user accounts created outside demo seeding
            demo_user_ids = [
                row[0]
                for row in db.query(User.id).filter(User.username.in_(DEMO_USERNAMES)).all()
            ]
            if demo_user_ids:
                db.query(UserPreference).filter(
                    UserPreference.user_id.in_(demo_user_ids)
                ).delete(synchronize_session=False)
            db.query(User).filter(User.username.in_(DEMO_USERNAMES)).delete(synchronize_session=False)
        db.query(AuditLog).delete()
        db.query(DetectionRule).delete()
        db.query(ThreatIndicator).delete()
        db.query(SecurityEvent).delete()
        db.commit()

        # ---- Users ------------------------------------------------------
        print("👤  Inserting default security personnel (RBAC tiers)...")
        demo_users = [
            User(
                id=_uid(),
                username="rajratna",
                email="rajratna@cybershield.local",
                hashed_password=hash_password("CyberShield2026!Secure"),
                full_name="Rajratna",
                role="admin",
                is_active=True,
                created_at=_ts(72),
            ),
            User(
                id=_uid(),
                username="analyst_marcus",
                email="marcus@cybershield.local",
                hashed_password=hash_password("CyberShield2026!Analyst"),
                full_name="Marcus Vance",
                role="security_analyst",
                is_active=True,
                created_at=_ts(48),
            ),
            User(
                id=_uid(),
                username="auditor_elena",
                email="elena@cybershield.local",
                hashed_password=hash_password("CyberShield2026!Viewer"),
                full_name="Elena Rostova",
                role="viewer",
                is_active=True,
                created_at=_ts(24),
            ),
        ]
        db.add_all(demo_users)
        db.commit()
        print(f"   ✓ {len(demo_users)} demo operator accounts inserted (admin, security_analyst, viewer).")


        # ---- Security Events --------------------------------------------
        print("📡  Inserting security events...")
        for src_ip, dst_ip, port, proto, etype, sev, stat, mitre, hrs in EVENTS_RAW:
            payload = json.dumps({"raw": f"[synthetic] {etype}", "bytes": random.randint(64, 8192)})
            db.add(SecurityEvent(
                id=_uid(),
                timestamp=_ts(hrs),
                source_ip=src_ip,
                source_location=random.choice(["US", "DE", "RU", "CN", "NL", "UA", "GB", None]),
                destination_ip=dst_ip,
                port=port,
                protocol=proto,
                event_type=etype,
                severity=sev,
                status=stat,
                mitre_tactic=mitre,
                raw_payload=payload,
            ))
        db.commit()
        print(f"   ✓ {len(EVENTS_RAW)} events inserted.")

        # ---- Detection Rules --------------------------------------------
        print("🔍  Inserting detection rules...")
        for code, rule_id, cat, mid, mname, sev, stat, threshold, triggers in RULES_RAW:
            db.add(DetectionRule(
                id=_uid(),
                code=code,
                name=rule_id.replace("_", " ").title(),
                category=cat,
                mitre_id=mid,
                mitre_name=mname,
                severity=sev,
                status=stat,
                threshold=threshold,
                description=f"Detects {rule_id.replace('_', ' ').lower()} events. {threshold}.",
                triggers_count=triggers,
            ))
        db.commit()
        print(f"   ✓ {len(RULES_RAW)} rules inserted.")

        # ---- Incidents --------------------------------------------------
        print("🚨  Inserting incidents...")
        seeded_incidents = []
        for i, (title, sev, stat, aname, arole, asset, evcount, mitre, summary) in enumerate(INCIDENTS_RAW):
            created = _ts(random.uniform(0.5, 72))
            inc = Incident(
                id=_uid(),
                title=title,
                severity=sev,
                status=stat,
                assignee_name=aname,
                assignee_role=arole,
                affected_asset=asset,
                events_count=evcount,
                mitre_tactic=mitre,
                summary=summary,
                created_at=created,
                updated_at=_ts(random.uniform(0, 2)),
            )
            db.add(inc)
            seeded_incidents.append(inc)
        db.commit()
        print(f"   ✓ {len(INCIDENTS_RAW)} incidents inserted.")

        # ---- Incident Notes ---------------------------------------------
        print("📝  Inserting incident notes...")
        notes_count = 0
        if seeded_incidents:
            first_inc = seeded_incidents[0]
            db.add(IncidentNote(
                id=_uid(),
                incident_id=first_inc.id,
                author_name="Rajratna",
                author_role="Project Owner",
                content="Initial containment perimeter established. Segmented VLAN 5 and isolated infected endpoint.",
                note_type="investigation_note",
                created_at=_ts(1.5),
            ))
            db.add(IncidentNote(
                id=_uid(),
                incident_id=first_inc.id,
                author_name="Rajratna",
                author_role="Project Owner",
                content="Status changed from NEW to INVESTIGATING: Assigned senior response lead for memory triage.",
                note_type="status_change",
                created_at=_ts(1.2),
            ))
            notes_count += 2
        db.commit()
        print(f"   ✓ {notes_count} incident notes inserted.")

        # ---- Audit Logs -------------------------------------------------
        print("📋  Inserting audit log entries...")
        for i, (operator, role, action, target, ip, stat) in enumerate(AUDIT_ENTRIES):
            audit_id = _uid()
            ts = _ts(i * 0.5)
            db.add(AuditLog(
                id=audit_id,
                operator=operator,
                role=role,
                action=action,
                target=target,
                ip_address=ip,
                status=stat,
                verification_hash=compute_audit_hash(
                    audit_id, operator, action, target, ts.isoformat()
                ),
                timestamp=ts,
            ))
        db.commit()
        print(f"   ✓ {len(AUDIT_ENTRIES)} audit log entries inserted.")

        # ---- Threat Indicators ------------------------------------------
        print("🌐  Inserting curated/simulated threat intelligence indicators...")
        ensure_default_indicators(db)
        print("   ✓ Default simulated IOC indicators verified.")

        print("\n✅  Seed complete. Database is ready for development/demo use.")
    except Exception as exc:
        db.rollback()
        print(f"\n❌  Seed failed: {exc}")
        raise
    finally:
        if owns_session:
            db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed CyberShield AI development database.")
    parser.add_argument(
        "--reset-users",
        action="store_true",
        help="Also delete non-demo user accounts during seed reset.",
    )
    args = parser.parse_args()
    seed(reset_all_users=args.reset_users)

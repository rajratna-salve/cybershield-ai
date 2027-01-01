import ipaddress
import json
from datetime import datetime, timezone
from typing import List, Optional, Any, Dict
from pydantic import BaseModel, ConfigDict, Field, field_validator


class HealthResponse(BaseModel):
    """System health and diagnostic response."""
    status: str = "ok"
    app_name: str
    version: str
    environment: str
    database_status: str
    timestamp: datetime


class UserResponse(BaseModel):
    """Authenticated user model representation."""
    id: str
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class UserRegisterRequest(BaseModel):
    """User account creation payload."""
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=3, max_length=64, description="Unique username identifier")
    email: str = Field(..., min_length=5, max_length=128, description="Valid email address")
    password: str = Field(..., min_length=8, max_length=128, description="Master password (min 8 characters)")
    full_name: Optional[str] = Field("Rajratna", max_length=128)
    role: Optional[str] = Field("Project Owner", max_length=64)

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        clean = v.strip().lower()
        if not clean.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Username may only contain letters, numbers, underscores, and hyphens.")
        return clean

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean:
            raise ValueError("Please provide a valid email address.")
        return clean


class LoginRequest(BaseModel):
    """Credentials payload for JWT token issuance."""
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=1, max_length=128, description="Username or email address")
    password: str = Field(..., min_length=1, max_length=128, description="Account password")


class TokenResponse(BaseModel):
    """Bearer token response upon successful authentication."""
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class LogoutResponse(BaseModel):
    """Confirmation payload upon token revocation."""
    status: str = "logged_out"
    message: str = "Session terminated and token invalidated successfully."


class SecurityEventResponse(BaseModel):
    """Security event schema representation."""
    id: str
    timestamp: datetime
    source_ip: str
    source_location: Optional[str] = None
    destination_ip: str
    port: int
    protocol: str
    event_type: str
    severity: str
    status: str
    mitre_tactic: Optional[str] = None
    raw_payload: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PaginatedEventsResponse(BaseModel):
    """Paginated security event list."""
    items: List[SecurityEventResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class EventTrendBucket(BaseModel):
    """Two-hour UTC aggregation bucket for security event volume."""
    bucket_start: datetime
    bucket_end: datetime
    total_events: int = 0
    flagged_events: int = 0
    blocked_events: int = 0


class EventTrendResponse(BaseModel):
    """Time-bucketed security event trend derived from stored SecurityEvent records."""
    hours: int
    bucket_hours: int = 2
    window_start: datetime
    window_end: datetime
    total_events: int = 0
    flagged_events: int = 0
    blocked_events: int = 0
    buckets: List[EventTrendBucket] = Field(default_factory=list)


class DetectionRuleResponse(BaseModel):
    """Detection rule schema representation."""
    id: str
    code: str
    name: str
    category: str
    mitre_id: str
    mitre_name: str
    severity: str
    status: str
    threshold: str
    description: str
    triggers_count: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentNoteResponse(BaseModel):
    """Forensic investigation note schema representation."""
    id: str
    incident_id: str
    author_name: str
    author_role: str
    content: str
    note_type: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentNoteCreateRequest(BaseModel):
    """Payload for adding an analyst forensic investigation note."""
    model_config = ConfigDict(extra="forbid")
    content: str = Field(..., min_length=1, max_length=4000, description="Investigation note content")
    author_name: Optional[str] = Field(default="Rajratna", max_length=128)
    author_role: Optional[str] = Field(default="Project Owner", max_length=128)


class IncidentStatusUpdateRequest(BaseModel):
    """Payload for transitioning incident triage status."""
    model_config = ConfigDict(extra="forbid")
    status: str = Field(..., description="Target status: new, investigating, contained, resolved, false_positive")
    reason: Optional[str] = Field(None, max_length=1000, description="Optional explanation for transition")
    operator: Optional[str] = Field(default="Rajratna", max_length=128)
    role: Optional[str] = Field(default="Project Owner", max_length=128)

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        s = v.strip().lower().replace("-", "_")
        allowed = {"new", "investigating", "contained", "resolved", "false_positive"}
        if s not in allowed:
            raise ValueError(f"Invalid status '{v}'. Allowed statuses: {', '.join(sorted(allowed))}")
        return s


class IncidentResponse(BaseModel):
    """Security incident schema representation."""
    id: str
    title: str
    severity: str
    status: str
    assignee_name: Optional[str] = None
    assignee_role: Optional[str] = None
    affected_asset: str
    events_count: int
    mitre_tactic: Optional[str] = None
    summary: str
    created_at: datetime
    updated_at: datetime
    notes: List[IncidentNoteResponse] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class PaginatedIncidentsResponse(BaseModel):
    """Paginated incident list representation."""
    items: List[IncidentResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class AuditLogResponse(BaseModel):
    """Audit log entry schema representation."""
    id: str
    operator: str
    role: str
    action: str
    target: str
    ip_address: str
    status: str
    verification_hash: str
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)


class DetectionMatchResponse(BaseModel):
    """Details of a deterministic threat rule that matched an ingested event."""
    rule_id: str
    rule_code: str
    rule_name: str
    severity: str
    mitre_id: str
    mitre_name: str
    reason: str


class EventIngestRequest(BaseModel):
    """
    Pydantic schema for ingesting new security event logs.
    Strictly validates network coordinates, IP syntax, and protocol types.
    """
    source_ip: str = Field(..., max_length=64, description="IPv4 or IPv6 source address")
    destination_ip: str = Field(..., max_length=64, description="IPv4 or IPv6 destination address")
    port: int = Field(..., ge=1, le=65535, description="Network port (1-65535)")
    protocol: str = Field(..., min_length=1, max_length=16, description="Transport/App protocol (e.g. TCP, UDP, SSH, DNS)")
    event_type: str = Field(..., min_length=1, max_length=128, description="Classification or attack signature description")
    severity: Optional[str] = Field(
        None,
        pattern="^(critical|high|medium|low)$",
        description="Optional client severity tag (critical, high, medium, low)",
    )
    status: Optional[str] = Field(
        None,
        pattern="^(blocked|flagged|allowed)$",
        description="Action status (blocked, flagged, allowed)",
    )
    source_location: Optional[str] = Field(None, max_length=128, description="Country or sensor location code")
    mitre_tactic: Optional[str] = Field(None, max_length=256, description="Optional MITRE ATT&CK technique label")
    raw_payload: Optional[Any] = Field(None, description="Raw dictionary or string payload attributes")
    timestamp: Optional[datetime] = Field(None, description="Event occurrence timestamp (UTC)")

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, v: str) -> str:
        trimmed = v.strip()
        try:
            ipaddress.ip_address(trimmed)
        except ValueError:
            raise ValueError(f"'{trimmed}' is not a valid IPv4 or IPv6 address.")
        return trimmed

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, v: str) -> str:
        return v.strip().upper()

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)


class EventIngestResponse(BaseModel):
    """Response returned upon successful validation and ingestion of an event."""
    status: str = "ingested"
    event: SecurityEventResponse
    matched_rules: List[DetectionMatchResponse] = Field(default_factory=list)
    incident_created: Optional[IncidentResponse] = None
    audit_logged: bool = False


class UserCreateRequest(BaseModel):
    """Admin-only payload to provision an analyst or operator account."""
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=3, max_length=64, description="Unique username identifier")
    email: str = Field(..., min_length=5, max_length=128, description="Valid email address")
    password: str = Field(..., min_length=8, max_length=128, description="Master password (min 8 characters)")
    full_name: Optional[str] = Field("SOC User", max_length=128)
    role: str = Field("security_analyst", max_length=64, description="Role tier: admin, security_analyst, or viewer")
    is_active: bool = Field(True, description="Account active state")

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        clean = v.strip().lower()
        if not clean.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Username may only contain letters, numbers, underscores, and hyphens.")
        return clean

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean:
            raise ValueError("Please provide a valid email address.")
        return clean

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        clean = v.strip().lower().replace("-", "_").replace(" ", "_")
        allowed = {"admin", "security_analyst", "viewer"}
        if clean in ("administrator", "project_owner"):
            return "admin"
        if clean in ("analyst", "soc_analyst", "soc_lead", "soc_operator"):
            return "security_analyst"
        if clean in ("read_only", "auditor"):
            return "viewer"
        if clean not in allowed:
            raise ValueError(f"Invalid role '{v}'. Allowed roles: admin, security_analyst, viewer.")
        return clean


class UserUpdateRequest(BaseModel):
    """Payload to update an existing user's role, display name, email, or active status."""
    model_config = ConfigDict(extra="forbid")
    full_name: Optional[str] = Field(None, max_length=128)
    email: Optional[str] = Field(None, min_length=5, max_length=128)
    role: Optional[str] = Field(None, max_length=64)
    is_active: Optional[bool] = None

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean:
            raise ValueError("Please provide a valid email address.")
        return clean

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip().lower().replace("-", "_").replace(" ", "_")
        allowed = {"admin", "security_analyst", "viewer"}
        if clean in ("administrator", "project_owner"):
            return "admin"
        if clean in ("analyst", "soc_analyst", "soc_lead", "soc_operator"):
            return "security_analyst"
        if clean in ("read_only", "auditor"):
            return "viewer"
        if clean not in allowed:
            raise ValueError(f"Invalid role '{v}'. Allowed roles: admin, security_analyst, viewer.")
        return clean


class UserPasswordResetRequest(BaseModel):
    """Payload for administrator-controlled password reset."""
    model_config = ConfigDict(extra="forbid")
    new_password: str = Field(..., min_length=8, max_length=128, description="New user password (min 8 chars)")


class ForgotPasswordRequest(BaseModel):
    """Payload to request a self-service password reset email."""
    model_config = ConfigDict(extra="forbid")
    email: str = Field(..., min_length=5, max_length=128, description="Account email address")

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean:
            raise ValueError("Please provide a valid email address.")
        return clean


class ResetPasswordWithTokenRequest(BaseModel):
    """Payload to reset password using a single-use reset token."""
    model_config = ConfigDict(extra="forbid")
    token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=128, description="New password (min 8 chars)")


class AcceptInviteRequest(BaseModel):
    """Payload to accept an account invitation and set initial password."""
    model_config = ConfigDict(extra="forbid")
    token: str = Field(..., min_length=16, max_length=256)
    password: str = Field(..., min_length=8, max_length=128, description="Account password (min 8 chars)")
    full_name: Optional[str] = Field(None, max_length=128)


class DemoEmailPreview(BaseModel):
    """Non-production preview of a generated email message in Demo Email Mode."""
    to_email: str
    subject: str
    body: str
    action_url: str
    notice: str = "Demo Mode — No email was actually sent."


class ActionTokenMessageResponse(BaseModel):
    """Generic status message response for account action endpoints."""
    status: str
    message: str
    demo_mode: bool = False
    demo_email: Optional[DemoEmailPreview] = None


class InvitationDispatchResponse(BaseModel):
    """Response confirming invitation email dispatch or Demo Email Mode generation."""
    status: str
    message: str
    email: str
    expires_at: datetime
    demo_mode: bool = False
    demo_email: Optional[DemoEmailPreview] = None


class DetectionRuleCreateRequest(BaseModel):
    """Payload for administrator creating a new deterministic detection rule."""
    model_config = ConfigDict(extra="forbid")
    code: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=3, max_length=256)
    category: str = Field(..., min_length=2, max_length=128)
    mitre_id: str = Field(..., min_length=2, max_length=32)
    mitre_name: str = Field(..., min_length=2, max_length=128)
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    status: Optional[str] = Field("active", pattern="^(active|disabled|testing)$")
    threshold: str = Field(..., min_length=3, max_length=128)
    description: str = Field(..., min_length=3)


class DetectionRuleUpdateRequest(BaseModel):
    """Payload for administrator updating or toggling a detection rule."""
    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = Field(None, min_length=3, max_length=256)
    category: Optional[str] = Field(None, min_length=2, max_length=128)
    mitre_id: Optional[str] = Field(None, min_length=2, max_length=32)
    mitre_name: Optional[str] = Field(None, min_length=2, max_length=128)
    severity: Optional[str] = Field(None, pattern="^(critical|high|medium|low)$")
    status: Optional[str] = Field(None, pattern="^(active|disabled|testing)$")
    threshold: Optional[str] = Field(None, min_length=3, max_length=128)
    description: Optional[str] = Field(None, min_length=3)


class ThreatIndicatorResponse(BaseModel):
    """Curated Threat Intelligence Indicator representation."""
    id: str
    indicator_type: str
    value: str
    threat_score: int
    adversary: Optional[str] = None
    confidence: str
    status: str
    source: str
    tags: Optional[str] = None
    description: Optional[str] = None
    created_at: datetime
    last_seen_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ThreatIndicatorCreateRequest(BaseModel):
    """Payload to provision a new curated/simulated threat indicator."""
    model_config = ConfigDict(extra="forbid")
    indicator_type: str = Field(..., pattern="^(ip|domain|hash|cve)$")
    value: str = Field(..., min_length=2, max_length=256)
    threat_score: int = Field(70, ge=0, le=100)
    adversary: Optional[str] = Field(None, max_length=128)
    confidence: Optional[str] = Field("High", pattern="^(Confirmed|High|Medium|Low)$")
    status: Optional[str] = Field("active", pattern="^(active|monitoring|blocked|retired)$")
    source: Optional[str] = Field("Simulated Threat Intelligence Feed", max_length=128)
    tags: Optional[str] = Field(None, max_length=256)
    description: Optional[str] = None

    @field_validator("value")
    @classmethod
    def normalize_value(cls, v: str) -> str:
        clean = v.strip().lower().replace("[.]", ".").replace(" ", "")
        if not clean:
            raise ValueError("Indicator value cannot be empty.")
        return clean


class ThreatIndicatorUpdateRequest(BaseModel):
    """Payload to update status or details of a threat indicator."""
    model_config = ConfigDict(extra="forbid")
    status: Optional[str] = Field(None, pattern="^(active|monitoring|blocked|retired)$")
    threat_score: Optional[int] = Field(None, ge=0, le=100)
    confidence: Optional[str] = Field(None, pattern="^(Confirmed|High|Medium|Low)$")
    description: Optional[str] = None


class PaginatedThreatIndicatorsResponse(BaseModel):
    """Paginated list of threat intelligence indicators."""
    items: List[ThreatIndicatorResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
    is_simulated: bool = True


class ThreatIntelligenceLookupResponse(BaseModel):
    """Reputation lookup result for a query indicator."""
    query: str
    found: bool
    indicator: Optional[ThreatIndicatorResponse] = None
    reputation_summary: str
    is_simulated: bool = True


# ---------------------------------------------------------------------------
# AI Analysis (Rule-Based Security Analysis Engine) Response Schemas
# ---------------------------------------------------------------------------

class AIRiskAssessment(BaseModel):
    """Severity and risk context for an analyzed entity."""
    severity: str
    risk_level: str
    risk_description: str
    priority: str
    status: str
    correlated_events: int = 0


class AIMitreMapping(BaseModel):
    """MITRE ATT&CK technique mapping sourced from detection rule metadata."""
    technique_id: str
    technique_name: str
    source: str


class AITimelineEntry(BaseModel):
    """Chronological entry in an incident or event timeline."""
    timestamp: str
    event: str
    detail: str


class AIEventCitation(BaseModel):
    """Reference to a stored security event used as evidence."""
    event_id: str
    timestamp: Optional[str] = None
    event_type: str
    source_ip: str
    severity: str


class AIIndicatorCitation(BaseModel):
    """Reference to a stored threat indicator used as evidence."""
    indicator_id: str
    type: str
    value: str
    threat_score: int
    adversary: Optional[str] = None


class AIEvidenceCitations(BaseModel):
    """Collected evidence citations supporting the analysis."""
    related_events_count: int = 0
    related_events: List[AIEventCitation] = Field(default_factory=list)
    related_indicators_count: int = 0
    related_indicators: List[AIIndicatorCitation] = Field(default_factory=list)
    investigation_notes_count: int = 0


class AIIncidentAnalysisResponse(BaseModel):
    """Structured analysis report for a security incident."""
    analysis_type: str = "Rule-Based Security Analysis"
    incident_id: str
    generated_at: str
    executive_summary: str
    risk_assessment: AIRiskAssessment
    affected_assets: List[str]
    mitre_mapping: List[AIMitreMapping] = Field(default_factory=list)
    timeline: List[AITimelineEntry] = Field(default_factory=list)
    evidence_citations: AIEvidenceCitations
    recommended_actions: List[str] = Field(default_factory=list)
    disclaimer: str


class AIEventMatchingRule(BaseModel):
    """Detection rule that matches an analyzed event."""
    rule_id: str
    code: str
    name: str
    severity: str
    mitre_id: str
    mitre_name: str
    description: str


class AIEventIndicator(BaseModel):
    """Threat indicator related to an analyzed event."""
    indicator_id: str
    type: str
    value: str
    threat_score: int
    adversary: Optional[str] = None
    confidence: Optional[str] = None


class AIEventRelatedIncident(BaseModel):
    """Incident related to an analyzed event."""
    incident_id: str
    title: str
    severity: str
    status: str


class AIThreatAssessment(BaseModel):
    """Threat context for a single security event."""
    severity: str
    risk_level: str
    risk_description: str
    event_type: str
    source_ip: str
    destination_ip: str
    port: int
    protocol: str
    status: str
    mitre_tactic: str = "Unassigned"


class AIEventAnalysisResponse(BaseModel):
    """Structured analysis report for a single security event."""
    analysis_type: str = "Rule-Based Security Analysis"
    event_id: str
    generated_at: str
    event_context: str
    threat_assessment: AIThreatAssessment
    matching_rules: List[AIEventMatchingRule] = Field(default_factory=list)
    related_indicators: List[AIEventIndicator] = Field(default_factory=list)
    related_incidents: List[AIEventRelatedIncident] = Field(default_factory=list)
    suggested_next_steps: List[str] = Field(default_factory=list)
    disclaimer: str


class AIPlaybookSteps(BaseModel):
    """Structured investigation playbook steps."""
    containment: List[str] = Field(default_factory=list)
    investigation: List[str] = Field(default_factory=list)
    eradication: List[str] = Field(default_factory=list)
    recovery: List[str] = Field(default_factory=list)


class InvestigationPlaybookResponse(BaseModel):
    """Investigation playbook for a specific detection rule."""
    analysis_type: str = "Rule-Based Security Analysis"
    generated_at: str
    rule_code: str
    rule_name: str
    description: str
    mitre_id: str
    mitre_name: str
    rule_status: str = "unknown"
    total_triggers: int = 0
    playbook_steps: AIPlaybookSteps
    disclaimer: str


class AIQuickQueryRequest(BaseModel):
    """Validated query payload for the Overview Quick Copilot."""
    model_config = ConfigDict(extra="forbid")
    query: str = Field(..., min_length=2, max_length=500)

    @field_validator("query")
    @classmethod
    def clean_query(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Query must contain at least 2 non-whitespace characters.")
        return cleaned


class AIQuickQueryCitation(BaseModel):
    """Database record citation supporting a Quick Copilot response."""
    entity_type: str  # incident, event, detection_rule, playbook
    entity_id: str
    label: str
    detail: Optional[str] = None


class AIQuickQueryResponse(BaseModel):
    """Deterministic, database-backed response for the Overview Quick Copilot."""
    analysis_type: str = "Rule-Based Security Analysis"
    query: str
    intent: str
    supported: bool
    answer: str
    citations: List[AIQuickQueryCitation] = Field(default_factory=list)
    supported_topics: List[str] = Field(default_factory=list)
    generated_at: str
    disclaimer: str


# ---------------------------------------------------------------------------
# MITRE ATT&CK Matrix & Coverage Engine Response Schemas
# ---------------------------------------------------------------------------

class MitreRuleSummary(BaseModel):
    """Lightweight rule summary for MITRE technique mapping."""
    id: str
    code: str
    name: str
    severity: str
    status: str
    triggers_count: int = 0


class MitreTechniqueCoverage(BaseModel):
    """Coverage and incident details for a single MITRE technique."""
    technique_id: str
    technique_name: str
    is_covered: bool
    mapped_rules_count: int = 0
    mapped_rules: List[MitreRuleSummary] = Field(default_factory=list)
    observed_incidents_count: int = 0
    mapping_rationale: Optional[str] = None


class MitreTacticCoverage(BaseModel):
    """Coverage details for a standard MITRE tactic containing techniques."""
    tactic_id: str
    tactic_name: str
    description: str
    is_covered: bool
    mapped_rules_count: int = 0
    observed_incidents_count: int = 0
    techniques: List[MitreTechniqueCoverage] = Field(default_factory=list)


class MitreMatrixSummary(BaseModel):
    """High-level summary metrics for MITRE ATT&CK coverage."""
    total_tactics: int
    covered_tactics: int
    total_techniques_catalog: int
    mapped_techniques_count: int
    overall_coverage_pct: float
    total_active_rules: int
    total_observed_incidents: int
    disclaimer: str


class MitreMatrixResponse(BaseModel):
    """Complete MITRE ATT&CK Enterprise coverage matrix."""
    matrix_type: str = "MITRE ATT&CK Enterprise Matrix"
    generated_at: str
    summary: MitreMatrixSummary
    tactics: List[MitreTacticCoverage]


# ---------------------------------------------------------------------------
# Detection Rule Simulator & Sigma Export Response Schemas (Phase 09, Step 3)
# ---------------------------------------------------------------------------

class SimulationMatchedEvent(BaseModel):
    """Reference to a security event that matched during simulation."""
    event_id: str
    event_type: str
    source_ip: str
    severity: str
    timestamp: str


class SimulationResult(BaseModel):
    """Result of running a detection rule simulation against stored events."""
    rule_id: str
    rule_code: str
    events_scanned: int
    match_count: int
    matched_events: List[SimulationMatchedEvent] = Field(default_factory=list)
    conditions_evaluated: List[str] = Field(default_factory=list)
    unsupported_conditions: List[str] = Field(default_factory=list)
    is_full_simulation: bool
    evaluation_notes: str
    disclaimer: str


class SigmaExportResponse(BaseModel):
    """Sigma YAML export result for a detection rule."""
    rule_id: str
    rule_code: str
    sigma_yaml: str
    export_notes: str
    disclaimer: str


# ---------------------------------------------------------------------------
# Forensic Evidence Packet Schemas (Phase 09, Step 4)
# ---------------------------------------------------------------------------

class ExporterInfo(BaseModel):
    """Authenticated user exporting the forensic evidence packet."""
    username: str
    full_name: str
    role: str


class PacketIntegrityInfo(BaseModel):
    """Cryptographic tamper-detection verification digest for the packet."""
    algorithm: str = "SHA-256"
    digest: str
    canonicalization: str
    verified_at: str
    disclaimer: str


class TimelineEntry(BaseModel):
    """Chronological event entry in the forensic incident timeline."""
    timestamp: Optional[str] = None
    event_type: str
    entry_id: str
    description: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class EvidenceMetadata(BaseModel):
    """Association methodologies, limitations, and audit policy."""
    association_methods: Dict[str, str] = Field(default_factory=dict)
    limitations: List[str] = Field(default_factory=list)
    export_audit_policy: str


class ForensicEvidencePacket(BaseModel):
    """Structured, exportable forensic evidence packet for an incident."""
    packet_id: str
    export_timestamp: str
    exporter: ExporterInfo
    incident: Dict[str, Any]
    timeline: List[TimelineEntry] = Field(default_factory=list)
    security_events: List[Dict[str, Any]] = Field(default_factory=list)
    detection_rules: List[Dict[str, Any]] = Field(default_factory=list)
    threat_indicators: List[Dict[str, Any]] = Field(default_factory=list)
    investigation_notes: List[Dict[str, Any]] = Field(default_factory=list)
    audit_trail: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_metadata: EvidenceMetadata
    package_integrity: PacketIntegrityInfo


# ---------------------------------------------------------------------------
# Structured Playbook Step Completion Schemas (Phase 09, Step 5)
# ---------------------------------------------------------------------------

class PlaybookStepCompletionRequest(BaseModel):
    """Payload to record an analyst's completion of a structured playbook step."""
    step_id: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Unique identifier for the playbook step (e.g. 'CS002-CONT-01')",
    )
    category: str = Field(
        ...,
        description="Playbook phase category: containment, investigation, eradication, recovery",
    )
    step_description: str = Field(
        ...,
        min_length=3,
        max_length=500,
        description="Description of the playbook step executed",
    )
    verification_notes: str = Field(
        ...,
        min_length=3,
        max_length=2000,
        description="Analyst verification findings and attestation notes",
    )

    @field_validator("step_id")
    @classmethod
    def validate_step_id(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("Playbook step_id cannot be empty or whitespace.")
        return s

    @field_validator("category")
    @classmethod
    def validate_category(cls, v: str) -> str:
        s = v.strip().lower()
        valid = {"containment", "investigation", "eradication", "recovery"}
        if s not in valid:
            raise ValueError(
                f"Invalid playbook step category '{v}'. Must be one of: {', '.join(sorted(valid))}."
            )
        return s

    @field_validator("step_description")
    @classmethod
    def validate_description(cls, v: str) -> str:
        s = v.strip()
        if len(s) < 3:
            raise ValueError("step_description must be at least 3 characters.")
        return s

    @field_validator("verification_notes")
    @classmethod
    def validate_notes(cls, v: str) -> str:
        s = v.strip()
        if len(s) < 3:
            raise ValueError("verification_notes must be at least 3 characters.")
        return s


class PlaybookStepActor(BaseModel):
    """Analyst or administrator who executed and attested the step."""
    username: str
    full_name: str
    role: str


class PlaybookStepCompletionResponse(BaseModel):
    """Response confirming recorded playbook step completion."""
    incident_id: str
    step_id: str
    category: str
    step_description: str
    verification_notes: str
    note_id: str
    completed_at: str
    actor: PlaybookStepActor
    remediation_status: str = "analyst_attestation"
    is_automated: bool = False
    disclaimer: str = (
        "This recorded completion reflects manual analyst sign-off and attestation. "
        "No automated host isolation, process termination, or firewall changes were executed."
    )


# ---------------------------------------------------------------------------
# Alert Notification Schemas (Phase 10, Step 1)
# ---------------------------------------------------------------------------

class AlertNotificationResponse(BaseModel):
    """Dispatched alert notification representation."""
    id: str
    incident_id: Optional[str] = None
    rule_code: Optional[str] = None
    title: str
    severity: str
    channel: str
    status: str
    target_asset: str
    summary: str
    payload_json: Optional[str] = None
    dispatched_at: datetime
    acknowledged_at: Optional[datetime] = None
    acknowledged_by: Optional[str] = None
    acknowledged_role: Optional[str] = None
    silence_reason: Optional[str] = None
    silenced_until: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PaginatedAlertsResponse(BaseModel):
    """Paginated alert notification list."""
    items: List[AlertNotificationResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class AlertAcknowledgeRequest(BaseModel):
    """Payload to acknowledge an active alert."""
    note: Optional[str] = Field(None, max_length=500, description="Optional analyst triage note")


class AlertSilenceRequest(BaseModel):
    """Payload to silence/mute an alert recurrence."""
    silence_duration_minutes: int = Field(
        default=60,
        ge=5,
        le=1440,
        description="Duration in minutes to suppress recurrences (5 to 1440 minutes)",
    )
    reason: str = Field(
        ...,
        min_length=3,
        max_length=256,
        description="Justification for suppressing alert recurrences",
    )


class BulkAlertAcknowledgeRequest(BaseModel):
    """Payload to acknowledge multiple alerts simultaneously."""
    alert_ids: List[str] = Field(..., min_length=1, max_length=100)


class ChannelSummary(BaseModel):
    """Per-channel alert count summary."""
    channel: str
    total_count: int
    active_count: int


class AlertSummaryResponse(BaseModel):
    """High-level alert queue and channel health statistics."""
    total_alerts: int
    active_alerts: int
    acknowledged_alerts: int
    muted_alerts: int
    resolved_alerts: int
    by_channel: List[ChannelSummary]
    by_severity: Dict[str, int]
    rate_limiter_active: bool = True


# ---------------------------------------------------------------------------
# SOC Metrics & Report Generation Schemas (Phase 10, Step 2)
# ---------------------------------------------------------------------------

class MetricDefinition(BaseModel):
    """Formal definition, formula, and source for an operational metric."""
    name: str
    unit: str
    definition: str
    trustworthy_source: str
    sample_count: int
    status: str


class TargetedAssetSummary(BaseModel):
    """Most frequently targeted asset summary."""
    asset: str
    count: int
    highest_severity: str


class AnalystResolutionStat(BaseModel):
    """Case resolution count by assigned analyst."""
    analyst: str
    resolved_count: int


class SOCMetricsResponse(BaseModel):
    """Empirical SOC operational performance metrics response."""
    total_incidents: int
    active_incidents: int
    resolved_incidents: int
    mttd_minutes: Optional[float] = None
    mttd_seconds: Optional[float] = None
    mttd_sample_count: int
    mttd_status: str
    mttc_minutes: Optional[float] = None
    mttc_seconds: Optional[float] = None
    mttc_sample_count: int
    mttc_status: str
    mttr_minutes: Optional[float] = None
    mttr_seconds: Optional[float] = None
    mttr_sample_count: int
    mttr_status: str
    severity_breakdown: Dict[str, int]
    status_breakdown: Dict[str, int]
    top_targeted_assets: List[TargetedAssetSummary]
    analyst_resolution_stats: List[AnalystResolutionStat]
    definitions: Dict[str, MetricDefinition]
    generated_at: str


class ReportGenerateRequest(BaseModel):
    """Payload to trigger generation of an on-demand report."""
    report_type: str = Field(
        ...,
        description="Type of report: executive_ops, compliance_audit, mitre_posture, incident_postmortem",
    )
    format: str = Field(
        default="json",
        description="Export format: json, csv, html",
    )
    incident_id: Optional[str] = Field(
        None,
        description="Optional incident ID for incident_postmortem reports",
    )

    @field_validator("report_type")
    @classmethod
    def validate_type(cls, v: str) -> str:
        s = v.strip().lower()
        valid = {"executive_ops", "compliance_audit", "mitre_posture", "incident_postmortem"}
        if s not in valid:
            raise ValueError(f"Invalid report_type '{v}'. Allowed types: {', '.join(sorted(valid))}")
        return s

    @field_validator("format")
    @classmethod
    def validate_format(cls, v: str) -> str:
        s = v.strip().lower()
        valid = {"json", "csv", "html"}
        if s not in valid:
            raise ValueError(f"Invalid format '{v}'. Allowed formats: {', '.join(sorted(valid))}")
        return s


class GeneratedReportResponse(BaseModel):
    """Summary of a generated and persisted report."""
    id: str
    report_type: str
    title: str
    format: str
    period: str
    summary: str
    file_size_bytes: int
    created_by: str
    created_role: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PaginatedReportsResponse(BaseModel):
    """Paginated list of generated reports."""
    items: List[GeneratedReportResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


# ---------------------------------------------------------------------------
# Integration Connectors (Phase 10.3)
# ---------------------------------------------------------------------------

VALID_CONNECTOR_TYPES = {
    "syslog",
    "webhook",
    "aws_cloudtrail",
    "okta",
    "crowdstrike",
    "azure_sentinel",
    "osquery",
    "generic_json",
}

VALID_CONNECTOR_STATUSES = {"connected", "degraded", "disconnected", "error"}
VALID_CONNECTOR_CATEGORIES = {"cloud", "identity", "edr", "network", "siem"}


class ConnectorResponse(BaseModel):
    """Persistent telemetry integration connector representation."""
    id: str
    name: str
    connector_type: str
    category: str
    status: str
    description: Optional[str] = None
    config: Optional[str] = None
    events_ingested_count: int
    events_per_sec: int
    last_heartbeat_at: Optional[datetime] = None
    last_event_at: Optional[datetime] = None
    error_message: Optional[str] = None
    created_by: str
    created_role: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ConnectorCreateRequest(BaseModel):
    """Payload to provision a new telemetry connector."""
    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., min_length=2, max_length=128)
    connector_type: str = Field(..., pattern="^(syslog|webhook|aws_cloudtrail|okta|crowdstrike|azure_sentinel|osquery|generic_json)$")
    category: Optional[str] = Field("network", pattern="^(cloud|identity|edr|network|siem)$")
    description: Optional[str] = None
    config: Optional[str] = None
    events_per_sec: Optional[int] = Field(0, ge=0)

    @field_validator("name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("Connector name cannot be blank.")
        return s


class ConnectorUpdateRequest(BaseModel):
    """Payload to update an existing connector."""
    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = Field(None, min_length=2, max_length=128)
    status: Optional[str] = Field(None, pattern="^(connected|degraded|disconnected|error)$")
    category: Optional[str] = Field(None, pattern="^(cloud|identity|edr|network|siem)$")
    description: Optional[str] = None
    config: Optional[str] = None
    events_per_sec: Optional[int] = Field(None, ge=0)
    error_message: Optional[str] = None


class ConnectorTestResponse(BaseModel):
    """Result of active connectivity or health ping handshake."""
    connector_id: str
    status: str  # "success" or "failed"
    latency_ms: float
    handshake_status: str
    tested_at: datetime
    details: Dict[str, Any]


class ConnectorIngestRequest(BaseModel):
    """Payload to simulate ingestion of telemetry event through connector."""
    model_config = ConfigDict(extra="forbid")
    source_ip: Optional[str] = Field("198.51.100.45", max_length=64)
    destination_ip: Optional[str] = Field("10.0.0.1", max_length=64)
    port: Optional[int] = Field(443, ge=1, le=65535)
    protocol: Optional[str] = Field("TCP", max_length=16)
    event_type: Optional[str] = Field("Stream Telemetry", max_length=128)
    severity: Optional[str] = Field("medium", pattern="^(critical|high|medium|low)$")
    status: Optional[str] = Field("flagged", pattern="^(blocked|flagged|allowed)$")
    mitre_tactic: Optional[str] = Field(None, max_length=256)
    raw_payload: Optional[str] = None


class ConnectorIngestResponse(BaseModel):
    """Result of telemetry event ingestion via connector."""
    connector_id: str
    event_id: str
    events_ingested_count: int
    ingested_at: datetime
    status: str


class ConnectorsSummaryResponse(BaseModel):
    """List of all connectors with aggregate operational metrics."""
    items: List[ConnectorResponse]
    total: int
    connected_count: int
    degraded_count: int
    disconnected_count: int
    error_count: int
    total_events_ingested: int
    total_events_per_sec: int


# ---------------------------------------------------------------------------
# Global Search & User Preferences (Phase 11, M2)
# ---------------------------------------------------------------------------

VALID_LANDING_PAGES = {
    "overview",
    "events",
    "detection",
    "intelligence",
    "incidents",
    "alerts",
    "reports",
}
VALID_EVENTS_PAGE_SIZES = {10, 25, 50, 100}
VALID_TIMEZONES = {
    "UTC",
    "America/New_York",
    "America/Los_Angeles",
    "Europe/London",
    "Asia/Kolkata",
    "Asia/Tokyo",
}
VALID_REPORT_FORMATS = {"json", "csv", "html"}
VALID_ALERT_SEVERITIES = {"critical", "high", "medium", "low"}


class GlobalSearchItem(BaseModel):
    """Normalized global search hit across SOC entity types."""
    entity_type: str  # incident, event, alert, rule
    id: str
    title: str
    subtitle: str
    severity: Optional[str] = None
    status: Optional[str] = None
    target_page: str  # incidents, events, alerts, detection
    timestamp: Optional[datetime] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GlobalSearchResponse(BaseModel):
    """Grouped global search response backed by live SQLite queries."""
    query: str
    total_results: int
    incidents: List[GlobalSearchItem] = Field(default_factory=list)
    events: List[GlobalSearchItem] = Field(default_factory=list)
    alerts: List[GlobalSearchItem] = Field(default_factory=list)
    detection_rules: List[GlobalSearchItem] = Field(default_factory=list)
    counts: Dict[str, int] = Field(default_factory=dict)


class UserPreferencesResponse(BaseModel):
    """Persisted per-user workspace preferences response."""
    id: str
    user_id: str
    default_landing_page: str
    events_page_size: int
    timezone: str
    default_report_format: str
    alert_min_severity: str
    compact_tables: bool
    auto_refresh_events: bool
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class UserPreferencesUpdateRequest(BaseModel):
    """Validated payload for updating the authenticated user's preferences."""
    model_config = ConfigDict(extra="forbid")

    default_landing_page: Optional[str] = None
    events_page_size: Optional[int] = None
    timezone: Optional[str] = None
    default_report_format: Optional[str] = None
    alert_min_severity: Optional[str] = None
    compact_tables: Optional[bool] = None
    auto_refresh_events: Optional[bool] = None

    @field_validator("default_landing_page")
    @classmethod
    def validate_landing_page(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip().lower()
        if clean not in VALID_LANDING_PAGES:
            raise ValueError(
                f"Invalid default_landing_page '{v}'. Allowed: {', '.join(sorted(VALID_LANDING_PAGES))}"
            )
        return clean

    @field_validator("events_page_size")
    @classmethod
    def validate_events_page_size(cls, v: Optional[int]) -> Optional[int]:
        if v is None:
            return None
        if v not in VALID_EVENTS_PAGE_SIZES:
            raise ValueError(
                f"Invalid events_page_size '{v}'. Allowed: {', '.join(str(x) for x in sorted(VALID_EVENTS_PAGE_SIZES))}"
            )
        return v

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        if clean not in VALID_TIMEZONES:
            raise ValueError(
                f"Invalid timezone '{v}'. Allowed: {', '.join(sorted(VALID_TIMEZONES))}"
            )
        return clean

    @field_validator("default_report_format")
    @classmethod
    def validate_report_format(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip().lower()
        if clean not in VALID_REPORT_FORMATS:
            raise ValueError(
                f"Invalid default_report_format '{v}'. Allowed: {', '.join(sorted(VALID_REPORT_FORMATS))}"
            )
        return clean

    @field_validator("alert_min_severity")
    @classmethod
    def validate_alert_severity(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip().lower()
        if clean not in VALID_ALERT_SEVERITIES:
            raise ValueError(
                f"Invalid alert_min_severity '{v}'. Allowed: {', '.join(sorted(VALID_ALERT_SEVERITIES))}"
            )
        return clean


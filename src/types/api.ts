// CyberShield AI — Backend API Types
// Direct representations of FastAPI / Pydantic schemas in backend/app/schemas.py

export interface HealthApiResponse {
  status: string;
  app_name: string;
  version: string;
  environment: string;
  database_status: string;
  timestamp: string;
}

export interface UserApiResponse {
  id: string;
  username: string;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface LoginRequestPayload {
  username: string;
  password: string;
}

export interface TokenApiResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserApiResponse;
}

export interface LogoutApiResponse {
  status: string;
  message: string;
}

export interface SecurityEventApiResponse {
  id: string;
  timestamp: string;
  source_ip: string;
  source_location?: string | null;
  destination_ip: string;
  port: number;
  protocol: string;
  event_type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'blocked' | 'flagged' | 'allowed';
  mitre_tactic?: string | null;
  raw_payload?: string | null;
  created_at: string;
}

export interface PaginatedEventsApiResponse {
  items: SecurityEventApiResponse[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface EventTrendBucketApiResponse {
  bucket_start: string;
  bucket_end: string;
  total_events: number;
  flagged_events: number;
  blocked_events: number;
}

export interface EventTrendApiResponse {
  hours: number;
  bucket_hours: number;
  window_start: string;
  window_end: string;
  total_events: number;
  flagged_events: number;
  blocked_events: number;
  buckets: EventTrendBucketApiResponse[];
}

export interface DetectionRuleApiResponse {
  id: string;
  code: string;
  name: string;
  category: string;
  mitre_id: string;
  mitre_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'active' | 'disabled' | 'testing';
  threshold: string;
  description: string;
  triggers_count: number;
  created_at: string;
}

export interface IncidentNoteApiResponse {
  id: string;
  incident_id: string;
  author_name: string;
  author_role: string;
  content: string;
  note_type: string;
  created_at: string;
}

export interface IncidentApiResponse {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'new' | 'investigating' | 'contained' | 'resolved' | 'false-positive' | 'false_positive';
  assignee_name?: string | null;
  assignee_role?: string | null;
  affected_asset: string;
  events_count: number;
  mitre_tactic?: string | null;
  summary: string;
  created_at: string;
  updated_at: string;
  notes?: IncidentNoteApiResponse[];
}

export interface PaginatedIncidentsApiResponse {
  items: IncidentApiResponse[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface IncidentStatusUpdatePayload {
  status: string;
  reason?: string;
  operator?: string;
  role?: string;
}

export interface IncidentNoteCreatePayload {
  content: string;
  author_name?: string;
  author_role?: string;
}

export type IncidentStatsApiResponse = Record<string, number>;

export interface AuditLogApiResponse {
  id: string;
  operator: string;
  role: string;
  action: string;
  target: string;
  ip_address: string;
  status: 'SUCCESS' | 'DENIED' | 'FLAGGED';
  verification_hash: string;
  timestamp: string;
}

export interface PaginatedAuditApiResponse {
  items: AuditLogApiResponse[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

// Query Parameter Interfaces
export interface EventQueryParams {
  page?: number;
  pageSize?: number;
  severity?: string;
  status?: string;
  search?: string;
}

export interface RuleQueryParams {
  severity?: string;
  status?: string;
}

export interface IncidentQueryParams {
  severity?: string;
  status?: string;
  search?: string;
  sortBy?: 'created_at' | 'updated_at' | 'events_count' | 'severity' | 'title';
  sortOrder?: 'asc' | 'desc';
  page?: number;
  pageSize?: number;
}

export interface AuditQueryParams {
  page?: number;
  pageSize?: number;
  operator?: string;
  action?: string;
  target?: string;
  search?: string;
}

export interface EventIngestRequestPayload {
  source_ip: string;
  destination_ip: string;
  port: number;
  protocol: string;
  event_type: string;
  severity?: 'critical' | 'high' | 'medium' | 'low';
  status?: 'blocked' | 'flagged' | 'allowed';
  source_location?: string;
  mitre_tactic?: string;
  raw_payload?: Record<string, unknown> | string;
  timestamp?: string;
}

export interface DetectionMatch {
  rule_id: string;
  rule_code: string;
  rule_name: string;
  severity: string;
  mitre_id: string;
  mitre_name: string;
  reason: string;
}

export interface EventIngestApiResponse {
  status: string;
  event: SecurityEventApiResponse;
  matched_rules: DetectionMatch[];
  incident_created?: IncidentApiResponse | null;
  audit_logged: boolean;
}

export interface UserCreatePayload {
  username: string;
  email: string;
  password: string;
  full_name?: string;
  role: 'admin' | 'security_analyst' | 'viewer';
  is_active?: boolean;
}

export interface UserUpdatePayload {
  full_name?: string;
  email?: string;
  role?: 'admin' | 'security_analyst' | 'viewer';
  is_active?: boolean;
}

export interface UserPasswordResetPayload {
  new_password: string;
}

export interface ForgotPasswordPayload {
  email: string;
}

export interface ResetPasswordWithTokenPayload {
  token: string;
  new_password: string;
}

export interface AcceptInvitePayload {
  token: string;
  password: string;
  full_name?: string;
}

export interface DemoEmailPreview {
  to_email: string;
  subject: string;
  body: string;
  action_url: string;
  notice: string;
}

export interface ActionTokenMessageResponse {
  status: string;
  message: string;
  demo_mode?: boolean;
  demo_email?: DemoEmailPreview | null;
}

export interface InvitationDispatchResponse {
  status: string;
  message: string;
  email: string;
  expires_at: string;
  demo_mode?: boolean;
  demo_email?: DemoEmailPreview | null;
}

export interface UserQueryParams {
  role?: string;
  is_active?: boolean;
}

export interface DetectionRuleCreatePayload {
  code: string;
  name: string;
  category: string;
  mitre_id: string;
  mitre_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status?: 'active' | 'disabled' | 'testing';
  threshold: string;
  description: string;
}

export interface DetectionRuleUpdatePayload {
  name?: string;
  category?: string;
  mitre_id?: string;
  mitre_name?: string;
  severity?: 'critical' | 'high' | 'medium' | 'low';
  status?: 'active' | 'disabled' | 'testing';
  threshold?: string;
  description?: string;
}

export interface ThreatIndicatorApiResponse {
  id: string;
  indicator_type: 'ip' | 'domain' | 'hash' | 'cve';
  value: string;
  threat_score: number;
  adversary?: string | null;
  confidence: 'Confirmed' | 'High' | 'Medium' | 'Low';
  status: 'active' | 'monitoring' | 'blocked' | 'retired';
  source: string;
  tags?: string | null;
  description?: string | null;
  created_at: string;
  last_seen_at?: string | null;
}

export interface PaginatedThreatIndicatorsApiResponse {
  items: ThreatIndicatorApiResponse[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  is_simulated: boolean;
}

export interface ThreatIntelligenceLookupApiResponse {
  query: string;
  found: boolean;
  indicator?: ThreatIndicatorApiResponse | null;
  reputation_summary: string;
  is_simulated: boolean;
}

export interface ThreatIndicatorQueryParams {
  page?: number;
  pageSize?: number;
  indicatorType?: string;
  status?: string;
  search?: string;
}

export interface ThreatIndicatorCreatePayload {
  indicator_type: 'ip' | 'domain' | 'hash' | 'cve';
  value: string;
  threat_score?: number;
  adversary?: string;
  confidence?: 'Confirmed' | 'High' | 'Medium' | 'Low';
  status?: 'active' | 'monitoring' | 'blocked' | 'retired';
  source?: string;
  tags?: string;
  description?: string;
}

export interface ThreatIndicatorUpdatePayload {
  status?: 'active' | 'monitoring' | 'blocked' | 'retired';
  threat_score?: number;
  confidence?: 'Confirmed' | 'High' | 'Medium' | 'Low';
  description?: string;
}

// ---------------------------------------------------------------------------
// AI Analysis (Rule-Based Security Analysis Engine) API Types
// ---------------------------------------------------------------------------

export interface AIRiskAssessment {
  severity: string;
  risk_level: string;
  risk_description: string;
  priority: string;
  status: string;
  correlated_events: number;
}

export interface AIMitreMapping {
  technique_id: string;
  technique_name: string;
  source: string;
}

export interface AITimelineEntry {
  timestamp: string;
  event: string;
  detail: string;
}

export interface AIEventCitation {
  event_id: string;
  timestamp?: string | null;
  event_type: string;
  source_ip: string;
  severity: string;
}

export interface AIIndicatorCitation {
  indicator_id: string;
  type: string;
  value: string;
  threat_score: number;
  adversary?: string | null;
}

export interface AIEvidenceCitations {
  related_events_count: number;
  related_events: AIEventCitation[];
  related_indicators_count: number;
  related_indicators: AIIndicatorCitation[];
  investigation_notes_count: number;
}

export interface AIIncidentAnalysisResponse {
  analysis_type: string;
  incident_id: string;
  generated_at: string;
  executive_summary: string;
  risk_assessment: AIRiskAssessment;
  affected_assets: string[];
  mitre_mapping: AIMitreMapping[];
  timeline: AITimelineEntry[];
  evidence_citations: AIEvidenceCitations;
  recommended_actions: string[];
  disclaimer: string;
}

export interface AIThreatAssessment {
  severity: string;
  risk_level: string;
  risk_description: string;
  event_type: string;
  source_ip: string;
  destination_ip: string;
  port: number;
  protocol: string;
  status: string;
  mitre_tactic: string;
}

export interface AIEventMatchingRule {
  rule_id: string;
  code: string;
  name: string;
  severity: string;
  mitre_id: string;
  mitre_name: string;
  description: string;
}

export interface AIEventIndicator {
  indicator_id: string;
  type: string;
  value: string;
  threat_score: number;
  adversary?: string | null;
  confidence?: string | null;
}

export interface AIEventRelatedIncident {
  incident_id: string;
  title: string;
  severity: string;
  status: string;
}

export interface AIEventAnalysisResponse {
  analysis_type: string;
  event_id: string;
  generated_at: string;
  event_context: string;
  threat_assessment: AIThreatAssessment;
  matching_rules: AIEventMatchingRule[];
  related_indicators: AIEventIndicator[];
  related_incidents: AIEventRelatedIncident[];
  suggested_next_steps: string[];
  disclaimer: string;
}

export interface AIPlaybookSteps {
  containment: string[];
  investigation: string[];
  eradication: string[];
  recovery: string[];
}

export interface InvestigationPlaybookResponse {
  analysis_type: string;
  generated_at: string;
  rule_code: string;
  rule_name: string;
  description: string;
  mitre_id: string;
  mitre_name: string;
  rule_status: string;
  total_triggers: number;
  playbook_steps: AIPlaybookSteps;
  disclaimer: string;
}

export interface AIQuickQueryPayload {
  query: string;
}

export interface AIQuickQueryCitation {
  entity_type: string;
  entity_id: string;
  label: string;
  detail?: string | null;
}

export interface AIQuickQueryResponse {
  analysis_type: string;
  query: string;
  intent: string;
  supported: boolean;
  answer: string;
  citations: AIQuickQueryCitation[];
  supported_topics: string[];
  generated_at: string;
  disclaimer: string;
}

// ---------------------------------------------------------------------------
// Phase 09 Step 2: MITRE ATT&CK Enterprise Coverage Matrix
// ---------------------------------------------------------------------------

export interface MitreRuleSummary {
  rule_id: string;
  rule_code: string;
  rule_name: string;
  severity: string;
  status: string;
}

export interface MitreTechniqueCoverage {
  technique_id: string;
  technique_name: string;
  tactic_id: string;
  is_covered: boolean;
  active_rules_count: number;
  mapped_rules: MitreRuleSummary[];
  observed_incidents_count: number;
  mapping_rationale?: string;
}

export interface MitreTacticCoverage {
  tactic_id: string;
  tactic_name: string;
  description: string;
  is_covered: boolean;
  mapped_rules_count: number;
  observed_incidents_count: number;
  techniques: MitreTechniqueCoverage[];
}

export interface MitreMatrixSummary {
  total_tactics: number;
  covered_tactics: number;
  total_techniques_catalog: number;
  mapped_techniques_count: number;
  overall_coverage_pct: number;
  total_active_rules: number;
  total_observed_incidents: number;
  disclaimer: string;
}

export interface MitreMatrixResponse {
  matrix_type: string;
  generated_at: string;
  summary: MitreMatrixSummary;
  tactics: MitreTacticCoverage[];
}

// ---------------------------------------------------------------------------
// Phase 09 Step 3: Detection Rule Simulator & Sigma Export
// ---------------------------------------------------------------------------

export interface SimulationMatchedEvent {
  event_id: string;
  event_type: string;
  source_ip: string;
  severity: string;
  timestamp: string;
}

export interface SimulationResult {
  rule_id: string;
  rule_code: string;
  events_scanned: number;
  match_count: number;
  matched_events: SimulationMatchedEvent[];
  conditions_evaluated: string[];
  unsupported_conditions: string[];
  is_full_simulation: boolean;
  evaluation_notes: string;
  disclaimer: string;
}

export interface SigmaExportResponse {
  rule_id: string;
  rule_code: string;
  sigma_yaml: string;
  export_notes: string;
  disclaimer: string;
}

// ---------------------------------------------------------------------------
// Phase 09 Step 4: Forensic Evidence Packet Generator
// ---------------------------------------------------------------------------

export interface ExporterInfo {
  username: string;
  full_name: string;
  role: string;
}

export interface PacketIntegrityInfo {
  algorithm: string;
  digest: string;
  canonicalization: string;
  verified_at: string;
  disclaimer: string;
}

export interface TimelineEntry {
  timestamp: string | null;
  event_type: string;
  entry_id: string;
  description: string;
  metadata?: Record<string, unknown>;
}

export interface EvidenceMetadata {
  association_methods: Record<string, string>;
  limitations: string[];
  export_audit_policy: string;
}

export interface ForensicEvidencePacket {
  packet_id: string;
  export_timestamp: string;
  exporter: ExporterInfo;
  incident: Record<string, unknown>;
  timeline: TimelineEntry[];
  security_events: Record<string, unknown>[];
  detection_rules: Record<string, unknown>[];
  threat_indicators: Record<string, unknown>[];
  investigation_notes: Record<string, unknown>[];
  audit_trail: Record<string, unknown>[];
  evidence_metadata: EvidenceMetadata;
  package_integrity: PacketIntegrityInfo;
}

// ---------------------------------------------------------------------------
// Phase 09 Step 5: Structured Playbook Task Completion
// ---------------------------------------------------------------------------

export interface PlaybookStepCompletionPayload {
  step_id: string;
  category: 'containment' | 'investigation' | 'eradication' | 'recovery' | string;
  step_description: string;
  verification_notes: string;
}

export interface PlaybookStepActor {
  username: string;
  full_name: string;
  role: string;
}

export interface PlaybookStepCompletionResponse {
  incident_id: string;
  step_id: string;
  category: string;
  step_description: string;
  verification_notes: string;
  note_id: string;
  completed_at: string;
  actor: PlaybookStepActor;
  remediation_status: string;
  is_automated: boolean;
  disclaimer: string;
}

// ---------------------------------------------------------------------------
// Alert Notifications Types (Phase 10, Step 1)
// ---------------------------------------------------------------------------

export interface AlertNotificationApiResponse {
  id: string;
  incident_id: string | null;
  rule_code: string | null;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  channel: string;
  status: 'dispatched' | 'pending' | 'acknowledged' | 'muted' | 'resolved';
  target_asset: string;
  summary: string;
  payload_json: string | null;
  dispatched_at: string;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  acknowledged_role: string | null;
  silence_reason: string | null;
  silenced_until: string | null;
  created_at: string;
}

export interface PaginatedAlertsApiResponse {
  items: AlertNotificationApiResponse[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface ChannelSummaryApiResponse {
  channel: string;
  total_count: number;
  active_count: number;
}

export interface AlertSummaryApiResponse {
  total_alerts: number;
  active_alerts: number;
  acknowledged_alerts: number;
  muted_alerts: number;
  resolved_alerts: number;
  by_channel: ChannelSummaryApiResponse[];
  by_severity: Record<string, number>;
  rate_limiter_active: boolean;
}

export interface AlertAcknowledgePayload {
  note?: string;
}

export interface AlertSilencePayload {
  silence_duration_minutes: number;
  reason: string;
}

// ---------------------------------------------------------------------------
// SOC Metrics & Report Generation Types (Phase 10, Step 2)
// ---------------------------------------------------------------------------

export interface MetricDefinitionApiResponse {
  name: string;
  unit: string;
  definition: string;
  trustworthy_source: string;
  sample_count: number;
  status: 'available' | 'unavailable';
}

export interface TargetedAssetApiResponse {
  asset: string;
  count: number;
  highest_severity: 'critical' | 'high' | 'medium' | 'low';
}

export interface AnalystResolutionStatApiResponse {
  analyst: string;
  resolved_count: number;
}

export interface SOCMetricsApiResponse {
  total_incidents: number;
  active_incidents: number;
  resolved_incidents: number;
  mttd_minutes: number | null;
  mttd_seconds: number | null;
  mttd_sample_count: number;
  mttd_status: 'available' | 'unavailable';
  mttc_minutes: number | null;
  mttc_seconds: number | null;
  mttc_sample_count: number;
  mttc_status: 'available' | 'unavailable';
  mttr_minutes: number | null;
  mttr_seconds: number | null;
  mttr_sample_count: number;
  mttr_status: 'available' | 'unavailable';
  severity_breakdown: Record<string, number>;
  status_breakdown: Record<string, number>;
  top_targeted_assets: TargetedAssetApiResponse[];
  analyst_resolution_stats: AnalystResolutionStatApiResponse[];
  definitions: Record<string, MetricDefinitionApiResponse>;
  generated_at: string;
}

export interface GeneratedReportApiResponse {
  id: string;
  report_type: 'executive_ops' | 'compliance_audit' | 'mitre_posture' | 'incident_postmortem' | string;
  title: string;
  format: 'json' | 'csv' | 'html' | string;
  period: string;
  summary: string;
  file_size_bytes: number;
  created_by: string;
  created_role: string;
  created_at: string;
}

export interface PaginatedReportsApiResponse {
  items: GeneratedReportApiResponse[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface ReportGeneratePayload {
  report_type: 'executive_ops' | 'compliance_audit' | 'mitre_posture' | 'incident_postmortem';
  format: 'json' | 'csv' | 'html';
  incident_id?: string;
}

// ---------------------------------------------------------------------------
// Telemetry Connectors (Phase 10.3)
// ---------------------------------------------------------------------------

export type ConnectorType =
  | 'syslog'
  | 'webhook'
  | 'aws_cloudtrail'
  | 'okta'
  | 'crowdstrike'
  | 'azure_sentinel'
  | 'osquery'
  | 'generic_json';

export type ConnectorStatus = 'connected' | 'degraded' | 'disconnected' | 'error';
export type ConnectorCategory = 'cloud' | 'identity' | 'edr' | 'network' | 'siem';

export interface ConnectorApiResponse {
  id: string;
  name: string;
  connector_type: ConnectorType | string;
  category: ConnectorCategory | string;
  status: ConnectorStatus | string;
  description?: string | null;
  config?: string | null;
  events_ingested_count: number;
  events_per_sec: number;
  last_heartbeat_at?: string | null;
  last_event_at?: string | null;
  error_message?: string | null;
  created_by: string;
  created_role: string;
  created_at: string;
  updated_at: string;
}

export interface ConnectorCreatePayload {
  name: string;
  connector_type: ConnectorType | string;
  category?: ConnectorCategory | string;
  description?: string;
  config?: string;
  events_per_sec?: number;
}

export interface ConnectorUpdatePayload {
  name?: string;
  status?: ConnectorStatus | string;
  category?: ConnectorCategory | string;
  description?: string;
  config?: string;
  events_per_sec?: number;
  error_message?: string;
}

export interface ConnectorTestApiResponse {
  connector_id: string;
  status: 'success' | 'failed' | string;
  latency_ms: number;
  handshake_status: string;
  tested_at: string;
  details: Record<string, unknown>;
}

export interface ConnectorIngestPayload {
  source_ip?: string;
  destination_ip?: string;
  port?: number;
  protocol?: string;
  event_type?: string;
  severity?: 'critical' | 'high' | 'medium' | 'low';
  status?: 'blocked' | 'flagged' | 'allowed';
  mitre_tactic?: string;
  raw_payload?: string;
}

export interface ConnectorIngestApiResponse {
  connector_id: string;
  event_id: string;
  events_ingested_count: number;
  ingested_at: string;
  status: string;
}

export interface ConnectorsSummaryApiResponse {
  items: ConnectorApiResponse[];
  total: number;
  connected_count: number;
  degraded_count: number;
  disconnected_count: number;
  error_count: number;
  total_events_ingested: number;
  total_events_per_sec: number;
}

// ---------------------------------------------------------------------------
// Global Search & User Preferences (Phase 11, M2)
// ---------------------------------------------------------------------------

export interface GlobalSearchItemApiResponse {
  entity_type: 'incident' | 'event' | 'alert' | 'rule' | string;
  id: string;
  title: string;
  subtitle: string;
  severity?: 'critical' | 'high' | 'medium' | 'low' | string | null;
  status?: string | null;
  target_page: 'incidents' | 'events' | 'alerts' | 'detection' | string;
  timestamp?: string | null;
  metadata?: Record<string, unknown>;
}

export interface GlobalSearchApiResponse {
  query: string;
  total_results: number;
  incidents: GlobalSearchItemApiResponse[];
  events: GlobalSearchItemApiResponse[];
  alerts: GlobalSearchItemApiResponse[];
  detection_rules: GlobalSearchItemApiResponse[];
  counts: Record<string, number>;
}

export type PreferredLandingPage =
  | 'overview'
  | 'events'
  | 'detection'
  | 'intelligence'
  | 'incidents'
  | 'alerts'
  | 'reports';

export type PreferredTimezone =
  | 'UTC'
  | 'America/New_York'
  | 'America/Los_Angeles'
  | 'Europe/London'
  | 'Asia/Kolkata'
  | 'Asia/Tokyo';

export interface UserPreferencesApiResponse {
  id: string;
  user_id: string;
  default_landing_page: PreferredLandingPage;
  events_page_size: 10 | 25 | 50 | 100 | number;
  timezone: PreferredTimezone | string;
  default_report_format: 'json' | 'csv' | 'html';
  alert_min_severity: 'critical' | 'high' | 'medium' | 'low';
  compact_tables: boolean;
  auto_refresh_events: boolean;
  updated_at: string;
}

export interface UserPreferencesUpdatePayload {
  default_landing_page?: PreferredLandingPage;
  events_page_size?: 10 | 25 | 50 | 100;
  timezone?: PreferredTimezone | string;
  default_report_format?: 'json' | 'csv' | 'html';
  alert_min_severity?: 'critical' | 'high' | 'medium' | 'low';
  compact_tables?: boolean;
  auto_refresh_events?: boolean;
}

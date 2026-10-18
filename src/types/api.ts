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
  role?: 'admin' | 'security_analyst' | 'viewer';
  is_active?: boolean;
}

export interface UserPasswordResetPayload {
  new_password: string;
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

/**
 * CyberShield AI — Centralized REST API Client
 *
 * Handles HTTP requests to the FastAPI backend, provides typed error handling,
 * supports AbortController cancellation to avoid race conditions,
 * and maps raw backend responses into UI-ready models.
 */

import type {
  HealthApiResponse,
  UserApiResponse,
  LoginRequestPayload,
  TokenApiResponse,
  LogoutApiResponse,
  SecurityEventApiResponse,
  PaginatedEventsApiResponse,
  EventTrendApiResponse,
  DetectionRuleApiResponse,
  IncidentApiResponse,
  IncidentNoteApiResponse,
  IncidentStatsApiResponse,
  IncidentStatusUpdatePayload,
  IncidentNoteCreatePayload,
  PaginatedIncidentsApiResponse,
  AuditLogApiResponse,
  PaginatedAuditApiResponse,
  EventQueryParams,
  RuleQueryParams,
  IncidentQueryParams,
  AuditQueryParams,
  EventIngestRequestPayload,
  EventIngestApiResponse,
  UserCreatePayload,
  UserUpdatePayload,
  UserPasswordResetPayload,
  ForgotPasswordPayload,
  ResetPasswordWithTokenPayload,
  AcceptInvitePayload,
  ActionTokenMessageResponse,
  InvitationDispatchResponse,
  UserQueryParams,
  DetectionRuleCreatePayload,
  DetectionRuleUpdatePayload,
  ThreatIndicatorApiResponse,
  PaginatedThreatIndicatorsApiResponse,
  ThreatIntelligenceLookupApiResponse,
  ThreatIndicatorQueryParams,
  ThreatIndicatorCreatePayload,
  ThreatIndicatorUpdatePayload,
  AIIncidentAnalysisResponse,
  AIEventAnalysisResponse,
  InvestigationPlaybookResponse,
  AIQuickQueryPayload,
  AIQuickQueryResponse,
  MitreMatrixResponse,
  SimulationResult,
  SigmaExportResponse,
  ForensicEvidencePacket,
  PlaybookStepCompletionPayload,
  PlaybookStepCompletionResponse,
  AlertNotificationApiResponse,
  PaginatedAlertsApiResponse,
  AlertSummaryApiResponse,
  AlertAcknowledgePayload,
  AlertSilencePayload,
  SOCMetricsApiResponse,
  GeneratedReportApiResponse,
  PaginatedReportsApiResponse,
  ReportGeneratePayload,
  ConnectorApiResponse,
  ConnectorCreatePayload,
  ConnectorUpdatePayload,
  ConnectorTestApiResponse,
  ConnectorIngestPayload,
  ConnectorIngestApiResponse,
  ConnectorsSummaryApiResponse,
  GlobalSearchApiResponse,
  UserPreferencesApiResponse,
  UserPreferencesUpdatePayload,
} from '../types/api';


import type {
  SecurityEvent,
  DetectionRule,
  Incident,
  IncidentNote,
  AuditLogEntry,
  AuthUser,
  IntelligenceIOC,
} from '../types';


// Read from Vite environment with safe local default fallback
export const API_BASE_URL = (
  (import.meta.env?.VITE_API_BASE_URL as string | undefined) || 'http://localhost:8000'
).replace(/\/+$/, '');

// ---------------------------------------------------------------------------
// Authentication Token State
// ---------------------------------------------------------------------------
let authToken: string | null = null;
try {
  if (typeof window !== 'undefined' && window.localStorage) {
    authToken = localStorage.getItem('cybershield_token');
  }
} catch {
  // localStorage unavailable in certain test environments
}

export function setAuthToken(token: string | null): void {
  authToken = token;
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      if (token) {
        localStorage.setItem('cybershield_token', token);
      } else {
        localStorage.removeItem('cybershield_token');
      }
    }
  } catch {
    // Ignore storage errors
  }
}

export function getAuthToken(): string | null {
  return authToken;
}

type UnauthorizedListener = () => void;
let unauthorizedListener: UnauthorizedListener | null = null;

export function onUnauthorized(listener: UnauthorizedListener): void {
  unauthorizedListener = listener;
}

export class ApiClientError extends Error {
  public status: number;
  public details?: unknown;

  constructor(message: string, status = 0, details?: unknown) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.details = details;
  }
}

/**
 * Core generic fetch wrapper with timeout, JSON parsing, and HTTP error normalization.
 */
async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const url = `${API_BASE_URL}${endpoint.startsWith('/') ? endpoint : `/${endpoint}`}`;

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };

  if (authToken) {
    headers['Authorization'] = `Bearer ${authToken}`;
  }

  try {
    const response = await fetch(url, {
      ...options,
      headers,
    });

    if (!response.ok) {
      // If server returns 401 on an authenticated call, invalidate token and trigger callback
      if (response.status === 401 && !endpoint.includes('/api/auth/login')) {
        setAuthToken(null);
        if (unauthorizedListener) {
          unauthorizedListener();
        }
      }

      let errorDetail = `HTTP ${response.status} ${response.statusText}`;
      let parsedDetail: unknown = null;
      try {
        const errorJson = await response.json();
        parsedDetail = errorJson;
        if (errorJson && typeof errorJson === 'object' && 'detail' in errorJson) {
          errorDetail = String(errorJson.detail);
        }
      } catch {
        // Response was not JSON
      }
      throw new ApiClientError(errorDetail, response.status, parsedDetail);
    }

    return (await response.json()) as T;
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err; // Allow callers to handle cancellation
    }
    const message =
      err instanceof Error
        ? err.message
        : 'Failed to connect to CyberShield backend. Please verify FastAPI is running.';
    throw new ApiClientError(message, 0, err);
  }
}

// ---------------------------------------------------------------------------
// Adapters: Map backend snake_case schemas to frontend camelCase models
// ---------------------------------------------------------------------------

export function mapSecurityEvent(item: SecurityEventApiResponse): SecurityEvent {
  let parsedPayload: Record<string, unknown> = {};
  if (item.raw_payload) {
    try {
      parsedPayload = JSON.parse(item.raw_payload) as Record<string, unknown>;
    } catch {
      parsedPayload = { raw: item.raw_payload };
    }
  }

  // Format ISO timestamp to readable date/time string
  let displayTimestamp = item.timestamp;
  try {
    const date = new Date(item.timestamp);
    if (!isNaN(date.getTime())) {
      displayTimestamp = date.toISOString().replace('T', ' ').substring(0, 19);
    }
  } catch {
    // Keep raw string on format failure
  }

  return {
    id: item.id,
    timestamp: displayTimestamp,
    sourceIp: item.source_ip,
    sourceLocation: item.source_location || 'Unknown',
    destinationIp: item.destination_ip,
    port: item.port,
    protocol: (item.protocol || 'TCP') as SecurityEvent['protocol'],
    eventType: item.event_type,
    severity: item.severity,
    status: item.status,
    mitreTactic: item.mitre_tactic || 'Unassigned',
    rawPayload: parsedPayload,
  };
}

export function mapDetectionRule(item: DetectionRuleApiResponse): DetectionRule {
  let displayCreated = item.created_at;
  try {
    const date = new Date(item.created_at);
    if (!isNaN(date.getTime())) {
      displayCreated = date.toISOString().replace('T', ' ').substring(0, 19);
    }
  } catch {
    // fallback
  }

  return {
    id: item.id,
    code: item.code,
    name: item.name,
    category: item.category,
    mitreId: item.mitre_id,
    mitreName: item.mitre_name,
    severity: item.severity,
    status: item.status,
    threshold: item.threshold,
    description: item.description,
    triggersCount: item.triggers_count || 0,
    lastTriggered: displayCreated,
  };
}

export function mapIncidentNote(item: IncidentNoteApiResponse): IncidentNote {
  let displayCreated = item.created_at;
  try {
    const cDate = new Date(item.created_at);
    if (!isNaN(cDate.getTime())) displayCreated = cDate.toISOString().replace('T', ' ').substring(0, 19);
  } catch {
    // fallback
  }

  return {
    id: item.id,
    incidentId: item.incident_id,
    authorName: item.author_name,
    authorRole: item.author_role,
    content: item.content,
    noteType: (item.note_type as 'investigation_note' | 'status_change') || 'investigation_note',
    createdAt: displayCreated,
  };
}

export function normalizeIncidentStatus(rawStatus: string): Incident['status'] {
  const normalized = rawStatus.trim().toLowerCase().replace(/-/g, '_');
  if (
    normalized === 'new' ||
    normalized === 'investigating' ||
    normalized === 'contained' ||
    normalized === 'resolved' ||
    normalized === 'false_positive'
  ) {
    return normalized;
  }
  return 'new';
}

export function mapIncident(item: IncidentApiResponse): Incident {
  let displayCreated = item.created_at;
  let displayUpdated = item.updated_at;
  try {
    const cDate = new Date(item.created_at);
    if (!isNaN(cDate.getTime())) displayCreated = cDate.toISOString().replace('T', ' ').substring(0, 19);
    const uDate = new Date(item.updated_at);
    if (!isNaN(uDate.getTime())) displayUpdated = uDate.toISOString().replace('T', ' ').substring(0, 19);
  } catch {
    // fallback
  }

  const assigneeName = item.assignee_name || 'Unassigned';
  const initials = assigneeName
    .split(' ')
    .map((w) => w[0])
    .join('')
    .toUpperCase()
    .slice(0, 2);

  return {
    id: item.id,
    title: item.title,
    severity: item.severity,
    status: normalizeIncidentStatus(item.status),
    assignee: {
      name: assigneeName,
      avatar: initials || '?',
      role: item.assignee_role || 'SOC Tier 1',
    },
    createdAt: displayCreated,
    updatedAt: displayUpdated,
    eventsCount: item.events_count || 0,
    mitreTactic: item.mitre_tactic || 'Unassigned',
    affectedAsset: item.affected_asset,
    summary: item.summary,
    notes: (item.notes || []).map(mapIncidentNote),
  };
}

export function mapAuditLog(item: AuditLogApiResponse): AuditLogEntry {
  let displayTimestamp = item.timestamp;
  try {
    const date = new Date(item.timestamp);
    if (!isNaN(date.getTime())) {
      displayTimestamp = date.toISOString().replace('T', ' ').substring(0, 19);
    }
  } catch {
    // fallback
  }

  return {
    id: item.id,
    timestamp: displayTimestamp,
    operator: item.operator,
    role: item.role,
    action: item.action,
    target: item.target,
    ipAddress: item.ip_address,
    status: item.status,
    verificationHash: item.verification_hash,
  };
}

export function mapUser(item: UserApiResponse): AuthUser {
  return {
    id: item.id,
    username: item.username,
    email: item.email,
    fullName: item.full_name || item.username,
    role: item.role,
    isActive: item.is_active,
    lastLoginAt: item.last_login_at || null,
    createdAt: item.created_at,
  };
}

export function mapThreatIndicator(res: ThreatIndicatorApiResponse): IntelligenceIOC {
  const tagsList = res.tags
    ? res.tags.split(',').map((t) => t.trim()).filter(Boolean)
    : [];

  let formattedLastSeen = 'Recently';
  if (res.last_seen_at) {
    try {
      const dt = new Date(res.last_seen_at);
      if (!isNaN(dt.getTime())) {
        formattedLastSeen = dt.toLocaleTimeString();
      }
    } catch {
      // fallback
    }
  }

  return {
    id: res.id,
    type: res.indicator_type,
    indicator: res.value,
    threatScore: res.threat_score,
    adversary: res.adversary || 'Unknown Threat Actor',
    confidence: res.confidence,
    lastSeen: formattedLastSeen,
    status: res.status,
    tags: tagsList,
  };
}


// ---------------------------------------------------------------------------
// API Methods
// ---------------------------------------------------------------------------

export const api = {
  /**
   * Authenticate analyst credentials and store issued JWT session token.
   */
  async login(payload: LoginRequestPayload, signal?: AbortSignal): Promise<TokenApiResponse> {
    const res = await request<TokenApiResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    });
    setAuthToken(res.access_token);
    return res;
  },

  /**
   * Terminate active analyst session and invalidate JWT token on backend.
   */
  async logout(signal?: AbortSignal): Promise<LogoutApiResponse> {
    try {
      const res = await request<LogoutApiResponse>('/api/auth/logout', {
        method: 'POST',
        signal,
      });
      return res;
    } finally {
      setAuthToken(null);
    }
  },

  /**
   * Retrieve active authenticated identity profile from backend.
   */
  async getMe(signal?: AbortSignal): Promise<UserApiResponse> {
    return request<UserApiResponse>('/api/auth/me', { signal });
  },

  /**
   * Register a new operator/analyst account.
   */
  async register(
    payload: { username: string; email: string; password: string; full_name?: string; role?: string },
    signal?: AbortSignal
  ): Promise<UserApiResponse> {
    return request<UserApiResponse>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    });
  },

  /**
   * Check backend application and database connectivity.
   */
  async getHealth(signal?: AbortSignal): Promise<HealthApiResponse> {
    return request<HealthApiResponse>('/api/health', { signal });
  },

  /**
   * Ingest a new security event and evaluate deterministic detection rules.
   */
  async ingestEvent(
    payload: EventIngestRequestPayload,
    signal?: AbortSignal
  ): Promise<EventIngestApiResponse> {
    return request<EventIngestApiResponse>('/api/events/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    });
  },

  /**
   * Get paginated security events with optional filters.
   */
  async getEvents(
    params: EventQueryParams = {},
    signal?: AbortSignal
  ): Promise<PaginatedEventsApiResponse> {
    const searchParams = new URLSearchParams();
    if (params.page !== undefined) searchParams.set('page', String(params.page));
    if (params.pageSize !== undefined) searchParams.set('page_size', String(params.pageSize));
    if (params.severity && params.severity !== 'all') searchParams.set('severity', params.severity);
    if (params.status && params.status !== 'all') searchParams.set('status', params.status);
    if (params.search && params.search.trim()) searchParams.set('search', params.search.trim());

    const qs = searchParams.toString();
    const endpoint = `/api/events${qs ? `?${qs}` : ''}`;
    return request<PaginatedEventsApiResponse>(endpoint, { signal });
  },

  /**
   * Get two-hour UTC aggregated event trend counts from SQLite.
   */
  async getEventTrend(hours = 24, signal?: AbortSignal): Promise<EventTrendApiResponse> {
    const params = new URLSearchParams({ hours: String(hours) });
    return request<EventTrendApiResponse>(`/api/events/trend?${params.toString()}`, { signal });
  },

  /**
   * Get single security event details.
   */
  async getEventById(id: string, signal?: AbortSignal): Promise<SecurityEventApiResponse> {
    return request<SecurityEventApiResponse>(`/api/events/${encodeURIComponent(id)}`, { signal });
  },

  /**
   * Get all deterministic threat detection rules.
   */
  async getDetectionRules(
    params: RuleQueryParams = {},
    signal?: AbortSignal
  ): Promise<DetectionRuleApiResponse[]> {
    const searchParams = new URLSearchParams();
    if (params.severity && params.severity !== 'all') searchParams.set('severity', params.severity);
    if (params.status && params.status !== 'all') searchParams.set('status', params.status);

    const qs = searchParams.toString();
    const endpoint = `/api/detection-rules${qs ? `?${qs}` : ''}`;
    return request<DetectionRuleApiResponse[]>(endpoint, { signal });
  },

  /**
   * Get single detection rule by ID.
   */
  async getDetectionRuleById(id: string, signal?: AbortSignal): Promise<DetectionRuleApiResponse> {
    return request<DetectionRuleApiResponse>(`/api/detection-rules/${encodeURIComponent(id)}`, {
      signal,
    });
  },

  /**
   * Get all security incidents with optional filters.
   * Unwraps response items for backward-compatible array callers.
   */
  async getIncidents(
    params: IncidentQueryParams = {},
    signal?: AbortSignal
  ): Promise<IncidentApiResponse[]> {
    const searchParams = new URLSearchParams();
    if (params.severity && params.severity !== 'all') searchParams.set('severity', params.severity);
    if (params.status && params.status !== 'all') searchParams.set('status', params.status);
    if (params.search && params.search.trim()) searchParams.set('search', params.search.trim());
    if (params.sortBy) searchParams.set('sort_by', params.sortBy);
    if (params.sortOrder) searchParams.set('sort_order', params.sortOrder);
    if (params.page !== undefined) searchParams.set('page', String(params.page));
    if (params.pageSize !== undefined) searchParams.set('page_size', String(params.pageSize));

    const qs = searchParams.toString();
    const endpoint = `/api/incidents${qs ? `?${qs}` : ''}`;
    const res = await request<IncidentApiResponse[] | PaginatedIncidentsApiResponse>(endpoint, { signal });
    return Array.isArray(res) ? res : res.items;
  },

  /**
   * Get paginated security incidents with full pagination metadata.
   */
  async getPaginatedIncidents(
    params: IncidentQueryParams = {},
    signal?: AbortSignal
  ): Promise<PaginatedIncidentsApiResponse> {
    const searchParams = new URLSearchParams();
    if (params.severity && params.severity !== 'all') searchParams.set('severity', params.severity);
    if (params.status && params.status !== 'all') searchParams.set('status', params.status);
    if (params.search && params.search.trim()) searchParams.set('search', params.search.trim());
    if (params.sortBy) searchParams.set('sort_by', params.sortBy);
    if (params.sortOrder) searchParams.set('sort_order', params.sortOrder);
    searchParams.set('page', String(params.page || 1));
    searchParams.set('page_size', String(params.pageSize || 10));

    const qs = searchParams.toString();
    const endpoint = `/api/incidents?${qs}`;
    return request<PaginatedIncidentsApiResponse>(endpoint, { signal });
  },

  /**
   * Get incident status summary counts for SOC metrics.
   */
  async getIncidentStats(signal?: AbortSignal): Promise<IncidentStatsApiResponse> {
    return request<IncidentStatsApiResponse>('/api/incidents/stats/summary', { signal });
  },

  /**
   * Get single incident by ID including investigation notes.
   */
  async getIncidentById(id: string, signal?: AbortSignal): Promise<IncidentApiResponse> {
    return request<IncidentApiResponse>(`/api/incidents/${encodeURIComponent(id)}`, { signal });
  },

  /**
   * Transition incident status with audit logging in SQLite.
   */
  async updateIncidentStatus(
    id: string,
    payload: IncidentStatusUpdatePayload,
    signal?: AbortSignal
  ): Promise<IncidentApiResponse> {
    return request<IncidentApiResponse>(`/api/incidents/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  /**
   * Add a forensic investigation note to an incident.
   */
  async addIncidentNote(
    id: string,
    payload: IncidentNoteCreatePayload,
    signal?: AbortSignal
  ): Promise<IncidentNoteApiResponse> {
    return request<IncidentNoteApiResponse>(`/api/incidents/${encodeURIComponent(id)}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  /**
   * Get all forensic investigation notes for an incident.
   */
  async getIncidentNotes(
    id: string,
    signal?: AbortSignal
  ): Promise<IncidentNoteApiResponse[]> {
    return request<IncidentNoteApiResponse[]>(`/api/incidents/${encodeURIComponent(id)}/notes`, {
      signal,
    });
  },

  /**
   * Get paginated immutable audit logs.
   */
  async getAuditLogs(
    params: AuditQueryParams = {},
    signal?: AbortSignal
  ): Promise<PaginatedAuditApiResponse> {
    const searchParams = new URLSearchParams();
    if (params.page !== undefined) searchParams.set('page', String(params.page));
    if (params.pageSize !== undefined) searchParams.set('page_size', String(params.pageSize));
    if (params.operator && params.operator.trim()) searchParams.set('operator', params.operator.trim());
    if (params.action && params.action.trim()) searchParams.set('action', params.action.trim());
    if (params.target && params.target.trim()) searchParams.set('target', params.target.trim());
    if (params.search && params.search.trim()) searchParams.set('search', params.search.trim());

    const qs = searchParams.toString();
    const endpoint = `/api/audit-logs${qs ? `?${qs}` : ''}`;
    return request<PaginatedAuditApiResponse>(endpoint, { signal });
  },

  /**
   * User Administration (Admin Only)
   */
  async getUsers(params: UserQueryParams = {}, signal?: AbortSignal): Promise<UserApiResponse[]> {
    const searchParams = new URLSearchParams();
    if (params.role) searchParams.set('role', params.role);
    if (params.is_active !== undefined) searchParams.set('is_active', String(params.is_active));
    const qs = searchParams.toString();
    return request<UserApiResponse[]>(`/api/users${qs ? `?${qs}` : ''}`, { signal });
  },

  async createUser(payload: UserCreatePayload, signal?: AbortSignal): Promise<UserApiResponse> {
    return request<UserApiResponse>('/api/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async updateUser(
    userId: string,
    payload: UserUpdatePayload,
    signal?: AbortSignal
  ): Promise<UserApiResponse> {
    return request<UserApiResponse>(`/api/users/${encodeURIComponent(userId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async resetUserPassword(
    userId: string,
    payload: UserPasswordResetPayload,
    signal?: AbortSignal
  ): Promise<{ status: string; message: string }> {
    return request<{ status: string; message: string }>(
      `/api/users/${encodeURIComponent(userId)}/reset-password`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal,
      }
    );
  },

  async deleteUser(
    userId: string,
    signal?: AbortSignal
  ): Promise<{ status: string; message: string }> {
    return request<{ status: string; message: string }>(
      `/api/users/${encodeURIComponent(userId)}`,
      {
        method: 'DELETE',
        signal,
      }
    );
  },

  async sendUserInvitation(
    userId: string,
    signal?: AbortSignal
  ): Promise<InvitationDispatchResponse> {
    return request<InvitationDispatchResponse>(
      `/api/users/${encodeURIComponent(userId)}/send-invite`,
      {
        method: 'POST',
        signal,
      }
    );
  },

  async forgotPassword(
    payload: ForgotPasswordPayload,
    signal?: AbortSignal
  ): Promise<ActionTokenMessageResponse> {
    return request<ActionTokenMessageResponse>('/api/auth/forgot-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async resetPasswordWithToken(
    payload: ResetPasswordWithTokenPayload,
    signal?: AbortSignal
  ): Promise<ActionTokenMessageResponse> {
    return request<ActionTokenMessageResponse>('/api/auth/reset-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async acceptInvite(
    payload: AcceptInvitePayload,
    signal?: AbortSignal
  ): Promise<ActionTokenMessageResponse> {
    return request<ActionTokenMessageResponse>('/api/auth/accept-invite', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  /**
   * Detection Rule Management (Admin Only)
   */
  async createDetectionRule(
    payload: DetectionRuleCreatePayload,
    signal?: AbortSignal
  ): Promise<DetectionRuleApiResponse> {
    return request<DetectionRuleApiResponse>('/api/detection-rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async updateDetectionRule(
    ruleId: string,
    payload: DetectionRuleUpdatePayload,
    signal?: AbortSignal
  ): Promise<DetectionRuleApiResponse> {
    return request<DetectionRuleApiResponse>(
      `/api/detection-rules/${encodeURIComponent(ruleId)}`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal,
      }
    );
  },

  async deleteDetectionRule(
    ruleId: string,
    signal?: AbortSignal
  ): Promise<{ status: string; message: string }> {
    return request<{ status: string; message: string }>(
      `/api/detection-rules/${encodeURIComponent(ruleId)}`,
      {
        method: 'DELETE',
        signal,
      }
    );
  },

  /**
   * Threat Intelligence APIs
   */
  async getThreatIndicators(
    params: ThreatIndicatorQueryParams = {},
    signal?: AbortSignal
  ): Promise<PaginatedThreatIndicatorsApiResponse> {
    const qs = new URLSearchParams();
    if (params.page) qs.set('page', String(params.page));
    if (params.pageSize) qs.set('page_size', String(params.pageSize));
    if (params.indicatorType) qs.set('indicator_type', params.indicatorType);
    if (params.status) qs.set('status', params.status);
    if (params.search) qs.set('search', params.search);
    const query = qs.toString() ? `?${qs.toString()}` : '';
    return request<PaginatedThreatIndicatorsApiResponse>(`/api/threat-intel/indicators${query}`, { signal });
  },

  async lookupThreatIndicator(
    queryVal: string,
    signal?: AbortSignal
  ): Promise<ThreatIntelligenceLookupApiResponse> {
    const qs = new URLSearchParams({ query: queryVal });
    return request<ThreatIntelligenceLookupApiResponse>(`/api/threat-intel/lookup?${qs.toString()}`, { signal });
  },

  async createThreatIndicator(
    payload: ThreatIndicatorCreatePayload,
    signal?: AbortSignal
  ): Promise<ThreatIndicatorApiResponse> {
    return request<ThreatIndicatorApiResponse>('/api/threat-intel/indicators', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async updateThreatIndicatorStatus(
    indicatorId: string,
    payload: ThreatIndicatorUpdatePayload,
    signal?: AbortSignal
  ): Promise<ThreatIndicatorApiResponse> {
    return request<ThreatIndicatorApiResponse>(
      `/api/threat-intel/indicators/${encodeURIComponent(indicatorId)}/status`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal,
      }
    );
  },

  /**
   * AI Analysis APIs (Deterministic, Rule-Based Security Analysis Engine)
   */
  async analyzeIncident(
    incidentId: string,
    signal?: AbortSignal
  ): Promise<AIIncidentAnalysisResponse> {
    return request<AIIncidentAnalysisResponse>(
      `/api/ai/analyze-incident/${encodeURIComponent(incidentId)}`,
      {
        method: 'POST',
        signal,
      }
    );
  },

  async analyzeEvent(
    eventId: string,
    signal?: AbortSignal
  ): Promise<AIEventAnalysisResponse> {
    return request<AIEventAnalysisResponse>(
      `/api/ai/analyze-event/${encodeURIComponent(eventId)}`,
      {
        method: 'POST',
        signal,
      }
    );
  },

  async getPlaybook(
    ruleCode: string,
    signal?: AbortSignal
  ): Promise<InvestigationPlaybookResponse> {
    return request<InvestigationPlaybookResponse>(
      `/api/ai/investigation-playbook/${encodeURIComponent(ruleCode)}`,
      { signal }
    );
  },

  async quickAiQuery(
    payload: AIQuickQueryPayload,
    signal?: AbortSignal
  ): Promise<AIQuickQueryResponse> {
    return request<AIQuickQueryResponse>('/api/ai/quick-query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  /**
   * Phase 09 APIs: MITRE ATT&CK, Simulation, Sigma, Evidence Packet & Playbook Step
   */
  async getMitreMatrix(signal?: AbortSignal): Promise<MitreMatrixResponse> {
    return request<MitreMatrixResponse>('/api/mitre/matrix', { signal });
  },

  async simulateDetectionRule(
    ruleId: string,
    params?: { limit?: number; daysBack?: number },
    signal?: AbortSignal
  ): Promise<SimulationResult> {
    const qs = new URLSearchParams();
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.daysBack) qs.set('days_back', String(params.daysBack));
    const query = qs.toString() ? `?${qs.toString()}` : '';
    return request<SimulationResult>(
      `/api/detection-rules/${encodeURIComponent(ruleId)}/simulate${query}`,
      {
        method: 'POST',
        signal,
      }
    );
  },

  async exportSigmaRule(
    ruleId: string,
    signal?: AbortSignal
  ): Promise<SigmaExportResponse> {
    return request<SigmaExportResponse>(
      `/api/detection-rules/${encodeURIComponent(ruleId)}/sigma`,
      { signal }
    );
  },

  async getEvidencePacket(
    incidentId: string,
    signal?: AbortSignal
  ): Promise<ForensicEvidencePacket> {
    return request<ForensicEvidencePacket>(
      `/api/incidents/${encodeURIComponent(incidentId)}/evidence-packet`,
      { signal }
    );
  },

  async completePlaybookStep(
    incidentId: string,
    payload: PlaybookStepCompletionPayload,
    signal?: AbortSignal
  ): Promise<PlaybookStepCompletionResponse> {
    return request<PlaybookStepCompletionResponse>(
      `/api/incidents/${encodeURIComponent(incidentId)}/playbook-step`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal,
      }
    );
  },

  async listAlerts(
    params?: {
      page?: number;
      page_size?: number;
      status?: string;
      channel?: string;
      severity?: string;
      search?: string;
    },
    signal?: AbortSignal
  ): Promise<PaginatedAlertsApiResponse> {
    const query = new URLSearchParams();
    if (params?.page) query.set('page', String(params.page));
    if (params?.page_size) query.set('page_size', String(params.page_size));
    if (params?.status && params.status !== 'all') query.set('status', params.status);
    if (params?.channel && params.channel !== 'all') query.set('channel', params.channel);
    if (params?.severity && params.severity !== 'all') query.set('severity', params.severity);
    if (params?.search) query.set('search', params.search);

    const qs = query.toString();
    return request<PaginatedAlertsApiResponse>(`/api/alerts${qs ? `?${qs}` : ''}`, { signal });
  },

  async getAlertSummary(signal?: AbortSignal): Promise<AlertSummaryApiResponse> {
    return request<AlertSummaryApiResponse>('/api/alerts/summary', { signal });
  },

  async getAlert(alertId: string, signal?: AbortSignal): Promise<AlertNotificationApiResponse> {
    return request<AlertNotificationApiResponse>(`/api/alerts/${encodeURIComponent(alertId)}`, { signal });
  },

  async acknowledgeAlert(
    alertId: string,
    payload?: AlertAcknowledgePayload,
    signal?: AbortSignal
  ): Promise<AlertNotificationApiResponse> {
    return request<AlertNotificationApiResponse>(
      `/api/alerts/${encodeURIComponent(alertId)}/acknowledge`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload || {}),
        signal,
      }
    );
  },

  async silenceAlert(
    alertId: string,
    payload: AlertSilencePayload,
    signal?: AbortSignal
  ): Promise<AlertNotificationApiResponse> {
    return request<AlertNotificationApiResponse>(
      `/api/alerts/${encodeURIComponent(alertId)}/silence`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal,
      }
    );
  },

  async resolveAlert(alertId: string, signal?: AbortSignal): Promise<AlertNotificationApiResponse> {
    return request<AlertNotificationApiResponse>(
      `/api/alerts/${encodeURIComponent(alertId)}/resolve`,
      {
        method: 'POST',
        signal,
      }
    );
  },

  async getSOCMetrics(signal?: AbortSignal): Promise<SOCMetricsApiResponse> {
    return request<SOCMetricsApiResponse>('/api/reports/metrics', { signal });
  },

  async listReports(
    params?: { page?: number; page_size?: number; report_type?: string; format?: string },
    signal?: AbortSignal
  ): Promise<PaginatedReportsApiResponse> {
    const query = new URLSearchParams();
    if (params?.page) query.set('page', String(params.page));
    if (params?.page_size) query.set('page_size', String(params.page_size));
    if (params?.report_type && params.report_type !== 'all') query.set('report_type', params.report_type);
    if (params?.format && params.format !== 'all') query.set('format', params.format);

    const qs = query.toString();
    return request<PaginatedReportsApiResponse>(`/api/reports${qs ? `?${qs}` : ''}`, { signal });
  },

  async getReport(reportId: string, signal?: AbortSignal): Promise<GeneratedReportApiResponse> {
    return request<GeneratedReportApiResponse>(`/api/reports/${encodeURIComponent(reportId)}`, { signal });
  },

  async generateReport(
    payload: ReportGeneratePayload,
    signal?: AbortSignal
  ): Promise<GeneratedReportApiResponse> {
    return request<GeneratedReportApiResponse>('/api/reports/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async downloadReport(reportId: string, defaultFilename?: string): Promise<void> {
    const url = `${API_BASE_URL}/api/reports/${encodeURIComponent(reportId)}/download`;
    const headers: Record<string, string> = {};
    if (authToken) {
      headers['Authorization'] = `Bearer ${authToken}`;
    }
    const response = await fetch(url, { headers });
    if (!response.ok) {
      let errText = 'Failed to download report';
      try {
        const errJson = await response.json();
        if (errJson?.detail) errText = errJson.detail;
      } catch {
        // fallback
      }
      throw new ApiClientError(errText, response.status);
    }
    const blob = await response.blob();
    let filename = defaultFilename || `report-${reportId}`;
    const disposition = response.headers.get('content-disposition');
    if (disposition) {
      const match = disposition.match(/filename=["']?([^"';]+)["']?/);
      if (match && match[1]) {
        filename = match[1];
      }
    }
    const blobUrl = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.URL.revokeObjectURL(blobUrl);
  },

  // ---------------------------------------------------------------------------
  // Telemetry Connectors (Phase 10.3)
  // ---------------------------------------------------------------------------

  async getConnectors(
    params?: { category?: string; status?: string },
    signal?: AbortSignal
  ): Promise<ConnectorsSummaryApiResponse> {
    const searchParams = new URLSearchParams();
    if (params?.category) searchParams.set('category', params.category);
    if (params?.status) searchParams.set('status', params.status);
    const qs = searchParams.toString();
    return request<ConnectorsSummaryApiResponse>(`/api/connectors${qs ? `?${qs}` : ''}`, { signal });
  },

  async getConnectorById(id: string, signal?: AbortSignal): Promise<ConnectorApiResponse> {
    return request<ConnectorApiResponse>(`/api/connectors/${encodeURIComponent(id)}`, { signal });
  },

  async createConnector(
    payload: ConnectorCreatePayload,
    signal?: AbortSignal
  ): Promise<ConnectorApiResponse> {
    return request<ConnectorApiResponse>('/api/connectors', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async updateConnector(
    id: string,
    payload: ConnectorUpdatePayload,
    signal?: AbortSignal
  ): Promise<ConnectorApiResponse> {
    return request<ConnectorApiResponse>(`/api/connectors/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },

  async deleteConnector(
    id: string,
    signal?: AbortSignal
  ): Promise<{ status: string; id: string; name: string }> {
    return request<{ status: string; id: string; name: string }>(
      `/api/connectors/${encodeURIComponent(id)}`,
      {
        method: 'DELETE',
        signal,
      }
    );
  },

  async testConnector(id: string, signal?: AbortSignal): Promise<ConnectorTestApiResponse> {
    return request<ConnectorTestApiResponse>(
      `/api/connectors/${encodeURIComponent(id)}/test`,
      {
        method: 'POST',
        signal,
      }
    );
  },

  async ingestConnectorTelemetry(
    id: string,
    payload?: ConnectorIngestPayload,
    signal?: AbortSignal
  ): Promise<ConnectorIngestApiResponse> {
    return request<ConnectorIngestApiResponse>(
      `/api/connectors/${encodeURIComponent(id)}/ingest`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload || {}),
        signal,
      }
    );
  },

  // ---------------------------------------------------------------------------
  // Global Search & User Preferences (Phase 11, M2)
  // ---------------------------------------------------------------------------

  async globalSearch(
    query: string,
    limit = 5,
    signal?: AbortSignal
  ): Promise<GlobalSearchApiResponse> {
    const searchParams = new URLSearchParams({
      q: query.trim(),
      limit: String(limit),
    });
    return request<GlobalSearchApiResponse>(`/api/search?${searchParams.toString()}`, { signal });
  },

  async getUserPreferences(signal?: AbortSignal): Promise<UserPreferencesApiResponse> {
    return request<UserPreferencesApiResponse>('/api/settings/preferences', { signal });
  },

  async updateUserPreferences(
    payload: UserPreferencesUpdatePayload,
    signal?: AbortSignal
  ): Promise<UserPreferencesApiResponse> {
    return request<UserPreferencesApiResponse>('/api/settings/preferences', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },
};

export { api as apiClient };

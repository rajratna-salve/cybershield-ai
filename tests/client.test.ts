/**
 * CyberShield AI — Frontend Integration & API Client Test Suite
 *
 * Runs on Node.js native test runner (zero external dependencies required).
 * Verifies schema mapping, optional field resilience, error handling,
 * and live API contract compliance against the FastAPI backend.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import {
  THEME_STORAGE_KEY,
  createThemeStore,
  normalizeThemePreference,
  resolveTheme,
  type MediaQueryListLike,
  type ThemeRootPort,
  type ThemeStoragePort,
} from '../src/context/themeStore.ts';

// Test mapping logic and error classes
import {
  mapSecurityEvent,
  mapDetectionRule,
  mapIncident,
  mapIncidentNote,
  normalizeIncidentStatus,
  mapAuditLog,
  mapUser,
  mapThreatIndicator,
  setAuthToken,
  getAuthToken,
  onUnauthorized,
  ApiClientError,
  api,
} from '../src/api/client.ts';

import {
  computeUnreadCount,
  createInitialNotificationState,
  createNotificationController,
  type NotificationApiPort,
  type NotificationState,
} from '../src/context/notificationStore.ts';
import {
  createGlobalSearchController,
  createInitialGlobalSearchState,
  getFlattenedSearchItems,
  isGlobalSearchShortcut,
  type GlobalSearchApiPort,
  type GlobalSearchState,
} from '../src/components/common/globalSearchStore.ts';
import {
  createInitialPreferencesState,
  createPreferencesController,
  type PreferencesApiPort,
  type PreferencesState,
} from '../src/context/preferencesStore.ts';
import {
  SLA_LIMITATION_NOTICE,
  deriveCoreGatewayHealth,
  deriveOverviewIncidentMetrics,
  formatIncidentStatusLabel,
  getIncidentStatusBadgeStyle,
  mapEventTrendToChartData,
} from '../src/pages/overviewHelpers.ts';
import {
  createThreatIntelStore,
  formatThreatIntelBlockError,
  type ThreatIntelApiPort,
} from '../src/pages/threatIntelHelpers.ts';
import type {
  SecurityEventApiResponse,
  EventTrendApiResponse,
  HealthApiResponse,
  DetectionRuleApiResponse,
  IncidentApiResponse,
  IncidentNoteApiResponse,
  AuditLogApiResponse,
  UserApiResponse,
  ThreatIndicatorApiResponse,
  AIIncidentAnalysisResponse,
  AIEventAnalysisResponse,
  InvestigationPlaybookResponse,
  AIQuickQueryResponse,
  AlertNotificationApiResponse,
  AlertSummaryApiResponse,
  GlobalSearchApiResponse,
  UserPreferencesApiResponse,
} from '../src/types/api.ts';


test('mapSecurityEvent handles complete payload correctly', () => {
  const apiItem: SecurityEventApiResponse = {
    id: 'evt-1234',
    timestamp: '2026-10-16T06:00:00Z',
    source_ip: '198.51.100.14',
    source_location: 'US',
    destination_ip: '10.0.0.5',
    port: 3389,
    protocol: 'TCP',
    event_type: 'RDP Scan Port Sweep',
    severity: 'high',
    status: 'blocked',
    mitre_tactic: 'T1046 - Network Service Discovery',
    raw_payload: JSON.stringify({ bytes: 512, scanner: 'Nmap' }),
    created_at: '2026-10-16T06:00:00Z',
  };

  const mapped = mapSecurityEvent(apiItem);
  assert.equal(mapped.id, 'evt-1234');
  assert.equal(mapped.sourceIp, '198.51.100.14');
  assert.equal(mapped.sourceLocation, 'US');
  assert.equal(mapped.destinationIp, '10.0.0.5');
  assert.equal(mapped.port, 3389);
  assert.equal(mapped.protocol, 'TCP');
  assert.equal(mapped.eventType, 'RDP Scan Port Sweep');
  assert.equal(mapped.severity, 'high');
  assert.equal(mapped.status, 'blocked');
  assert.equal(mapped.mitreTactic, 'T1046 - Network Service Discovery');
  assert.deepEqual(mapped.rawPayload, { bytes: 512, scanner: 'Nmap' });
});

test('mapSecurityEvent handles null or missing optional fields gracefully', () => {
  const minimalItem: SecurityEventApiResponse = {
    id: 'evt-minimal',
    timestamp: '2026-10-16T06:00:00Z',
    source_ip: '10.0.0.1',
    source_location: null,
    destination_ip: '10.0.0.2',
    port: 80,
    protocol: 'TCP',
    event_type: 'HTTP Probe',
    severity: 'low',
    status: 'allowed',
    mitre_tactic: null,
    raw_payload: null,
    created_at: '2026-10-16T06:00:00Z',
  };

  const mapped = mapSecurityEvent(minimalItem);
  assert.equal(mapped.sourceLocation, 'Unknown');
  assert.equal(mapped.mitreTactic, 'Unassigned');
  assert.deepEqual(mapped.rawPayload, {});
});

test('mapSecurityEvent handles invalid JSON raw_payload without throwing', () => {
  const itemWithBadJson: SecurityEventApiResponse = {
    id: 'evt-bad-json',
    timestamp: '2026-10-16T06:00:00Z',
    source_ip: '10.0.0.1',
    destination_ip: '10.0.0.2',
    port: 80,
    protocol: 'TCP',
    event_type: 'Probe',
    severity: 'low',
    status: 'allowed',
    raw_payload: 'NOT_VALID_JSON{raw}',
    created_at: '2026-10-16T06:00:00Z',
  };

  const mapped = mapSecurityEvent(itemWithBadJson);
  assert.deepEqual(mapped.rawPayload, { raw: 'NOT_VALID_JSON{raw}' });
});

test('mapDetectionRule maps backend response to frontend model', () => {
  const ruleApi: DetectionRuleApiResponse = {
    id: 'rule-001',
    code: 'CS-001',
    name: 'TOR_EXIT_CONTACT',
    category: 'Network',
    mitre_id: 'T1090',
    mitre_name: 'Proxy',
    severity: 'critical',
    status: 'active',
    threshold: '>= 1 connection/30min',
    description: 'Monitors inbound connections from known TOR exit nodes.',
    triggers_count: 142,
    created_at: '2026-10-16T06:00:00Z',
  };

  const mapped = mapDetectionRule(ruleApi);
  assert.equal(mapped.id, 'rule-001');
  assert.equal(mapped.code, 'CS-001');
  assert.equal(mapped.name, 'TOR_EXIT_CONTACT');
  assert.equal(mapped.category, 'Network');
  assert.equal(mapped.mitreId, 'T1090');
  assert.equal(mapped.severity, 'critical');
  assert.equal(mapped.status, 'active');
  assert.equal(mapped.triggersCount, 142);
});

test('mapIncidentNote maps forensic note correctly', () => {
  const noteItem: IncidentNoteApiResponse = {
    id: 'note-001',
    incident_id: 'INC-101',
    author_name: 'Rajratna',
    author_role: 'Project Owner',
    content: 'Quarantined affected host network interface.',
    note_type: 'investigation_note',
    created_at: '2026-10-16T08:30:00Z',
  };

  const mapped = mapIncidentNote(noteItem);
  assert.equal(mapped.id, 'note-001');
  assert.equal(mapped.incidentId, 'INC-101');
  assert.equal(mapped.authorName, 'Rajratna');
  assert.equal(mapped.authorRole, 'Project Owner');
  assert.equal(mapped.content, 'Quarantined affected host network interface.');
  assert.equal(mapped.noteType, 'investigation_note');
});

test('mapIncident handles missing assignee and role safely and maps notes', () => {
  const unassignedIncident: IncidentApiResponse = {
    id: 'INC-999',
    title: 'Unassigned Anomaly Alert',
    severity: 'medium',
    status: 'new',
    assignee_name: null,
    assignee_role: null,
    affected_asset: 'SRV-DB-01',
    events_count: 5,
    mitre_tactic: 'T1078',
    summary: 'Investigation initiated automatically by rules pipeline.',
    created_at: '2026-10-16T06:00:00Z',
    updated_at: '2026-10-16T06:00:00Z',
    notes: [
      {
        id: 'note-inner-1',
        incident_id: 'INC-999',
        author_name: 'Rajratna',
        author_role: 'Project Owner',
        content: 'Status changed from NEW to INVESTIGATING.',
        note_type: 'status_change',
        created_at: '2026-10-16T06:10:00Z',
      },
    ],
  };

  const mapped = mapIncident(unassignedIncident);
  assert.equal(mapped.id, 'INC-999');
  assert.equal(mapped.assignee.name, 'Unassigned');
  assert.equal(mapped.assignee.role, 'SOC Tier 1');
  assert.equal(mapped.assignee.avatar, 'U');
  assert.equal(mapped.eventsCount, 5);
  assert.equal(mapped.notes?.length, 1);
  assert.equal(mapped.notes?.[0].content, 'Status changed from NEW to INVESTIGATING.');
});

test('mapAuditLog maps immutable log record with SHA-256 verification hash', () => {
  const auditItem: AuditLogApiResponse = {
    id: 'audit-001',
    operator: 'Rajratna',
    role: 'Project Owner',
    action: 'CONTAINMENT_ISOLATE',
    target: '10.0.1.15',
    ip_address: '10.0.1.1',
    status: 'SUCCESS',
    verification_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    timestamp: '2026-10-16T06:00:00Z',
  };

  const mapped = mapAuditLog(auditItem);
  assert.equal(mapped.operator, 'Rajratna');
  assert.equal(mapped.action, 'CONTAINMENT_ISOLATE');
  assert.equal(mapped.verificationHash, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('ApiClientError carries status code and details correctly', () => {
  const error = new ApiClientError('Resource not found', 404, { detail: 'Event does not exist' });
  assert.equal(error.status, 404);
  assert.equal(error.message, 'Resource not found');
  assert.deepEqual(error.details, { detail: 'Event does not exist' });
  assert.equal(error.name, 'ApiClientError');
});

test('mapUser maps backend UserApiResponse to AuthUser correctly', () => {
  const userApi: UserApiResponse = {
    id: 'user-001',
    username: 'rajratna',
    email: 'rajratna@corp.local',
    full_name: 'Rajratna Analyst',
    role: 'Project Owner',
    is_active: true,
    created_at: '2026-10-17T00:00:00Z',
  };

  const user = mapUser(userApi);
  assert.equal(user.id, 'user-001');
  assert.equal(user.username, 'rajratna');
  assert.equal(user.email, 'rajratna@corp.local');
  assert.equal(user.fullName, 'Rajratna Analyst');
  assert.equal(user.role, 'Project Owner');
  assert.equal(user.isActive, true);
  assert.equal(user.createdAt, '2026-10-17T00:00:00Z');
});

test('mapUser handles null full_name gracefully', () => {
  const userApi: UserApiResponse = {
    id: 'user-002',
    username: 'tier1analyst',
    email: 't1@corp.local',
    full_name: null,
    role: 'Analyst',
    is_active: true,
    created_at: '2026-10-17T00:00:00Z',
  };

  const user = mapUser(userApi);
  assert.equal(user.fullName, 'tier1analyst');
});

test('setAuthToken and getAuthToken store and clear authentication token', () => {
  setAuthToken('test-jwt-bearer-token-12345');
  assert.equal(getAuthToken(), 'test-jwt-bearer-token-12345');

  setAuthToken(null);
  assert.equal(getAuthToken(), null);
});

test('onUnauthorized accepts callback without error', () => {
  let notified = false;
  onUnauthorized(() => {
    notified = true;
  });
  assert.equal(typeof onUnauthorized, 'function');
  assert.equal(notified, false);
});

test('IncidentQueryParams supports whitelisted sorting and filtering parameters', () => {
  const params = {
    status: 'investigating',
    severity: 'critical',
    search: 'ransomware',
    sortBy: 'events_count' as const,
    sortOrder: 'desc' as const,
  };
  assert.equal(params.sortBy, 'events_count');
  assert.equal(params.sortOrder, 'desc');
  assert.equal(params.status, 'investigating');
});

test('mapThreatIndicator maps backend ThreatIndicatorApiResponse to IntelligenceIOC correctly', () => {
  const apiItem: ThreatIndicatorApiResponse = {
    id: 'IOC-001',
    indicator_type: 'ip',
    value: '185.220.101.42',
    threat_score: 94,
    adversary: 'APT29 / Cozy Bear Affiliate',
    confidence: 'Confirmed',
    status: 'blocked',
    source: 'Simulated Threat Intelligence Feed',
    tags: 'Tor Exit, Brute Force, Known Scanner',
    description: 'Simulated IOC indicator',
    created_at: '2026-10-17T00:00:00Z',
    last_seen_at: '2026-10-17T12:00:00Z',
  };

  const mapped = mapThreatIndicator(apiItem);
  assert.equal(mapped.id, 'IOC-001');
  assert.equal(mapped.type, 'ip');
  assert.equal(mapped.indicator, '185.220.101.42');
  assert.equal(mapped.threatScore, 94);
  assert.equal(mapped.adversary, 'APT29 / Cozy Bear Affiliate');
  assert.equal(mapped.confidence, 'Confirmed');
  assert.equal(mapped.status, 'blocked');
  assert.deepEqual(mapped.tags, ['Tor Exit', 'Brute Force', 'Known Scanner']);
  assert.ok(mapped.lastSeen.length > 0);
});

test('mapThreatIndicator handles missing optional fields gracefully', () => {
  const apiItem: ThreatIndicatorApiResponse = {
    id: 'IOC-002',
    indicator_type: 'domain',
    value: 'telemetry-cdn-updates.top',
    threat_score: 98,
    adversary: null,
    confidence: 'High',
    status: 'active',
    source: 'Simulated Feed',
    tags: null,
    description: null,
    created_at: '2026-10-17T00:00:00Z',
    last_seen_at: null,
  };

  const mapped = mapThreatIndicator(apiItem);
  assert.equal(mapped.id, 'IOC-002');
  assert.equal(mapped.adversary, 'Unknown Threat Actor');
  assert.deepEqual(mapped.tags, []);
  assert.equal(mapped.lastSeen, 'Recently');
});

test('api client exports AI analysis methods', () => {
  assert.equal(typeof api.analyzeIncident, 'function');
  assert.equal(typeof api.analyzeEvent, 'function');
  assert.equal(typeof api.getPlaybook, 'function');
  assert.equal(typeof api.quickAiQuery, 'function');
});

test('api.quickAiQuery returns backend response and throws ApiClientError on API failure', async () => {
  const originalFetch = globalThis.fetch;
  const mockPayload: AIQuickQueryResponse = {
    analysis_type: 'Rule-Based Security Analysis',
    query: 'How many incidents are currently open?',
    intent: 'open_incidents',
    supported: true,
    answer: 'There are currently 2 open incident(s) out of 5 total.',
    citations: [
      {
        entity_type: 'incident',
        entity_id: 'inc-1',
        label: 'SSH Brute-Force',
        detail: 'Severity: CRITICAL · Status: new',
      },
    ],
    supported_topics: ['How many incidents are currently open?'],
    generated_at: new Date().toISOString(),
    disclaimer: 'Generated from stored database records.',
  };

  try {
    globalThis.fetch = (async () =>
      new Response(JSON.stringify(mockPayload), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;

    const okRes = await api.quickAiQuery({ query: 'How many incidents are currently open?' });
    assert.equal(okRes.supported, true);
    assert.equal(okRes.citations[0].entity_id, 'inc-1');

    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ detail: 'Authentication required.' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;

    await assert.rejects(
      () => api.quickAiQuery({ query: 'How many incidents are currently open?' }),
      (err: unknown) => err instanceof ApiClientError && err.status === 401
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('LoginPage does not prefill or display demo credentials', () => {
  const loginSource = fs.readFileSync(
    path.resolve('src/pages/LoginPage.tsx'),
    'utf8'
  );
  const demoSecrets = [
    ['CyberShield2026', '!Secure'].join(''),
    ['CyberShield2026', '!Analyst'].join(''),
    ['CyberShield2026', '!Viewer'].join(''),
  ];

  assert.match(loginSource, /useState\(['"]['"]\)/);
  assert.doesNotMatch(loginSource, /Default SOC Lead Credentials|Fill Credentials|handlePreFillDemo/);
  for (const secret of demoSecrets) {
    assert.equal(loginSource.includes(secret), false);
  }
});

test('production build assets contain no seeded demo plaintext passwords', () => {
  const distAssetsDir = path.resolve('dist/assets');
  if (!fs.existsSync(distAssetsDir)) {
    return;
  }
  const demoSecrets = [
    ['CyberShield2026', '!Secure'].join(''),
    ['CyberShield2026', '!Analyst'].join(''),
    ['CyberShield2026', '!Viewer'].join(''),
  ];
  const jsFiles = fs.readdirSync(distAssetsDir).filter((f) => f.endsWith('.js'));
  assert.ok(jsFiles.length > 0);
  for (const file of jsFiles) {
    const content = fs.readFileSync(path.join(distAssetsDir, file), 'utf8');
    for (const secret of demoSecrets) {
      assert.equal(content.includes(secret), false, `Unexpected credential literal in ${file}`);
    }
    assert.equal(content.includes('Default SOC Lead Credentials'), false);
    assert.equal(content.includes('Fill Credentials'), false);
  }
});

test('api.login supports manual login and rejects invalid credentials', async () => {
  const originalFetch = globalThis.fetch;
  setAuthToken(null);

  try {
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body || '{}'));
      assert.equal(body.username, 'manual_operator');
      assert.equal(body.password, 'ManualPass99!');
      return new Response(
        JSON.stringify({
          access_token: 'header.payload.signature',
          token_type: 'bearer',
          expires_in: 3600,
          user: {
            id: 'usr-manual-1',
            username: 'manual_operator',
            email: 'manual@cybershield.local',
            full_name: 'Manual Operator',
            role: 'security_analyst',
            is_active: true,
            created_at: new Date().toISOString(),
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }) as typeof fetch;

    const res = await api.login({ username: 'manual_operator', password: 'ManualPass99!' });
    assert.equal(res.user.username, 'manual_operator');
    assert.equal(getAuthToken(), 'header.payload.signature');

    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ detail: 'Invalid username or password.' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;

    await assert.rejects(
      () => api.login({ username: 'manual_operator', password: 'WrongPassword!' }),
      (err: unknown) => err instanceof ApiClientError && err.status === 401
    );
  } finally {
    setAuthToken(null);
    globalThis.fetch = originalFetch;
  }
});

test('api client exports alert and reporting methods', () => {
  assert.equal(typeof api.listAlerts, 'function');
  assert.equal(typeof api.getAlertSummary, 'function');
  assert.equal(typeof api.acknowledgeAlert, 'function');
  assert.equal(typeof api.silenceAlert, 'function');
  assert.equal(typeof api.resolveAlert, 'function');
  assert.equal(typeof api.getSOCMetrics, 'function');
  assert.equal(typeof api.listReports, 'function');
  assert.equal(typeof api.generateReport, 'function');
  assert.equal(typeof api.downloadReport, 'function');
});

test('Header, Sidebar, and NotificationDrawer do not use MOCK_ALERTS or hardcoded alert badge', () => {
  const headerSrc = fs.readFileSync(path.resolve('src/components/layout/Header.tsx'), 'utf8');
  const drawerSrc = fs.readFileSync(path.resolve('src/components/common/NotificationDrawer.tsx'), 'utf8');
  const sidebarSrc = fs.readFileSync(path.resolve('src/components/layout/Sidebar.tsx'), 'utf8');
  const storeSrc = fs.readFileSync(path.resolve('src/context/notificationStore.ts'), 'utf8');

  for (const src of [headerSrc, drawerSrc, sidebarSrc, storeSrc]) {
    assert.equal(src.includes('MOCK_ALERTS'), false);
  }
  assert.match(headerSrc, /useNotifications/);
  assert.match(drawerSrc, /useNotifications/);
  assert.match(sidebarSrc, /useNotifications/);
  assert.doesNotMatch(sidebarSrc, /id:\s*'alerts'[^}]*badge:\s*'4'/);
});

test('notificationStore loads backend alerts, computes unread count, and deduplicates concurrent loads', async () => {
  let state: NotificationState = createInitialNotificationState();
  let listCalls = 0;
  let summaryCalls = 0;

  const sampleAlerts: AlertNotificationApiResponse[] = [
    {
      id: 'ALT-1',
      incident_id: 'INC-1',
      rule_code: 'CS-002',
      title: 'SSH Brute Force Detected',
      severity: 'critical',
      channel: 'PagerDuty',
      status: 'dispatched',
      target_asset: '10.0.0.5:22',
      summary: 'Multiple failed SSH logins.',
      payload_json: null,
      dispatched_at: '2026-12-20T10:00:00Z',
      acknowledged_at: null,
      acknowledged_by: null,
      acknowledged_role: null,
      silence_reason: null,
      silenced_until: null,
      created_at: '2026-12-20T10:00:00Z',
    },
    {
      id: 'ALT-2',
      incident_id: 'INC-2',
      rule_code: 'CS-003',
      title: 'Cobalt Strike Beacon',
      severity: 'high',
      channel: 'Slack',
      status: 'acknowledged',
      target_asset: '10.0.0.8:443',
      summary: 'Beacon pattern matched.',
      payload_json: null,
      dispatched_at: '2026-12-20T09:50:00Z',
      acknowledged_at: '2026-12-20T09:55:00Z',
      acknowledged_by: 'Sam Analyst',
      acknowledged_role: 'security_analyst',
      silence_reason: null,
      silenced_until: null,
      created_at: '2026-12-20T09:50:00Z',
    },
  ];

  const makeSummary = (active: number): AlertSummaryApiResponse => ({
    total_alerts: 2,
    active_alerts: active,
    acknowledged_alerts: 2 - active,
    muted_alerts: 0,
    resolved_alerts: 0,
    by_channel: [{ channel: 'PagerDuty', total_count: 1, active_count: active }],
    by_severity: { critical: 1, high: 1, medium: 0, low: 0 },
    rate_limiter_active: true,
  });

  const mockApi: NotificationApiPort = {
    async listAlerts() {
      listCalls += 1;
      return { items: sampleAlerts, total: 2, page: 1, page_size: 25, total_pages: 1 };
    },
    async getAlertSummary() {
      summaryCalls += 1;
      return makeSummary(1);
    },
    async acknowledgeAlert(id) {
      return { ...sampleAlerts[0], id, status: 'acknowledged' };
    },
    async silenceAlert(id, payload) {
      return { ...sampleAlerts[0], id, status: 'muted', silence_reason: payload.reason };
    },
    async resolveAlert(id) {
      return { ...sampleAlerts[0], id, status: 'resolved' };
    },
  };

  const controller = createNotificationController({
    api: mockApi,
    getState: () => state,
    setState: (updater) => {
      state = updater(state);
    },
  });

  // Concurrent load calls deduplicate into 1 API pair
  await Promise.all([controller.load(), controller.load()]);
  assert.equal(listCalls, 1);
  assert.equal(summaryCalls, 1);
  assert.equal(state.hasLoaded, true);
  assert.equal(state.alerts.length, 2);
  assert.equal(state.unreadCount, 1);
  assert.equal(computeUnreadCount(null, sampleAlerts), 1);

  // Subsequent non-forced load (e.g., opening drawer) makes no extra request
  await controller.load();
  assert.equal(listCalls, 1);
});

test('notificationStore handles empty notification list and API failures (401/403/500) without mock fallback', async () => {
  let state: NotificationState = createInitialNotificationState();
  let mode: 'empty' | 'err401' | 'err403' | 'err500' = 'empty';

  const mockApi: NotificationApiPort = {
    async listAlerts() {
      if (mode === 'err401') throw new ApiClientError('Session expired', 401);
      if (mode === 'err500') throw new ApiClientError('Internal error', 500);
      return { items: [], total: 0, page: 1, page_size: 25, total_pages: 1 };
    },
    async getAlertSummary() {
      return {
        total_alerts: 0,
        active_alerts: 0,
        acknowledged_alerts: 0,
        muted_alerts: 0,
        resolved_alerts: 0,
        by_channel: [],
        by_severity: {},
        rate_limiter_active: true,
      };
    },
    async acknowledgeAlert() {
      if (mode === 'err403') throw new ApiClientError('Viewer forbidden', 403);
      throw new ApiClientError('Server failure', 500);
    },
    async silenceAlert() {
      throw new ApiClientError('Viewer forbidden', 403);
    },
    async resolveAlert() {
      throw new ApiClientError('Viewer forbidden', 403);
    },
  };

  const controller = createNotificationController({
    api: mockApi,
    getState: () => state,
    setState: (updater) => {
      state = updater(state);
    },
  });

  await controller.load();
  assert.equal(state.hasLoaded, true);
  assert.deepEqual(state.alerts, []);
  assert.equal(state.unreadCount, 0);
  assert.equal(state.error, null);

  mode = 'err401';
  await controller.load({ force: true });
  assert.match(state.error || '', /401/);
  assert.deepEqual(state.alerts, []);

  mode = 'err500';
  await controller.load({ force: true });
  assert.match(state.error || '', /Internal error/);
  assert.deepEqual(state.alerts, []);
});

test('notificationStore updates and refreshes on ack/silence/resolve success and preserves state on failed/403 actions', async () => {
  let state: NotificationState = createInitialNotificationState();
  let backendAlerts: AlertNotificationApiResponse[] = [
    {
      id: 'ALT-10',
      incident_id: 'INC-10',
      rule_code: 'CS-001',
      title: 'Tor Exit Node Contact',
      severity: 'critical',
      channel: 'PagerDuty',
      status: 'dispatched',
      target_asset: '10.0.1.15',
      summary: 'Connection from Tor exit node.',
      payload_json: null,
      dispatched_at: '2026-12-20T10:00:00Z',
      acknowledged_at: null,
      acknowledged_by: null,
      acknowledged_role: null,
      silence_reason: null,
      silenced_until: null,
      created_at: '2026-12-20T10:00:00Z',
    },
  ];
  let denyMutations = true;
  let refreshCount = 0;

  const mockApi: NotificationApiPort = {
    async listAlerts() {
      refreshCount += 1;
      return { items: backendAlerts, total: backendAlerts.length, page: 1, page_size: 25, total_pages: 1 };
    },
    async getAlertSummary() {
      const active = backendAlerts.filter(
        (a) => a.status === 'dispatched' || a.status === 'pending'
      ).length;
      return {
        total_alerts: backendAlerts.length,
        active_alerts: active,
        acknowledged_alerts: backendAlerts.filter((a) => a.status === 'acknowledged').length,
        muted_alerts: backendAlerts.filter((a) => a.status === 'muted').length,
        resolved_alerts: backendAlerts.filter((a) => a.status === 'resolved').length,
        by_channel: [],
        by_severity: {},
        rate_limiter_active: true,
      };
    },
    async acknowledgeAlert(id) {
      if (denyMutations) throw new ApiClientError('Access forbidden for viewer', 403);
      backendAlerts = backendAlerts.map((a) =>
        a.id === id ? { ...a, status: 'acknowledged', acknowledged_by: 'Sam Analyst' } : a
      );
      return backendAlerts[0];
    },
    async silenceAlert(id, payload) {
      if (denyMutations) throw new ApiClientError('Access forbidden for viewer', 403);
      backendAlerts = backendAlerts.map((a) =>
        a.id === id ? { ...a, status: 'muted', silence_reason: payload.reason } : a
      );
      return backendAlerts[0];
    },
    async resolveAlert(id) {
      if (denyMutations) throw new ApiClientError('Access forbidden for viewer', 403);
      backendAlerts = backendAlerts.map((a) =>
        a.id === id ? { ...a, status: 'resolved' } : a
      );
      return backendAlerts[0];
    },
  };

  const controller = createNotificationController({
    api: mockApi,
    getState: () => state,
    setState: (updater) => {
      state = updater(state);
    },
  });

  await controller.load();
  assert.equal(state.unreadCount, 1);
  assert.equal(refreshCount, 1);

  // 403 failure must NOT change alert status or unreadCount
  const failedAck = await controller.acknowledge('ALT-10');
  assert.equal(failedAck, false);
  assert.equal(state.alerts[0].status, 'dispatched');
  assert.equal(state.unreadCount, 1);
  assert.match(state.actionError || '', /403/);
  assert.equal(state.actionSuccess, null);

  // Authorized acknowledge updates state and refreshes from backend
  denyMutations = false;
  const okAck = await controller.acknowledge('ALT-10');
  assert.equal(okAck, true);
  assert.equal(state.alerts[0].status, 'acknowledged');
  assert.equal(state.unreadCount, 0);
  assert.equal(refreshCount, 2);
  assert.match(state.actionSuccess || '', /acknowledged/);

  // Silence refreshes state
  const okSilence = await controller.silence('ALT-10', {
    silence_duration_minutes: 60,
    reason: 'Maintenance window',
  });
  assert.equal(okSilence, true);
  assert.equal(state.alerts[0].status, 'muted');
  assert.equal(refreshCount, 3);

  // Resolve refreshes state
  const okResolve = await controller.resolve('ALT-10');
  assert.equal(okResolve, true);
  assert.equal(state.alerts[0].status, 'resolved');
  assert.equal(refreshCount, 4);
});

test('computeUnreadCount counts dispatched and pending fallback alerts, excludes acknowledged/muted/resolved, and uses backend active_alerts total', () => {
  const mixedAlerts: AlertNotificationApiResponse[] = [
    {
      id: 'ALT-A',
      incident_id: null,
      rule_code: 'CS-001',
      title: 'Dispatched Alert',
      severity: 'critical',
      channel: 'PagerDuty',
      status: 'dispatched',
      target_asset: '10.0.0.1',
      summary: 'Active unacknowledged alert.',
      payload_json: null,
      dispatched_at: '2026-12-20T10:00:00Z',
      acknowledged_at: null,
      acknowledged_by: null,
      acknowledged_role: null,
      silence_reason: null,
      silenced_until: null,
      created_at: '2026-12-20T10:00:00Z',
    },
    {
      id: 'ALT-P',
      incident_id: null,
      rule_code: 'CS-005',
      title: 'Pending Alert',
      severity: 'high',
      channel: 'Webhook',
      status: 'pending',
      target_asset: '10.0.0.5',
      summary: 'Pending active alert awaiting dispatch confirmation.',
      payload_json: null,
      dispatched_at: '2026-12-20T09:58:00Z',
      acknowledged_at: null,
      acknowledged_by: null,
      acknowledged_role: null,
      silence_reason: null,
      silenced_until: null,
      created_at: '2026-12-20T09:58:00Z',
    },
    {
      id: 'ALT-B',
      incident_id: null,
      rule_code: 'CS-002',
      title: 'Acknowledged Alert',
      severity: 'high',
      channel: 'Slack',
      status: 'acknowledged',
      target_asset: '10.0.0.2',
      summary: 'Already acknowledged.',
      payload_json: null,
      dispatched_at: '2026-12-20T09:50:00Z',
      acknowledged_at: '2026-12-20T09:55:00Z',
      acknowledged_by: 'Sam Analyst',
      acknowledged_role: 'security_analyst',
      silence_reason: null,
      silenced_until: null,
      created_at: '2026-12-20T09:50:00Z',
    },
    {
      id: 'ALT-C',
      incident_id: null,
      rule_code: 'CS-003',
      title: 'Muted Alert',
      severity: 'medium',
      channel: 'Email',
      status: 'muted',
      target_asset: '10.0.0.3',
      summary: 'Muted during maintenance.',
      payload_json: null,
      dispatched_at: '2026-12-20T09:40:00Z',
      acknowledged_at: null,
      acknowledged_by: null,
      acknowledged_role: null,
      silence_reason: 'Maintenance',
      silenced_until: '2026-12-20T12:00:00Z',
      created_at: '2026-12-20T09:40:00Z',
    },
    {
      id: 'ALT-D',
      incident_id: null,
      rule_code: 'CS-004',
      title: 'Resolved Alert',
      severity: 'low',
      channel: 'Webhook',
      status: 'resolved',
      target_asset: '10.0.0.4',
      summary: 'Resolved alert.',
      payload_json: null,
      dispatched_at: '2026-12-20T09:30:00Z',
      acknowledged_at: null,
      acknowledged_by: null,
      acknowledged_role: null,
      silence_reason: null,
      silenced_until: null,
      created_at: '2026-12-20T09:30:00Z',
    },
  ];

  // Fallback count without summary counts both dispatched and pending, excluding acknowledged/muted/resolved
  assert.equal(computeUnreadCount(null, mixedAlerts), 2);
  assert.equal(
    computeUnreadCount(null, mixedAlerts.filter((a) => a.status === 'pending')),
    1
  );
  assert.equal(
    computeUnreadCount(
      null,
      mixedAlerts.filter((a) => a.status === 'acknowledged' || a.status === 'muted' || a.status === 'resolved')
    ),
    0
  );

  // Summary active_alerts reflects backend DB total (including alerts beyond page size)
  const summaryWithMoreActive: AlertSummaryApiResponse = {
    total_alerts: 30,
    active_alerts: 3,
    acknowledged_alerts: 15,
    muted_alerts: 5,
    resolved_alerts: 7,
    by_channel: [],
    by_severity: {},
    rate_limiter_active: true,
  };
  assert.equal(computeUnreadCount(summaryWithMoreActive, mixedAlerts), 3);

  // Zero active_alerts yields 0 even when total_alerts > 0
  const allTriagedSummary: AlertSummaryApiResponse = {
    ...summaryWithMoreActive,
    active_alerts: 0,
    acknowledged_alerts: 18,
  };
  assert.equal(computeUnreadCount(allTriagedSummary, mixedAlerts), 0);
});

test('api client exports telemetry connector, global search, and preferences methods', () => {
  assert.equal(typeof api.getConnectors, 'function');
  assert.equal(typeof api.getConnectorById, 'function');
  assert.equal(typeof api.createConnector, 'function');
  assert.equal(typeof api.updateConnector, 'function');
  assert.equal(typeof api.deleteConnector, 'function');
  assert.equal(typeof api.testConnector, 'function');
  assert.equal(typeof api.ingestConnectorTelemetry, 'function');
  assert.equal(typeof api.globalSearch, 'function');
  assert.equal(typeof api.getUserPreferences, 'function');
  assert.equal(typeof api.updateUserPreferences, 'function');
});

test('isGlobalSearchShortcut recognizes Ctrl+K and macOS Cmd+K and ignores invalid chords', () => {
  assert.equal(isGlobalSearchShortcut({ key: 'k', ctrlKey: true }), true);
  assert.equal(isGlobalSearchShortcut({ key: 'K', metaKey: true }), true);
  assert.equal(isGlobalSearchShortcut({ key: 'k', ctrlKey: false, metaKey: false }), false);
  assert.equal(isGlobalSearchShortcut({ key: 'k', ctrlKey: true, shiftKey: true }), false);
  assert.equal(isGlobalSearchShortcut({ key: 'k', ctrlKey: true, altKey: true }), false);
  assert.equal(isGlobalSearchShortcut({ key: 'p', ctrlKey: true }), false);
});

test('GlobalSearchController handles open/close, minimum query length, real results, keyboard navigation, and empty/error/401 states', async () => {
  let state: GlobalSearchState = createInitialGlobalSearchState();
  const calls: string[] = [];
  let mode: 'ok' | 'empty' | 'error' | '401' = 'ok';

  const mockSearchApi: GlobalSearchApiPort = {
    async globalSearch(query) {
      calls.push(query);
      if (mode === '401') {
        throw new ApiClientError('Authentication required.', 401);
      }
      if (mode === 'error') {
        throw new ApiClientError('Database query failed.', 500);
      }
      if (mode === 'empty') {
        return {
          query,
          total_results: 0,
          incidents: [],
          events: [],
          alerts: [],
          detection_rules: [],
          counts: { incidents: 0, events: 0, alerts: 0, detection_rules: 0 },
        };
      }
      return {
        query,
        total_results: 2,
        incidents: [
          {
            entity_type: 'incident',
            id: 'INC-101',
            title: 'Cobalt Strike Beacon',
            subtitle: 'fin-app-01',
            severity: 'critical',
            status: 'investigating',
            target_page: 'incidents',
          },
        ],
        events: [],
        alerts: [],
        detection_rules: [
          {
            entity_type: 'rule',
            id: 'RUL-101',
            title: '[CS-003] C2_COBALT_STRIKE',
            subtitle: 'Malware · T1071',
            severity: 'critical',
            status: 'active',
            target_page: 'detection',
            metadata: { code: 'CS-003' },
          },
        ],
        counts: { incidents: 1, events: 0, alerts: 0, detection_rules: 1 },
      };
    },
  };

  const controller = createGlobalSearchController({
    apiPort: mockSearchApi,
    getState: () => state,
    setState: (updater) => {
      state = updater(state);
    },
    debounceMs: 0,
  });

  // Open & close (Escape triggers close)
  controller.open();
  assert.equal(state.isOpen, true);
  controller.close();
  assert.equal(state.isOpen, false);

  // Short queries (< 2 chars) must NOT invoke backend API
  controller.open();
  controller.setQuery('c');
  assert.equal(calls.length, 0);
  assert.equal(state.results, null);

  // Valid query returns real results and sets initial keyboard selection
  controller.setQuery('Cobalt');
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(calls, ['Cobalt']);
  assert.equal(state.results?.total_results, 2);
  assert.equal(getFlattenedSearchItems(state.results).length, 2);
  assert.equal(controller.getSelectedItem()?.id, 'INC-101');
  controller.moveSelection(1);
  assert.equal(controller.getSelectedItem()?.id, 'RUL-101');
  assert.equal(controller.getSelectedItem()?.target_page, 'detection');

  // Empty response
  mode = 'empty';
  controller.setQuery('nonexistent');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(state.results?.total_results, 0);
  assert.equal(state.selectedIndex, -1);
  assert.equal(state.error, null);

  // Backend error response
  mode = 'error';
  controller.setQuery('cobalt');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(state.isUnauthorized, false);
  assert.match(state.error || '', /Database query failed/);
  assert.equal(state.results, null);

  // Unauthorized (401) response
  mode = '401';
  controller.setQuery('cobalt');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(state.isUnauthorized, true);
  assert.match(state.error || '', /unauthorized/i);
  assert.equal(state.results, null);

  controller.dispose();
});

test('GlobalSearchController ignores stale out-of-order responses from earlier queries', async () => {
  let state: GlobalSearchState = createInitialGlobalSearchState();
  let resolveFirst!: (val: GlobalSearchApiResponse) => void;
  let resolveSecond!: (val: GlobalSearchApiResponse) => void;

  const mockSearchApi: GlobalSearchApiPort = {
    globalSearch(query) {
      return new Promise((resolve) => {
        if (query === 'cobalt') {
          resolveFirst = resolve;
        } else {
          resolveSecond = resolve;
        }
      });
    },
  };

  const controller = createGlobalSearchController({
    apiPort: mockSearchApi,
    getState: () => state,
    setState: (updater) => {
      state = updater(state);
    },
    debounceMs: 0,
  });

  controller.open();
  controller.setQuery('cobalt');
  controller.setQuery('mimikatz');

  // Newer response resolves FIRST
  resolveSecond({
    query: 'mimikatz',
    total_results: 1,
    incidents: [
      {
        entity_type: 'incident',
        id: 'INC-NEW',
        title: 'Mimikatz Credential Dump',
        subtitle: 'dc-primary-01',
        target_page: 'incidents',
      },
    ],
    events: [],
    alerts: [],
    detection_rules: [],
    counts: { incidents: 1, events: 0, alerts: 0, detection_rules: 0 },
  });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(state.results?.query, 'mimikatz');
  assert.equal(state.results?.incidents[0].id, 'INC-NEW');

  // Stale older response resolves AFTERWARD — must NOT overwrite newer results
  resolveFirst({
    query: 'cobalt',
    total_results: 1,
    incidents: [
      {
        entity_type: 'incident',
        id: 'INC-STALE',
        title: 'Stale Cobalt Result',
        subtitle: 'old',
        target_page: 'incidents',
      },
    ],
    events: [],
    alerts: [],
    detection_rules: [],
    counts: { incidents: 1, events: 0, alerts: 0, detection_rules: 0 },
  });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(state.results?.query, 'mimikatz');
  assert.equal(state.results?.incidents[0].id, 'INC-NEW');

  controller.dispose();
});

test('PreferencesController persists updates across reload and never sets false success on backend error', async () => {
  let state: PreferencesState = createInitialPreferencesState();
  let serverStore: UserPreferencesApiResponse = {
    id: 'pref-1',
    user_id: 'usr-1',
    default_landing_page: 'overview',
    events_page_size: 25,
    timezone: 'UTC',
    default_report_format: 'json',
    alert_min_severity: 'low',
    compact_tables: false,
    auto_refresh_events: true,
    updated_at: '2026-12-20T10:00:00Z',
  };
  let failNextSave = false;

  const mockPrefsApi: PreferencesApiPort = {
    async getUserPreferences() {
      return { ...serverStore };
    },
    async updateUserPreferences(payload) {
      if (failNextSave) {
        throw new ApiClientError('Validation or server error.', 500);
      }
      serverStore = {
        ...serverStore,
        ...payload,
        updated_at: '2026-12-20T10:05:00Z',
      };
      return { ...serverStore };
    },
  };

  const controller = createPreferencesController({
    apiPort: mockPrefsApi,
    getState: () => state,
    setState: (updater) => {
      state = updater(state);
    },
  });

  // Initial load
  await controller.load();
  assert.equal(state.hasLoaded, true);
  assert.equal(state.preferences?.default_landing_page, 'overview');

  // Save valid updates
  const saved = await controller.save({
    default_landing_page: 'incidents',
    events_page_size: 50,
    compact_tables: true,
  });
  assert.equal(saved, true);
  assert.equal(state.saveSuccess, true);
  assert.equal(state.saveError, null);
  assert.equal(state.preferences?.default_landing_page, 'incidents');

  // Simulate refresh / re-login load
  state = createInitialPreferencesState();
  await controller.load();
  assert.equal(state.preferences?.default_landing_page, 'incidents');
  assert.equal(state.preferences?.events_page_size, 50);
  assert.equal(state.preferences?.compact_tables, true);

  // Backend failure must NOT show false success and must retain last persisted preferences
  failNextSave = true;
  const failedSave = await controller.save({ default_landing_page: 'reports' });
  assert.equal(failedSave, false);
  assert.equal(state.saveSuccess, false);
  assert.match(state.saveError || '', /Validation or server error/);
  assert.equal(state.preferences?.default_landing_page, 'incidents');
});

test('Header and SettingsPage do not contain unsupported Hardware MFA Enforced claims', () => {
  const headerPath = path.resolve('src/components/layout/Header.tsx');
  const settingsPath = path.resolve('src/pages/SettingsPage.tsx');
  const appShellPath = path.resolve('src/components/layout/AppShell.tsx');

  const headerSource = fs.readFileSync(headerPath, 'utf8');
  const settingsSource = fs.readFileSync(settingsPath, 'utf8');
  const appShellSource = fs.readFileSync(appShellPath, 'utf8');

  assert.equal(headerSource.includes('Hardware MFA Enforced'), false);
  assert.equal(settingsSource.includes('Hardware MFA Enforced'), false);
  assert.equal(appShellSource.includes('.header-search input'), false);
});

test('M3-A: normalizeIncidentStatus and mapIncident normalize false-positive to false_positive and format label', () => {
  assert.equal(normalizeIncidentStatus('false-positive'), 'false_positive');
  assert.equal(normalizeIncidentStatus('false_positive'), 'false_positive');
  assert.equal(formatIncidentStatusLabel('false-positive'), 'FALSE POSITIVE');
  assert.equal(formatIncidentStatusLabel('false_positive'), 'FALSE POSITIVE');
  assert.deepEqual(getIncidentStatusBadgeStyle('false_positive'), {
    backgroundColor: 'var(--bg-hover)',
    color: 'var(--text-secondary)',
  });

  const legacyIncident: IncidentApiResponse = {
    id: 'inc-legacy-fp',
    title: 'Benign Scanner',
    severity: 'medium',
    status: 'false-positive',
    assignee_name: 'Rajratna',
    assignee_role: 'Admin',
    affected_asset: '10.0.0.5',
    events_count: 3,
    mitre_tactic: 'T1595',
    summary: 'Verified benign.',
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-20T10:15:00Z',
  };
  const mapped = mapIncident(legacyIncident);
  assert.equal(mapped.status, 'false_positive');
});

test('M3-A & M3-B: deriveOverviewIncidentMetrics counts resolved + false_positive without double-counting and handles stats failure', () => {
  const canonical = deriveOverviewIncidentMetrics(
    { new: 2, investigating: 3, contained: 1, resolved: 4, false_positive: 2 },
    null
  );
  assert.equal(canonical.available, true);
  assert.equal(canonical.openCount, 6);
  assert.equal(canonical.resolvedCount, 6);
  assert.equal(canonical.resolvedOnlyCount, 4);
  assert.equal(canonical.falsePositiveCount, 2);
  assert.equal(canonical.openDisplay, '6');
  assert.equal(canonical.resolvedDisplay, '6');

  // Legacy key supported without double-counting when both keys are present
  const legacyOnly = deriveOverviewIncidentMetrics(
    { resolved: 3, 'false-positive': 2 },
    null
  );
  assert.equal(legacyOnly.resolvedCount, 5);

  const bothKeysNoDoubleCount = deriveOverviewIncidentMetrics(
    { resolved: 3, false_positive: 2, 'false-positive': 2 },
    null
  );
  assert.equal(bothKeysNoDoubleCount.resolvedCount, 5);

  // Stats error never silently becomes 0
  const failed = deriveOverviewIncidentMetrics(null, 'Stats endpoint 500');
  assert.equal(failed.available, false);
  assert.equal(failed.openCount, null);
  assert.equal(failed.resolvedCount, null);
  assert.equal(failed.openDisplay, '—');
  assert.equal(failed.resolvedDisplay, '—');
});

test('M3-B: mapEventTrendToChartData and api.getEventTrend handle real, empty, and failed responses', async () => {
  assert.equal(typeof api.getEventTrend, 'function');

  const sampleTrend: EventTrendApiResponse = {
    hours: 24,
    bucket_hours: 2,
    window_start: '2026-12-20T12:00:00Z',
    window_end: '2026-12-21T12:00:00Z',
    total_events: 5,
    flagged_events: 2,
    blocked_events: 3,
    buckets: [
      {
        bucket_start: '2026-12-21T08:00:00Z',
        bucket_end: '2026-12-21T10:00:00Z',
        total_events: 2,
        flagged_events: 1,
        blocked_events: 1,
      },
      {
        bucket_start: '2026-12-21T10:00:00Z',
        bucket_end: '2026-12-21T12:00:00Z',
        total_events: 3,
        flagged_events: 1,
        blocked_events: 2,
      },
    ],
  };

  const mappedPopulated = mapEventTrendToChartData(sampleTrend);
  assert.equal(mappedPopulated.hasEvents, true);
  assert.equal(mappedPopulated.hours, 24);
  assert.equal(mappedPopulated.chartData.length, 2);
  assert.equal(mappedPopulated.chartData[0].time, '08:00Z');
  assert.equal(mappedPopulated.chartData[0].totalEvents, 2);
  assert.equal(mappedPopulated.chartData[1].blockedEvents, 2);
  assert.equal(mappedPopulated.chartData[1].flaggedEvents, 1);

  const emptyTrend: EventTrendApiResponse = {
    ...sampleTrend,
    total_events: 0,
    flagged_events: 0,
    blocked_events: 0,
    buckets: sampleTrend.buckets.map((b) => ({
      ...b,
      total_events: 0,
      flagged_events: 0,
      blocked_events: 0,
    })),
  };
  const mappedEmpty = mapEventTrendToChartData(emptyTrend);
  assert.equal(mappedEmpty.hasEvents, false);
  assert.equal(mappedEmpty.totalEvents, 0);

  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (input: RequestInfo | URL) => {
      const url = String(input);
      assert.match(url, /\/api\/events\/trend\?hours=12/);
      return new Response(JSON.stringify({ detail: 'Event trend failed' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      });
    };
    await assert.rejects(
      () => api.getEventTrend(12),
      (err: unknown) => err instanceof ApiClientError && err.status === 500
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('M3-B: deriveCoreGatewayHealth never fabricates healthy or HTTP 200 status on failure', () => {
  const healthyResponse: HealthApiResponse = {
    status: 'ok',
    app_name: 'CyberShield AI API',
    version: '0.2.0',
    environment: 'development',
    database_status: 'healthy',
    timestamp: '2026-12-21T12:00:00Z',
  };
  const liveView = deriveCoreGatewayHealth(healthyResponse, null);
  assert.equal(liveView.reachable, true);
  assert.equal(liveView.badgeLabel, 'FastAPI Operational');
  assert.equal(liveView.apiStatusLabel, 'ok');
  assert.equal(liveView.databaseStatusLabel, 'healthy');

  const degradedDbView = deriveCoreGatewayHealth(
    { ...healthyResponse, status: 'degraded', database_status: 'unhealthy' },
    null
  );
  assert.equal(degradedDbView.reachable, true);
  assert.equal(degradedDbView.badgeLabel, 'Degraded');
  assert.equal(degradedDbView.dbHealthy, false);

  const failedView = deriveCoreGatewayHealth(null, 'Connection refused');
  assert.equal(failedView.reachable, false);
  assert.equal(failedView.badgeLabel, 'Unavailable');
  assert.equal(failedView.apiStatusLabel, 'Unavailable');
  assert.equal(failedView.databaseStatusLabel, 'Unavailable (API unreachable)');
  assert.match(failedView.errorMessage, /Connection refused/);

  // Even if stale healthData were passed alongside a new error, error clears health to Unavailable
  const staleWithError = deriveCoreGatewayHealth(healthyResponse, 'Timeout');
  assert.equal(staleWithError.reachable, false);
  assert.equal(staleWithError.badgeLabel, 'Unavailable');
});

test('M3-B: OverviewPage uses real endpoints, clears stale health, removes EVENT_TREND_DATA/MOCK_SYSTEM_HEALTH, and states SLA limitations', () => {
  const overviewPath = path.resolve('src/pages/OverviewPage.tsx');
  const overviewSource = fs.readFileSync(overviewPath, 'utf8');

  assert.equal(overviewSource.includes('EVENT_TREND_DATA'), false);
  assert.equal(overviewSource.includes('MOCK_SYSTEM_HEALTH'), false);
  assert.equal(overviewSource.includes('100% audited'), false);
  assert.equal(overviewSource.includes('HTTP 200 OK'), false);
  assert.equal(overviewSource.includes("incidentStats['false-positive'] || 0"), false);

  assert.match(overviewSource, /getEventTrend/);
  assert.match(overviewSource, /setHealthData\(null\)/);
  assert.match(overviewSource, /setIncidentStats\(null\)/);
  assert.match(overviewSource, /Stored security events/);
  assert.match(overviewSource, /activeRulesCount/);
  assert.match(overviewSource, /Distribution across all/);
  assert.match(overviewSource, /SLA_LIMITATION_NOTICE/);
  assert.equal(SLA_LIMITATION_NOTICE, 'Latency and uptime SLA metrics are not instrumented.');
});

test('M4: threatIntelStore awaits backend confirmation, preserves status on 403/401/404/422/500/network/timeout, and allows retry', async () => {
  const initialIocs = [
    mapThreatIndicator({
      id: 'IOC-101',
      indicator_type: 'ip',
      value: '198.51.100.77',
      threat_score: 90,
      adversary: 'Test Actor',
      confidence: 'High',
      status: 'active',
      source: 'Simulated Threat Intelligence Feed',
      tags: 'Scanner',
      last_seen_at: '2026-12-21T10:00:00Z',
      created_at: '2026-12-21T09:00:00Z',
    }),
    mapThreatIndicator({
      id: 'IOC-102',
      indicator_type: 'domain',
      value: 'bad-domain.example',
      threat_score: 85,
      adversary: 'Test Cluster',
      confidence: 'Confirmed',
      status: 'monitoring',
      source: 'Simulated Threat Intelligence Feed',
      tags: 'C2',
      last_seen_at: '2026-12-21T10:00:00Z',
      created_at: '2026-12-21T09:00:00Z',
    }),
  ];

  type Mode = '403' | '401' | '404' | '422' | '500' | 'network' | 'timeout' | 'ok';
  let mode: Mode = '403';

  const mockPort: ThreatIntelApiPort = {
    async updateThreatIndicatorStatus(id, payload) {
      if (mode === '403') throw new ApiClientError('Access forbidden for viewer role.', 403);
      if (mode === '401') throw new ApiClientError('Not authenticated.', 401);
      if (mode === '404') throw new ApiClientError(`Indicator '${id}' not found.`, 404);
      if (mode === '422') throw new ApiClientError('Invalid status payload.', 422);
      if (mode === '500') throw new ApiClientError('Database write error.', 500);
      if (mode === 'network') throw new ApiClientError('Failed to connect to backend.', 0);
      if (mode === 'timeout') {
        const abortErr = new Error('Request timed out');
        abortErr.name = 'AbortError';
        throw abortErr;
      }

      const existing = initialIocs.find((i) => i.id === id)!;
      return {
        id,
        indicator_type: existing.type,
        value: existing.indicator,
        threat_score: existing.threatScore,
        adversary: existing.adversary,
        confidence: existing.confidence,
        status: payload.status || 'blocked',
        source: 'Simulated Threat Intelligence Feed',
        tags: existing.tags.join(', '),
        last_seen_at: '2026-12-21T11:00:00Z',
        created_at: '2026-12-21T09:00:00Z',
      };
    },
  };

  const store = createThreatIntelStore({
    apiPort: mockPort,
    mapIndicator: mapThreatIndicator,
    initialIocs,
  });

  // 403 Forbidden -> stays 'active', shows permission error, retry button remains usable
  assert.equal(await store.blockIOC('IOC-101'), false);
  assert.equal(store.getSnapshot().iocs[0].status, 'active');
  assert.deepEqual(store.getSnapshot().blockingIds, []);
  assert.equal(store.getSnapshot().actionSuccess, null);
  assert.match(store.getSnapshot().actionError || '', /Permission denied \(403\)/);

  // 401 Unauthorized -> stays 'active', shows auth error
  mode = '401';
  assert.equal(await store.blockIOC('IOC-101'), false);
  assert.equal(store.getSnapshot().iocs[0].status, 'active');
  assert.match(store.getSnapshot().actionError || '', /Authentication required \(401\)/);

  // 404 / 422 / 500 -> stays 'active' and surfaces HTTP status + backend detail
  for (const errMode of ['404', '422', '500'] as const) {
    mode = errMode;
    assert.equal(await store.blockIOC('IOC-101'), false);
    assert.equal(store.getSnapshot().iocs[0].status, 'active');
    assert.match(store.getSnapshot().actionError || '', new RegExp(`HTTP ${errMode}`));
  }

  // Network & Timeout -> stays 'active' and surfaces connection error
  mode = 'network';
  assert.equal(await store.blockIOC('IOC-101'), false);
  assert.equal(store.getSnapshot().iocs[0].status, 'active');
  assert.match(store.getSnapshot().actionError || '', /Connection failed/i);

  mode = 'timeout';
  assert.equal(await store.blockIOC('IOC-101'), false);
  assert.equal(store.getSnapshot().iocs[0].status, 'active');
  assert.match(store.getSnapshot().actionError || '', /Connection failed/i);

  // Retry after failures succeeds cleanly using backend response
  mode = 'ok';
  assert.equal(await store.blockIOC('IOC-101'), true);
  assert.equal(store.getSnapshot().iocs[0].status, 'blocked');
  assert.equal(store.getSnapshot().iocs[1].status, 'monitoring');
  assert.equal(store.getSnapshot().actionError, null);
  assert.match(store.getSnapshot().actionSuccess || '', /198\.51\.100\.77.*blocked/i);

  // Dismiss feedback clears messages
  store.clearFeedback();
  assert.equal(store.getSnapshot().actionSuccess, null);
  assert.equal(store.getSnapshot().actionError, null);
});

test('M4: threatIntelStore prevents duplicate concurrent calls on same IOC and supports independent concurrent IOCs', async () => {
  const initialIocs = [
    mapThreatIndicator({
      id: 'IOC-A',
      indicator_type: 'ip',
      value: '203.0.113.10',
      threat_score: 91,
      adversary: 'Actor A',
      confidence: 'High',
      status: 'active',
      source: 'Simulated Feed',
      tags: 'Brute Force',
      created_at: '2026-12-21T09:00:00Z',
    }),
    mapThreatIndicator({
      id: 'IOC-B',
      indicator_type: 'domain',
      value: 'c2-b.example',
      threat_score: 88,
      adversary: 'Actor B',
      confidence: 'Confirmed',
      status: 'monitoring',
      source: 'Simulated Feed',
      tags: 'C2',
      created_at: '2026-12-21T09:00:00Z',
    }),
  ];

  const calls: string[] = [];
  let resolveA!: (val: ThreatIndicatorApiResponse) => void;
  let resolveB!: (val: ThreatIndicatorApiResponse) => void;

  const mockPort: ThreatIntelApiPort = {
    updateThreatIndicatorStatus(id) {
      calls.push(id);
      return new Promise<ThreatIndicatorApiResponse>((resolve) => {
        if (id === 'IOC-A') resolveA = resolve;
        else resolveB = resolve;
      });
    },
  };

  const store = createThreatIntelStore({
    apiPort: mockPort,
    mapIndicator: mapThreatIndicator,
    initialIocs,
  });

  // Start IOC-A and immediately attempt duplicate click + independent IOC-B
  const promiseA1 = store.blockIOC('IOC-A');
  const promiseA2 = store.blockIOC('IOC-A');
  const promiseB = store.blockIOC('IOC-B');

  assert.equal(await promiseA2, false);
  assert.deepEqual(calls, ['IOC-A', 'IOC-B']);
  assert.deepEqual(store.getSnapshot().blockingIds.sort(), ['IOC-A', 'IOC-B']);

  // Before backend confirmation arrives, neither IOC is prematurely marked 'blocked'
  assert.equal(store.getSnapshot().iocs[0].status, 'active');
  assert.equal(store.getSnapshot().iocs[1].status, 'monitoring');

  // IOC-B finishes first while IOC-A remains pending
  resolveB({
    id: 'IOC-B',
    indicator_type: 'domain',
    value: 'c2-b.example',
    threat_score: 88,
    adversary: 'Actor B',
    confidence: 'Confirmed',
    status: 'blocked',
    source: 'Simulated Feed',
    tags: 'C2',
    created_at: '2026-12-21T09:00:00Z',
  });
  assert.equal(await promiseB, true);
  assert.equal(store.getSnapshot().iocs[1].status, 'blocked');
  assert.equal(store.getSnapshot().iocs[0].status, 'active');
  assert.deepEqual(store.getSnapshot().blockingIds, ['IOC-A']);

  // IOC-A finishes
  resolveA({
    id: 'IOC-A',
    indicator_type: 'ip',
    value: '203.0.113.10',
    threat_score: 91,
    adversary: 'Actor A',
    confidence: 'High',
    status: 'blocked',
    source: 'Simulated Feed',
    tags: 'Brute Force',
    created_at: '2026-12-21T09:00:00Z',
  });
  assert.equal(await promiseA1, true);
  assert.equal(store.getSnapshot().iocs[0].status, 'blocked');
  assert.deepEqual(store.getSnapshot().blockingIds, []);
  assert.match(formatThreatIntelBlockError(new ApiClientError('Forbidden', 403)), /403/);
});

test('M4: ThreatIntelligencePage removes optimistic error retention and uses accessible feedback', () => {
  const pagePath = path.resolve('src/pages/ThreatIntelligencePage.tsx');
  const pageSource = fs.readFileSync(pagePath, 'utf8');

  assert.equal(pageSource.includes('Retain optimistic state update'), false);
  assert.match(pageSource, /createThreatIntelStore/);
  assert.match(pageSource, /Blocking\.\.\./);
  assert.match(pageSource, /role="alert"/);
  assert.match(pageSource, /role="status"/);
});

test('M5: api.simulateDetectionRule serializes limit and days_back query params, omits missing params, and propagates API errors', async () => {
  const originalFetch = globalThis.fetch;
  const requestedUrls: string[] = [];

  try {
    globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      requestedUrls.push(url);
      assert.equal(init?.method, 'POST');

      if (url.includes('fail-422')) {
        return new Response(JSON.stringify({ detail: 'Invalid simulation parameters' }), {
          status: 422,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(
        JSON.stringify({
          rule_id: 'rule-1',
          rule_code: 'CS-001',
          events_scanned: 50,
          match_count: 2,
          matched_events: [],
          conditions_evaluated: ['event_type keyword match', 'scan scope: limit=50, days_back=7'],
          unsupported_conditions: [],
          is_full_simulation: true,
          evaluation_notes: 'Simulated 50 events.',
          disclaimer: 'Simulation only.',
        }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    };

    const withBoth = await api.simulateDetectionRule('rule-1', { limit: 50, daysBack: 7 });
    assert.equal(withBoth.events_scanned, 50);
    assert.equal(withBoth.match_count, 2);

    await api.simulateDetectionRule('rule-1', {});
    await api.simulateDetectionRule('rule-1');

    assert.match(requestedUrls[0], /\/api\/detection-rules\/rule-1\/simulate\?limit=50&days_back=7$/);
    assert.match(requestedUrls[1], /\/api\/detection-rules\/rule-1\/simulate$/);
    assert.match(requestedUrls[2], /\/api\/detection-rules\/rule-1\/simulate$/);

    await assert.rejects(
      () => api.simulateDetectionRule('fail-422', { limit: 50, daysBack: 7 }),
      (err: unknown) => err instanceof ApiClientError && err.status === 422
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('L1: api.getAuditLogs serializes search, target, operator, action params, omits blanks, and propagates errors', async () => {
  const originalFetch = globalThis.fetch;
  const requestedUrls: string[] = [];

  try {
    globalThis.fetch = async (input: RequestInfo | URL) => {
      const url = String(input);
      requestedUrls.push(url);

      if (url.includes('search=forbidden')) {
        return new Response(JSON.stringify({ detail: 'Insufficient role privileges' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(
        JSON.stringify({
          items: [
            {
              id: 'audit-1',
              operator: 'Alice Mercer',
              role: 'security_analyst',
              action: 'RULE_UPDATED:CS-001',
              target: 'Rule:alpha-node',
              ip_address: '127.0.0.1',
              status: 'SUCCESS',
              verification_hash: 'a'.repeat(64),
              timestamp: '2026-12-22T12:00:00Z',
            },
          ],
          total: 1,
          page: 1,
          page_size: 25,
          total_pages: 1,
        }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    };

    const res = await api.getAuditLogs({ page: 1, pageSize: 25, search: '  alpha-node  ' });
    assert.equal(res.total, 1);
    assert.equal(res.items[0].target, 'Rule:alpha-node');

    await api.getAuditLogs({
      page: 2,
      pageSize: 10,
      operator: 'Alice',
      action: 'RULE_UPDATED',
      target: 'alpha-node',
      search: '   ',
    });

    await api.getAuditLogs();

    assert.match(requestedUrls[0], /\/api\/audit-logs\?page=1&page_size=25&search=alpha-node$/);
    assert.match(
      requestedUrls[1],
      /\/api\/audit-logs\?page=2&page_size=10&operator=Alice&action=RULE_UPDATED&target=alpha-node$/
    );
    assert.match(requestedUrls[2], /\/api\/audit-logs$/);

    await assert.rejects(
      () => api.getAuditLogs({ search: 'forbidden' }),
      (err: unknown) => err instanceof ApiClientError && err.status === 403
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('L1: AuditLogsPage queries unified search param and protects against stale responses', () => {
  const pagePath = path.resolve('src/pages/AuditLogsPage.tsx');
  const pageSource = fs.readFileSync(pagePath, 'utf8');

  assert.match(pageSource, /search:\s*trimmed\s*\?\s*trimmed\s*:\s*undefined/);
  assert.match(pageSource, /requestSeqRef/);
  assert.match(pageSource, /Search action, operator, or target\.\.\./);
});

test('Phase 1 Theme Foundation: default, saved light/dark, system, invalid fallback, persistence, and OS change listener', () => {
  const createMemoryStorage = (initial?: Record<string, string>): ThemeStoragePort & { data: Record<string, string> } => {
    const data: Record<string, string> = { ...(initial || {}) };
    return {
      data,
      getItem: (key) => (Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null),
      setItem: (key, value) => {
        data[key] = value;
      },
    };
  };

  const createMockMedia = (initialDark: boolean) => {
    const listeners = new Set<() => void>();
    const mql: MediaQueryListLike = {
      matches: initialDark,
      addEventListener: (_type, listener) => {
        listeners.add(listener);
      },
      removeEventListener: (_type, listener) => {
        listeners.delete(listener);
      },
    };
    return {
      matchMedia: () => mql,
      setDark: (dark: boolean) => {
        mql.matches = dark;
        for (const listener of listeners) listener();
      },
      listenerCount: () => listeners.size,
    };
  };

  const createMockRoot = (): ThemeRootPort & { attrs: Record<string, string>; style: { colorScheme?: string } } => {
    const attrs: Record<string, string> = {};
    return {
      attrs,
      style: {},
      setAttribute: (name, value) => {
        attrs[name] = value;
      },
    };
  };

  // Pure helpers
  assert.equal(normalizeThemePreference('light'), 'light');
  assert.equal(normalizeThemePreference('dark'), 'dark');
  assert.equal(normalizeThemePreference('system'), 'system');
  assert.equal(normalizeThemePreference('invalid-value'), 'system');
  assert.equal(normalizeThemePreference(null), 'system');
  assert.equal(resolveTheme('system', true), 'dark');
  assert.equal(resolveTheme('system', false), 'light');
  assert.equal(resolveTheme('light', true), 'light');
  assert.equal(resolveTheme('dark', false), 'dark');

  // 1. Default theme resolution follows system preference when unset
  const storage1 = createMemoryStorage();
  const media1 = createMockMedia(false);
  const root1 = createMockRoot();
  const store1 = createThemeStore({ storage: storage1, matchMedia: media1.matchMedia, root: root1 });
  assert.deepEqual(store1.getSnapshot(), { preference: 'system', resolvedTheme: 'light' });
  assert.equal(root1.attrs['data-theme'], 'light');
  assert.equal(root1.style.colorScheme, 'light');

  // 2. Reacts to OS theme changes while in system mode
  const detach1 = store1.attachSystemListener();
  let notifications = 0;
  const unsubscribe1 = store1.subscribe(() => {
    notifications += 1;
  });
  media1.setDark(true);
  assert.deepEqual(store1.getSnapshot(), { preference: 'system', resolvedTheme: 'dark' });
  assert.equal(root1.attrs['data-theme'], 'dark');
  assert.equal(root1.style.colorScheme, 'dark');
  assert.equal(notifications, 1);

  // 3. Explicit preference persists to localStorage and ignores OS changes
  store1.setPreference('light');
  assert.equal(storage1.data[THEME_STORAGE_KEY], 'light');
  assert.deepEqual(store1.getSnapshot(), { preference: 'light', resolvedTheme: 'light' });
  assert.equal(root1.attrs['data-theme'], 'light');
  const countBeforeOsFlip = notifications;
  media1.setDark(false);
  media1.setDark(true);
  assert.equal(store1.getSnapshot().resolvedTheme, 'light');
  assert.equal(notifications, countBeforeOsFlip);

  unsubscribe1();
  detach1();
  assert.equal(media1.listenerCount(), 0);

  // 4. Saved dark preference restores immediately
  const storage2 = createMemoryStorage({ [THEME_STORAGE_KEY]: 'dark' });
  const root2 = createMockRoot();
  const store2 = createThemeStore({ storage: storage2, matchMedia: createMockMedia(false).matchMedia, root: root2 });
  assert.deepEqual(store2.getSnapshot(), { preference: 'dark', resolvedTheme: 'dark' });
  assert.equal(root2.attrs['data-theme'], 'dark');

  // 5. Invalid localStorage value falls back safely to system
  const storage3 = createMemoryStorage({ [THEME_STORAGE_KEY]: 'midnight-neon' });
  const root3 = createMockRoot();
  const store3 = createThemeStore({ storage: storage3, matchMedia: createMockMedia(true).matchMedia, root: root3 });
  assert.deepEqual(store3.getSnapshot(), { preference: 'system', resolvedTheme: 'dark' });
  assert.equal(root3.attrs['data-theme'], 'dark');

  // 6. Unavailable/throwing storage falls back cleanly without throwing
  const brokenStorage: ThemeStoragePort = {
    getItem: () => {
      throw new Error('SecurityError');
    },
    setItem: () => {
      throw new Error('QuotaExceededError');
    },
  };
  const root4 = createMockRoot();
  const store4 = createThemeStore({ storage: brokenStorage, matchMedia: createMockMedia(false).matchMedia, root: root4 });
  assert.deepEqual(store4.getSnapshot(), { preference: 'system', resolvedTheme: 'light' });
  store4.setPreference('dark');
  assert.deepEqual(store4.getSnapshot(), { preference: 'dark', resolvedTheme: 'dark' });
  assert.equal(root4.attrs['data-theme'], 'dark');
});

test('AI analysis response schema structure validation', () => {
  const mockAnalysis: AIIncidentAnalysisResponse = {
    analysis_type: 'Rule-Based Security Analysis',
    incident_id: 'inc-001',
    generated_at: new Date().toISOString(),
    executive_summary: 'Observed automated brute force activity.',
    risk_assessment: {
      severity: 'high',
      risk_level: 'High',
      risk_description: 'Significant threat.',
      priority: 'P2',
      status: 'investigating',
      correlated_events: 5,
    },
    affected_assets: ['10.0.0.5:22'],
    mitre_mapping: [
      {
        technique_id: 'T1110',
        technique_name: 'Brute Force',
        source: 'Detection Rule CS-002',
      },
    ],
    timeline: [
      {
        timestamp: '2026-10-18T10:00:00Z',
        event: 'Incident Created',
        detail: 'Triggered by SSH Brute Force rule',
      },
    ],
    evidence_citations: {
      related_events_count: 5,
      related_events: [
        {
          event_id: 'evt-1',
          timestamp: '2026-10-18T10:00:00Z',
          event_type: 'auth_failure',
          source_ip: '198.51.100.42',
          severity: 'high',
        },
      ],
      related_indicators_count: 1,
      related_indicators: [
        {
          indicator_id: 'ioc-1',
          type: 'ip',
          value: '198.51.100.42',
          threat_score: 85,
          adversary: 'Automated Scanner',
        },
      ],
      investigation_notes_count: 1,
    },
    recommended_actions: ['Block source IP at firewall perimeter.'],
    disclaimer: 'Advisory only.',
  };

  assert.equal(mockAnalysis.analysis_type, 'Rule-Based Security Analysis');
  assert.equal(mockAnalysis.incident_id, 'inc-001');
  assert.equal(mockAnalysis.risk_assessment.risk_level, 'High');
  assert.equal(mockAnalysis.mitre_mapping[0].technique_id, 'T1110');
  assert.equal(mockAnalysis.evidence_citations.related_events.length, 1);
  assert.equal(mockAnalysis.evidence_citations.related_indicators.length, 1);
  assert.ok(mockAnalysis.recommended_actions.length > 0);
});

test('InvestigationPlaybookResponse schema structure validation', () => {
  const mockPlaybook: InvestigationPlaybookResponse = {
    analysis_type: 'Rule-Based Security Analysis',
    generated_at: new Date().toISOString(),
    rule_code: 'CS-001',
    rule_name: 'TOR Exit Node Contact Detection',
    description: 'Detects connections from TOR exit nodes.',
    mitre_id: 'T1090',
    mitre_name: 'Proxy',
    rule_status: 'active',
    total_triggers: 5,
    playbook_steps: {
      containment: ['Block the identified TOR exit node IP.'],
      investigation: ['Identify internal communicating host.'],
      eradication: ['Remove any unauthorized TOR client.'],
      recovery: ['Confirm TOR traffic has ceased.'],
    },
    disclaimer: 'Advisory only.',
  };

  assert.equal(mockPlaybook.rule_code, 'CS-001');
  assert.equal(mockPlaybook.mitre_id, 'T1090');
  assert.equal(mockPlaybook.playbook_steps.containment.length, 1);
  assert.equal(mockPlaybook.playbook_steps.investigation.length, 1);
  assert.equal(mockPlaybook.playbook_steps.eradication.length, 1);
  assert.equal(mockPlaybook.playbook_steps.recovery.length, 1);
});

test('AIEventAnalysisResponse schema structure validation', () => {
  const mockEventAnalysis: AIEventAnalysisResponse = {
    analysis_type: 'Rule-Based Security Analysis',
    event_id: 'evt-001',
    generated_at: new Date().toISOString(),
    event_context: 'Outbound TCP connection to high-risk port 4444.',
    threat_assessment: {
      severity: 'critical',
      risk_level: 'Critical',
      risk_description: 'Immediate threat requiring urgent response.',
      event_type: 'connection_attempt',
      source_ip: '203.0.113.15',
      destination_ip: '10.0.0.10',
      port: 4444,
      protocol: 'TCP',
      status: 'blocked',
      mitre_tactic: 'Command and Control',
    },
    matching_rules: [
      {
        rule_id: 'rule-003',
        code: 'CS-003',
        name: 'Cobalt Strike C2 Beacon Detection',
        severity: 'critical',
        mitre_id: 'T1071',
        mitre_name: 'Application Layer Protocol',
        description: 'Detects C2 communication.',
      },
    ],
    related_indicators: [
      {
        indicator_id: 'ioc-001',
        type: 'ip',
        value: '203.0.113.15',
        threat_score: 95,
        adversary: 'APT29',
        confidence: 'High',
      },
    ],
    related_incidents: [
      {
        incident_id: 'inc-001',
        title: 'C2 Beaconing from 203.0.113.15',
        severity: 'critical',
        status: 'investigating',
      },
    ],
    suggested_next_steps: ['Isolate affected host', 'Revoke credentials'],
    disclaimer: 'Advisory only.',
  };

  assert.equal(mockEventAnalysis.event_id, 'evt-001');
  assert.equal(mockEventAnalysis.threat_assessment.risk_level, 'Critical');
  assert.equal(mockEventAnalysis.matching_rules[0].code, 'CS-003');
  assert.equal(mockEventAnalysis.related_indicators[0].threat_score, 95);
  assert.equal(mockEventAnalysis.suggested_next_steps.length, 2);
});


// Live backend contract tests (connecting to http://127.0.0.1:8000 when active)
test('Live Backend API contract verification', async (t) => {
  const baseUrl = 'http://127.0.0.1:8000';

  let backendRunning = false;
  try {
    const probe = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(1000) });
    if (probe.ok) backendRunning = true;
  } catch {
    backendRunning = false;
  }

  if (!backendRunning) {
    t.skip('FastAPI backend server is not running on http://127.0.0.1:8000. Skipping live contract checks.');
    return;
  }

  await t.test('GET /api/health returns 200 with healthy database (public)', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, 'ok');
    assert.equal(data.database_status, 'healthy');
    assert.ok(data.app_name);
    assert.ok(data.version);
  });

  // Verify protected endpoint rejects unauthenticated access with 401
  await t.test('GET /api/incidents returns 401 when unauthenticated', async () => {
    const res = await fetch(`${baseUrl}/api/incidents`);
    assert.equal(res.status, 401);
  });

  // Obtain real JWT from authentication endpoint
  let authToken = '';
  await t.test('POST /api/auth/login authenticates seeded operator and returns JWT', async () => {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'rajratna',
        password: 'CyberShield2026!Secure',
      }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(data.access_token);
    assert.equal(data.token_type, 'bearer');
    authToken = data.access_token;
  });

  const authHeaders = { Authorization: `Bearer ${authToken}` };

  await t.test('GET /api/auth/me returns operator profile', async () => {
    const res = await fetch(`${baseUrl}/api/auth/me`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const user = await res.json();
    assert.equal(user.username, 'rajratna');
  });

  await t.test('GET /api/events returns paginated security events for authenticated user', async () => {
    const res = await fetch(`${baseUrl}/api/events?page=1&page_size=5`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(data.total >= 25, `Expected >= 25 events, got ${data.total}`);
    assert.equal(data.items.length, 5);
    assert.equal(data.page, 1);
    assert.equal(data.page_size, 5);
  });

  await t.test('GET /api/events filters by severity correctly', async () => {
    const res = await fetch(`${baseUrl}/api/events?severity=critical`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const data = await res.json();
    for (const item of data.items) {
      assert.equal(item.severity, 'critical');
    }
  });

  await t.test('GET /api/detection-rules returns 20 rules sorted by severity', async () => {
    const res = await fetch(`${baseUrl}/api/detection-rules`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const rules = await res.json();
    assert.ok(Array.isArray(rules));
    assert.equal(rules.length, 20);
    assert.equal(rules[0].severity, 'critical');
  });

  await t.test('GET /api/incidents returns at least 10 incidents for authenticated user', async () => {
    const res = await fetch(`${baseUrl}/api/incidents`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const incidents = await res.json();
    assert.ok(Array.isArray(incidents));
    assert.ok(incidents.length >= 10);
  });

  await t.test('GET /api/incidents?sort_by=events_count&sort_order=desc sorts correctly', async () => {
    const res = await fetch(`${baseUrl}/api/incidents?sort_by=events_count&sort_order=desc`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const incidents = await res.json();
    assert.ok(Array.isArray(incidents));
    for (let i = 0; i < incidents.length - 1; i++) {
      assert.ok(
        incidents[i].events_count >= incidents[i + 1].events_count,
        `Expected ${incidents[i].events_count} >= ${incidents[i + 1].events_count}`
      );
    }
  });

  await t.test('GET /api/incidents?sort_by=severity&sort_order=desc orders critical first', async () => {
    const res = await fetch(`${baseUrl}/api/incidents?sort_by=severity&sort_order=desc`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const incidents = await res.json();
    assert.ok(Array.isArray(incidents));
    assert.equal(incidents[0].severity, 'critical');
  });

  await t.test('GET /api/incidents/stats/summary returns status counts dictionary', async () => {
    const res = await fetch(`${baseUrl}/api/incidents/stats/summary`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const stats = await res.json();
    assert.equal(typeof stats, 'object');
    assert.ok(Object.keys(stats).length > 0);
  });

  await t.test('GET /api/audit-logs returns paginated audit records with hashes', async () => {
    const res = await fetch(`${baseUrl}/api/audit-logs?page=1&page_size=5`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(data.total >= 12);
    assert.ok(data.items[0].verification_hash.length === 64);
  });

  await t.test('POST /api/events/ingest ingests valid security event (sensor ingest)', async () => {
    const res = await fetch(`${baseUrl}/api/events/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_ip: '198.51.100.12',
        destination_ip: '10.0.4.15',
        port: 443,
        protocol: 'TCP',
        event_type: 'Standard Health Ping',
      }),
    });
    assert.equal(res.status, 201);
    const data = await res.json();
    assert.equal(data.status, 'ingested');
    assert.ok(data.event.id);
  });

  await t.test('POST /api/events/ingest rejects invalid IP and port numbers', async () => {
    const res = await fetch(`${baseUrl}/api/events/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_ip: 'invalid-ip',
        destination_ip: '10.0.0.1',
        port: 99999,
        protocol: 'TCP',
        event_type: 'Test',
      }),
    });
    assert.equal(res.status, 422);
  });

  await t.test('GET /api/events/non-existent-id returns 404 for authenticated user', async () => {
    const res = await fetch(`${baseUrl}/api/events/non-existent-id-000`, { headers: authHeaders });
    assert.equal(res.status, 404);
  });

  await t.test('GET /api/ai/investigation-playbook/CS-001 returns 200 with playbook steps', async () => {
    const res = await fetch(`${baseUrl}/api/ai/investigation-playbook/CS-001`, { headers: authHeaders });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.rule_code, 'CS-001');
    assert.ok(data.playbook_steps.containment.length > 0);
  });

  await t.test('GET /api/ai/investigation-playbook/UNKNOWN-999 returns 404', async () => {
    const res = await fetch(`${baseUrl}/api/ai/investigation-playbook/UNKNOWN-999`, { headers: authHeaders });
    assert.equal(res.status, 404);
  });

  await t.test('POST /api/ai/analyze-incident/non-existent-id returns 404', async () => {
    const res = await fetch(`${baseUrl}/api/ai/analyze-incident/non-existent-id`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(res.status, 404);
  });
});

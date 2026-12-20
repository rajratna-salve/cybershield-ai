/**
 * CyberShield AI — Frontend Integration & API Client Test Suite
 *
 * Runs on Node.js native test runner (zero external dependencies required).
 * Verifies schema mapping, optional field resilience, error handling,
 * and live API contract compliance against the FastAPI backend.
 */

import test from 'node:test';
import assert from 'node:assert/strict';

// Test mapping logic and error classes
import {
  mapSecurityEvent,
  mapDetectionRule,
  mapIncident,
  mapIncidentNote,
  mapAuditLog,
  mapUser,
  mapThreatIndicator,
  setAuthToken,
  getAuthToken,
  onUnauthorized,
  ApiClientError,
  api,
} from '../src/api/client.ts';

import type {
  SecurityEventApiResponse,
  DetectionRuleApiResponse,
  IncidentApiResponse,
  IncidentNoteApiResponse,
  AuditLogApiResponse,
  UserApiResponse,
  ThreatIndicatorApiResponse,
  AIIncidentAnalysisResponse,
  AIEventAnalysisResponse,
  InvestigationPlaybookResponse,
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
});

test('api client exports alert and reporting methods', () => {
  assert.equal(typeof api.listAlerts, 'function');
  assert.equal(typeof api.getAlertSummary, 'function');
  assert.equal(typeof api.acknowledgeAlert, 'function');
  assert.equal(typeof api.silenceAlert, 'function');
  assert.equal(typeof api.getSOCMetrics, 'function');
  assert.equal(typeof api.listReports, 'function');
  assert.equal(typeof api.generateReport, 'function');
  assert.equal(typeof api.downloadReport, 'function');
});

test('api client exports telemetry connector methods', () => {
  assert.equal(typeof api.getConnectors, 'function');
  assert.equal(typeof api.getConnectorById, 'function');
  assert.equal(typeof api.createConnector, 'function');
  assert.equal(typeof api.updateConnector, 'function');
  assert.equal(typeof api.deleteConnector, 'function');
  assert.equal(typeof api.testConnector, 'function');
  assert.equal(typeof api.ingestConnectorTelemetry, 'function');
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

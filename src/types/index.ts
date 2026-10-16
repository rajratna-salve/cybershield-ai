// Type definitions for CyberShield AI Operations Platform

export type PageId =
  | 'overview'
  | 'events'
  | 'detection'
  | 'intelligence'
  | 'incidents'
  | 'assistant'
  | 'alerts'
  | 'reports'
  | 'audit'
  | 'team'
  | 'integrations'
  | 'settings';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface SecurityEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  sourceLocation: string;
  destinationIp: string;
  port: number;
  protocol: 'TCP' | 'UDP' | 'HTTPS' | 'SSH' | 'DNS';
  eventType: string;
  severity: Severity;
  status: 'blocked' | 'flagged' | 'allowed';
  mitreTactic: string;
  rawPayload: Record<string, unknown>;
}

export interface DetectionRule {
  id: string;
  code: string;
  name: string;
  category: string;
  mitreId: string;
  mitreName: string;
  severity: Severity;
  status: 'active' | 'disabled' | 'testing';
  triggersCount: number;
  lastTriggered: string;
  description: string;
  threshold: string;
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  status: 'new' | 'investigating' | 'contained' | 'resolved' | 'false-positive';
  assignee: {
    name: string;
    avatar: string;
    role: string;
  };
  createdAt: string;
  updatedAt: string;
  eventsCount: number;
  mitreTactic: string;
  affectedAsset: string;
  summary: string;
}

export interface IntelligenceIOC {
  id: string;
  type: 'ip' | 'domain' | 'hash' | 'cve';
  indicator: string;
  threatScore: number;
  adversary: string;
  confidence: 'High' | 'Medium' | 'Confirmed';
  lastSeen: string;
  status: 'active' | 'monitoring' | 'blocked';
  tags: string[];
}

export interface AlertNotification {
  id: string;
  title: string;
  severity: Severity;
  timestamp: string;
  channel: 'Slack (#soc-critical)' | 'PagerDuty' | 'Email (Incident Team)' | 'Webhook';
  status: 'dispatched' | 'acknowledged' | 'muted';
  incidentId?: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  operator: string;
  role: string;
  action: string;
  target: string;
  ipAddress: string;
  status: 'SUCCESS' | 'DENIED' | 'FLAGGED';
  verificationHash: string;
}

export interface TeamMember {
  id: string;
  name: string;
  email: string;
  role: 'SOC Lead' | 'Tier 2 Analyst' | 'Tier 1 Analyst' | 'Threat Hunter' | 'DevSecOps';
  avatar: string;
  status: 'online' | 'offline' | 'on-call';
  lastActive: string;
  mfaEnabled: boolean;
}

export interface SecurityIntegration {
  id: string;
  name: string;
  category: 'SIEM & Ingestion' | 'Cloud Security' | 'Identity Provider' | 'Endpoint Protection' | 'Network IDS';
  status: 'connected' | 'disconnected' | 'syncing';
  lastSync: string;
  eventsPerSec: number;
  description: string;
  configKey: string;
}

export interface SystemHealthMetric {
  service: string;
  status: 'healthy' | 'degraded' | 'warning';
  latency: string;
  uptime: string;
  details: string;
}

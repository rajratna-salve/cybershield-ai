import type {
  EventTrendApiResponse,
  HealthApiResponse,
} from '../types/api.ts';

export interface OverviewIncidentMetrics {
  available: boolean;
  newCount: number | null;
  investigatingCount: number | null;
  containedCount: number | null;
  resolvedOnlyCount: number | null;
  falsePositiveCount: number | null;
  openCount: number | null;
  resolvedCount: number | null;
  openDisplay: string;
  resolvedDisplay: string;
}

export interface EventTrendChartPoint {
  time: string;
  bucketStart: string;
  bucketEnd: string;
  totalEvents: number;
  flaggedEvents: number;
  blockedEvents: number;
}

export interface MappedEventTrend {
  hours: number;
  bucketHours: number;
  totalEvents: number;
  flaggedEvents: number;
  blockedEvents: number;
  hasEvents: boolean;
  chartData: EventTrendChartPoint[];
}

export type CoreGatewayHealthView =
  | {
      reachable: true;
      badgeLabel: string;
      apiHealthy: boolean;
      dbHealthy: boolean;
      apiStatusLabel: string;
      databaseStatusLabel: string;
      appName: string;
      version: string;
      environment: string;
      timestamp: string;
    }
  | {
      reachable: false;
      badgeLabel: 'Unavailable';
      apiHealthy: false;
      dbHealthy: false;
      apiStatusLabel: 'Unavailable';
      databaseStatusLabel: 'Unavailable (API unreachable)';
      errorMessage: string;
    };

export const SLA_LIMITATION_NOTICE =
  'Latency and uptime SLA metrics are not instrumented.';

export function formatIncidentStatusLabel(status: string): string {
  const normalized = status.trim().toLowerCase().replace(/-/g, '_');
  if (normalized === 'false_positive') {
    return 'FALSE POSITIVE';
  }
  return normalized.replace(/_/g, ' ').toUpperCase();
}

export function getIncidentStatusBadgeStyle(status: string): {
  backgroundColor: string;
  color: string;
} {
  const normalized = status.trim().toLowerCase().replace(/-/g, '_');
  if (normalized === 'investigating') {
    return { backgroundColor: 'var(--color-primary-light)', color: 'var(--color-primary)' };
  }
  if (normalized === 'contained') {
    return { backgroundColor: 'var(--accent-indigo-bg)', color: 'var(--accent-indigo)' };
  }
  if (normalized === 'resolved') {
    return { backgroundColor: 'var(--color-success-bg)', color: 'var(--color-success)' };
  }
  if (normalized === 'false_positive') {
    return { backgroundColor: 'var(--bg-hover)', color: 'var(--text-secondary)' };
  }
  return { backgroundColor: 'var(--color-warning-bg)', color: 'var(--severity-medium)' };
}

export function deriveOverviewIncidentMetrics(
  incidentStats: Record<string, number> | null,
  statsError: string | null
): OverviewIncidentMetrics {
  if (statsError !== null || incidentStats === null) {
    return {
      available: false,
      newCount: null,
      investigatingCount: null,
      containedCount: null,
      resolvedOnlyCount: null,
      falsePositiveCount: null,
      openCount: null,
      resolvedCount: null,
      openDisplay: '—',
      resolvedDisplay: '—',
    };
  }

  const newCount = incidentStats['new'] ?? 0;
  const investigatingCount = incidentStats['investigating'] ?? 0;
  const containedCount = incidentStats['contained'] ?? 0;
  const resolvedOnlyCount = incidentStats['resolved'] ?? 0;
  const falsePositiveCount =
    incidentStats['false_positive'] !== undefined
      ? incidentStats['false_positive']
      : incidentStats['false-positive'] ?? 0;

  const openCount = newCount + investigatingCount + containedCount;
  const resolvedCount = resolvedOnlyCount + falsePositiveCount;

  return {
    available: true,
    newCount,
    investigatingCount,
    containedCount,
    resolvedOnlyCount,
    falsePositiveCount,
    openCount,
    resolvedCount,
    openDisplay: String(openCount),
    resolvedDisplay: String(resolvedCount),
  };
}

export function formatUtcBucketLabel(isoTimestamp: string): string {
  const dt = new Date(isoTimestamp);
  if (isNaN(dt.getTime())) {
    return isoTimestamp;
  }
  const hh = String(dt.getUTCHours()).padStart(2, '0');
  const mm = String(dt.getUTCMinutes()).padStart(2, '0');
  return `${hh}:${mm}Z`;
}

export function mapEventTrendToChartData(
  trend: EventTrendApiResponse | null
): MappedEventTrend {
  if (!trend) {
    return {
      hours: 24,
      bucketHours: 2,
      totalEvents: 0,
      flaggedEvents: 0,
      blockedEvents: 0,
      hasEvents: false,
      chartData: [],
    };
  }

  const chartData: EventTrendChartPoint[] = trend.buckets.map((bucket) => ({
    time: formatUtcBucketLabel(bucket.bucket_start),
    bucketStart: bucket.bucket_start,
    bucketEnd: bucket.bucket_end,
    totalEvents: bucket.total_events,
    flaggedEvents: bucket.flagged_events,
    blockedEvents: bucket.blocked_events,
  }));

  return {
    hours: trend.hours,
    bucketHours: trend.bucket_hours,
    totalEvents: trend.total_events,
    flaggedEvents: trend.flagged_events,
    blockedEvents: trend.blocked_events,
    hasEvents: trend.total_events > 0,
    chartData,
  };
}

export function deriveCoreGatewayHealth(
  healthData: HealthApiResponse | null,
  healthError: string | null
): CoreGatewayHealthView {
  if (healthData === null || healthError !== null) {
    return {
      reachable: false,
      badgeLabel: 'Unavailable',
      apiHealthy: false,
      dbHealthy: false,
      apiStatusLabel: 'Unavailable',
      databaseStatusLabel: 'Unavailable (API unreachable)',
      errorMessage:
        healthError || 'Core FastAPI health endpoint is currently unreachable.',
    };
  }

  const apiHealthy = healthData.status.toLowerCase() === 'ok';
  const dbHealthy = healthData.database_status.toLowerCase() === 'healthy';

  return {
    reachable: true,
    badgeLabel: apiHealthy && dbHealthy ? 'FastAPI Operational' : 'Degraded',
    apiHealthy,
    dbHealthy,
    apiStatusLabel: healthData.status,
    databaseStatusLabel: healthData.database_status,
    appName: healthData.app_name,
    version: healthData.version,
    environment: healthData.environment,
    timestamp: healthData.timestamp,
  };
}

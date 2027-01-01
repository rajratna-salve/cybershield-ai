import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  ShieldAlert,
  Activity,
  Crosshair,
  AlertTriangle,
  CheckCircle,
  ArrowRight,
  Sparkles,
  Server,
  Terminal,
  Eye,
  Send,
  RefreshCw,
} from 'lucide-react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
  Cell,
} from 'recharts';
import {
  api,
  mapSecurityEvent,
  mapDetectionRule,
  mapIncident,
  ApiClientError,
} from '../api/client';
import { MetricCard } from '../components/common/MetricCard';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { ErrorMessage } from '../components/common/ErrorMessage';
import {
  SLA_LIMITATION_NOTICE,
  deriveCoreGatewayHealth,
  deriveOverviewIncidentMetrics,
  formatIncidentStatusLabel,
  getIncidentStatusBadgeStyle,
  mapEventTrendToChartData,
} from './overviewHelpers';
import type { PageId, SecurityEvent, DetectionRule, Incident } from '../types';
import type {
  HealthApiResponse,
  AIQuickQueryResponse,
  EventTrendApiResponse,
} from '../types/api';

interface OverviewPageProps {
  onNavigate: (page: PageId, options?: { statusFilter?: string; incidentId?: string }) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({ onNavigate }) => {
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [quickPrompt, setQuickPrompt] = useState('');
  const [aiResult, setAiResult] = useState<AIQuickQueryResponse | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [isAiLoading, setIsAiLoading] = useState(false);
  const aiAbortControllerRef = useRef<AbortController | null>(null);
  const isAiInFlightRef = useRef(false);

  // Backend live data states
  const [healthData, setHealthData] = useState<HealthApiResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [totalEventCount, setTotalEventCount] = useState<number>(0);
  const [recentEvents, setRecentEvents] = useState<SecurityEvent[]>([]);
  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incidentStats, setIncidentStats] = useState<Record<string, number> | null>(null);
  const [statsError, setStatsError] = useState<string | null>(null);

  // Live SQLite-backed Event Trend state
  const [trendHours, setTrendHours] = useState<number>(24);
  const [eventTrend, setEventTrend] = useState<EventTrendApiResponse | null>(null);
  const [isTrendLoading, setIsTrendLoading] = useState<boolean>(true);
  const [trendError, setTrendError] = useState<string | null>(null);

  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);
  const trendAbortControllerRef = useRef<AbortController | null>(null);
  const dashboardReqSeqRef = useRef(0);
  const trendReqSeqRef = useRef(0);
  const trendHoursRef = useRef(trendHours);
  const isFetchingRef = useRef(false);
  const isTabVisibleRef = useRef(true);
  const pollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    trendHoursRef.current = trendHours;
  }, [trendHours]);

  const fetchEventTrendOnly = useCallback(async (hoursToFetch: number, background = false) => {
    if (trendAbortControllerRef.current) {
      trendAbortControllerRef.current.abort();
    }
    const controller = new AbortController();
    trendAbortControllerRef.current = controller;
    trendReqSeqRef.current += 1;
    const reqSeq = trendReqSeqRef.current;

    if (!background) {
      setIsTrendLoading(true);
    }
    setTrendError(null);

    try {
      const trendRes = await api.getEventTrend(hoursToFetch, controller.signal);
      if (reqSeq !== trendReqSeqRef.current || controller.signal.aborted) {
        return;
      }
      setEventTrend(trendRes);
      setTrendError(null);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (reqSeq !== trendReqSeqRef.current || controller.signal.aborted) {
        return;
      }
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Failed to retrieve event trend metrics from SQLite.';
      setEventTrend(null);
      setTrendError(msg);
    } finally {
      if (reqSeq === trendReqSeqRef.current && !controller.signal.aborted) {
        setIsTrendLoading(false);
      }
    }
  }, []);

  const fetchDashboardData = useCallback(async (isBackground = false) => {
    if (isFetchingRef.current) return;
    isFetchingRef.current = true;

    if (!isBackground) {
      setIsLoading(true);
      setError(null);
      setIsTrendLoading(true);
    } else {
      setIsRefreshing(true);
    }

    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    if (trendAbortControllerRef.current) {
      trendAbortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;
    dashboardReqSeqRef.current += 1;
    const reqSeq = dashboardReqSeqRef.current;
    trendReqSeqRef.current += 1;
    const trendSeq = trendReqSeqRef.current;
    const requestedTrendHours = trendHoursRef.current;

    try {
      const [eventsRes, rulesRes, incidentsRes] = await Promise.all([
        api.getEvents({ page: 1, pageSize: 5 }, controller.signal),
        api.getDetectionRules({}, controller.signal),
        api.getIncidents({}, controller.signal),
      ]);

      if (reqSeq !== dashboardReqSeqRef.current || controller.signal.aborted) {
        return;
      }

      const [healthOutcome, statsOutcome, trendOutcome] = await Promise.allSettled([
        api.getHealth(controller.signal),
        api.getIncidentStats(controller.signal),
        api.getEventTrend(requestedTrendHours, controller.signal),
      ]);

      if (reqSeq !== dashboardReqSeqRef.current || controller.signal.aborted) {
        return;
      }

      if (healthOutcome.status === 'fulfilled') {
        setHealthData(healthOutcome.value);
        setHealthError(null);
      } else {
        setHealthData(null);
        setHealthError(
          healthOutcome.reason instanceof Error
            ? healthOutcome.reason.message
            : 'Core health endpoint unreachable.'
        );
      }

      if (statsOutcome.status === 'fulfilled') {
        setIncidentStats(statsOutcome.value);
        setStatsError(null);
      } else {
        setIncidentStats(null);
        setStatsError(
          statsOutcome.reason instanceof Error
            ? statsOutcome.reason.message
            : 'Incident statistics unavailable.'
        );
      }

      if (trendSeq === trendReqSeqRef.current) {
        if (trendOutcome.status === 'fulfilled') {
          setEventTrend(trendOutcome.value);
          setTrendError(null);
        } else {
          setEventTrend(null);
          setTrendError(
            trendOutcome.reason instanceof Error
              ? trendOutcome.reason.message
              : 'Event trend telemetry unavailable.'
          );
        }
        setIsTrendLoading(false);
      }

      setTotalEventCount(eventsRes.total);
      setRecentEvents(eventsRes.items.map(mapSecurityEvent));
      setDetectionRules(rulesRes.map(mapDetectionRule));
      setIncidents(incidentsRes.map(mapIncident));
      setLastUpdated(new Date().toLocaleTimeString());
      setError(null);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (reqSeq !== dashboardReqSeqRef.current || controller.signal.aborted) {
        return;
      }
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Could not connect to FastAPI overview endpoints.';
      setHealthData(null);
      setHealthError(msg);
      setIncidentStats(null);
      setStatsError(msg);
      setEventTrend(null);
      setTrendError(msg);
      setIsTrendLoading(false);
      setError(msg);
    } finally {
      isFetchingRef.current = false;
      setIsLoading(false);
      setIsRefreshing(false);
    }
  }, []);

  // Initial load
  useEffect(() => {
    fetchDashboardData(false);
  }, [fetchDashboardData]);

  // Periodic sequential refresh (every 15s when tab is active and visible)
  useEffect(() => {
    let isMounted = true;

    const scheduleNextRefresh = () => {
      if (!isMounted) return;
      if (pollTimerRef.current) clearTimeout(pollTimerRef.current);

      pollTimerRef.current = setTimeout(async () => {
        if (isMounted && isTabVisibleRef.current) {
          await fetchDashboardData(true);
        }
        if (isMounted) {
          scheduleNextRefresh();
        }
      }, 15000);
    };

    scheduleNextRefresh();

    return () => {
      isMounted = false;
      if (pollTimerRef.current) clearTimeout(pollTimerRef.current);
    };
  }, [fetchDashboardData]);

  // Visibility change listener: pause when hidden, refresh when returning
  useEffect(() => {
    const handleVisibilityChange = () => {
      const isVisible = !document.hidden;
      isTabVisibleRef.current = isVisible;
      if (isVisible) {
        fetchDashboardData(true);
      }
    };

    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [fetchDashboardData]);

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
      if (trendAbortControllerRef.current) {
        trendAbortControllerRef.current.abort();
      }
      if (pollTimerRef.current) {
        clearTimeout(pollTimerRef.current);
      }
      if (aiAbortControllerRef.current) {
        aiAbortControllerRef.current.abort();
      }
    };
  }, []);

  const submitQuickAiQuery = async (rawPrompt: string) => {
    const cleanPrompt = rawPrompt.trim();
    if (!cleanPrompt || isAiInFlightRef.current) return;

    isAiInFlightRef.current = true;
    setIsAiLoading(true);
    setAiError(null);
    setAiResult(null);

    if (aiAbortControllerRef.current) {
      aiAbortControllerRef.current.abort();
    }
    const controller = new AbortController();
    aiAbortControllerRef.current = controller;

    try {
      const response = await api.quickAiQuery({ query: cleanPrompt }, controller.signal);
      setAiResult(response);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Failed to reach the backend Rule-Based Security Analysis Engine.';
      setAiError(msg);
    } finally {
      isAiInFlightRef.current = false;
      setIsAiLoading(false);
    }
  };

  const handleQuickAiAsk = (e: React.FormEvent) => {
    e.preventDefault();
    void submitQuickAiQuery(quickPrompt);
  };

  // Derive honest metrics from live backend data
  const activeRulesCount = detectionRules.filter((r) => r.status === 'active').length;
  const incidentMetrics = deriveOverviewIncidentMetrics(incidentStats, statsError);
  const mappedTrend = mapEventTrendToChartData(eventTrend);
  const gatewayHealth = deriveCoreGatewayHealth(healthData, healthError);

  const handleTrendHoursChange = (nextHours: number) => {
    setTrendHours(nextHours);
    trendHoursRef.current = nextHours;
    void fetchEventTrendOnly(nextHours, false);
  };

  // Compute live severity distribution from detection rules in SQLite
  const severityDistribution = [
    {
      severity: 'Critical',
      count: detectionRules.filter((r) => r.severity === 'critical').length,
      fill: '#DC2626',
    },
    {
      severity: 'High',
      count: detectionRules.filter((r) => r.severity === 'high').length,
      fill: '#EA580C',
    },
    {
      severity: 'Medium',
      count: detectionRules.filter((r) => r.severity === 'medium').length,
      fill: '#D97706',
    },
    {
      severity: 'Low',
      count: detectionRules.filter((r) => r.severity === 'low').length,
      fill: '#16A34A',
    },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      {/* Explicit Backend Provenance & Measurement Limitations Banner */}
      <DemoNotice
        isLiveApi={!error && !isLoading}
        endpointInfo={`FastAPI + SQLite Active · ${totalEventCount} Events · ${detectionRules.length} Rules`}
        customMessage="Live event counts, 24-hour UTC event trends, detection rules, incidents, and health checks are queried from FastAPI + SQLite. Latency and uptime SLA metrics are not instrumented."
      />

      {/* Loading State */}
      {isLoading && <LoadingSpinner message="Aggregating metrics from FastAPI backend..." />}

      {/* Error State */}
      {!isLoading && error && (
        <ErrorMessage
          title="Overview Telemetry Unreachable"
          message={error}
          onRetry={fetchDashboardData}
        />
      )}

      {/* Main Dashboard Content */}
      {!isLoading && !error && (
        <>
          {/* Live Status Bar & Refresh Trigger */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '0.75rem',
              padding: '0.6rem 1rem',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--bg-card)',
              border: '1px solid var(--border-color)',
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                fontSize: '0.8rem',
                color: 'var(--text-secondary)',
              }}
            >
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.35rem',
                  fontWeight: 600,
                  color: 'var(--color-emerald)',
                }}
              >
                <span
                  style={{
                    width: '7px',
                    height: '7px',
                    borderRadius: '50%',
                    backgroundColor: '#10B981',
                    display: 'inline-block',
                  }}
                />
                Live SOC Telemetry (15s polling)
              </span>
              {lastUpdated && <span>• Last updated: {lastUpdated}</span>}
            </div>

            <button
              onClick={() => fetchDashboardData(true)}
              className="btn btn-secondary btn-sm"
              title="Refresh dashboard metrics"
              disabled={isRefreshing || isLoading}
            >
              <RefreshCw
                size={13}
                style={{
                  animation: isRefreshing ? 'spin 1s linear infinite' : 'none',
                  marginRight: '0.35rem',
                }}
              />
              <span>Refresh Metrics</span>
            </button>
          </div>

          {/* 4 Interactive Metric Cards */}
          <div className="grid-4">

            <MetricCard
              title="Total Security Events"
              value={totalEventCount.toLocaleString()}
              subtitle="View all telemetry logs →"
              icon={Activity}
              badgeText="Live API"
              trend={{ value: `${totalEventCount} logged`, isPositive: true, direction: 'up' }}
              accentColor="var(--color-primary)"
              onClick={() => onNavigate('events')}
            />
            <MetricCard
              title="Active Detection Rules"
              value={activeRulesCount.toString()}
              subtitle="Manage rule catalog →"
              icon={Crosshair}
              badgeText="Rules Engine"
              trend={{ value: `${detectionRules.length} total`, isPositive: true, direction: 'up' }}
              accentColor="var(--severity-high)"
              onClick={() => onNavigate('detection')}
            />
            <MetricCard
              title="Open Incidents"
              value={incidentMetrics.openDisplay}
              subtitle="Filter active triage queue →"
              icon={AlertTriangle}
              badgeText="SOC Queue"
              trend={{
                value: incidentMetrics.available
                  ? `${incidentMetrics.openCount} active`
                  : 'Stats unavailable',
                isPositive: false,
                direction: 'up',
              }}
              accentColor="var(--severity-critical)"
              onClick={() => onNavigate('incidents', { statusFilter: 'investigating' })}
            />
            <MetricCard
              title="Resolved Incidents"
              value={incidentMetrics.resolvedDisplay}
              subtitle="View closed cases →"
              icon={CheckCircle}
              badgeText="Database"
              trend={{
                value: incidentMetrics.available
                  ? `${incidentMetrics.resolvedOnlyCount} resolved · ${incidentMetrics.falsePositiveCount} false positive`
                  : 'Stats unavailable',
                isPositive: incidentMetrics.available,
                direction: 'up',
              }}
              accentColor="var(--severity-low)"
              onClick={() => onNavigate('incidents', { statusFilter: 'resolved' })}
            />
          </div>

          {/* Incident Triage Lifecycle Pipeline */}
          <div className="card" style={{ padding: '1.25rem' }}>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '0.75rem',
                marginBottom: '1rem',
              }}
            >
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <AlertTriangle size={18} color="var(--color-primary)" />
                  <span style={{ fontWeight: 700, fontSize: '1rem', color: 'var(--text-main)' }}>
                    Incident Triage Lifecycle Pipeline
                  </span>
                  <span
                    className="badge badge-neutral"
                    style={{ fontSize: '0.7rem', padding: '0.1rem 0.5rem' }}
                  >
                    {incidents.length} Total Records
                  </span>
                </div>
                <div style={{ fontSize: '0.775rem', color: 'var(--text-secondary)', marginTop: '0.15rem' }}>
                  Real-time operational distribution across containment and resolution workflow stages
                </div>
              </div>
              <button
                onClick={() => onNavigate('incidents')}
                className="btn btn-secondary btn-sm"
                style={{ fontSize: '0.775rem' }}
              >
                <span>Open Full Incident Queue</span>
                <ArrowRight size={13} />
              </button>
            </div>

            {/* Pipeline Stage Cards */}
            {!incidentMetrics.available ? (
              <div
                role="alert"
                style={{
                  padding: '1rem',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--color-danger-bg)',
                  border: '1px solid var(--color-danger-border)',
                  color: 'var(--color-danger-text)',
                  fontSize: '0.825rem',
                }}
              >
                <strong>Incident statistics unavailable:</strong>{' '}
                {statsError || 'Could not load incident counts from GET /api/incidents/stats/summary.'}
              </div>
            ) : (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
                gap: '0.75rem',
              }}
            >
              {[
                {
                  id: 'new',
                  label: 'New Queue',
                  count: incidentMetrics.newCount ?? 0,
                  color: 'var(--color-danger)',
                  bgColor: 'var(--color-danger-bg)',
                  borderColor: 'var(--color-danger-border)',
                  desc: 'Awaiting analyst triage',
                },
                {
                  id: 'investigating',
                  label: 'Investigating',
                  count: incidentMetrics.investigatingCount ?? 0,
                  color: 'var(--color-primary)',
                  bgColor: 'var(--color-primary-light)',
                  borderColor: 'var(--color-primary-border)',
                  desc: 'Forensics in progress',
                },
                {
                  id: 'contained',
                  label: 'Contained',
                  count: incidentMetrics.containedCount ?? 0,
                  color: 'var(--accent-indigo)',
                  bgColor: 'var(--accent-indigo-bg)',
                  borderColor: 'var(--accent-indigo-border)',
                  desc: 'Threat perimeter isolated',
                },
                {
                  id: 'resolved',
                  label: 'Resolved',
                  count: incidentMetrics.resolvedOnlyCount ?? 0,
                  color: 'var(--color-success)',
                  bgColor: 'var(--color-success-bg)',
                  borderColor: 'var(--color-success-border)',
                  desc: 'Remediated & verified',
                },
                {
                  id: 'false_positive',
                  label: 'False Positive',
                  count: incidentMetrics.falsePositiveCount ?? 0,
                  color: 'var(--text-secondary)',
                  bgColor: 'var(--bg-hover)',
                  borderColor: 'var(--border-hover)',
                  desc: 'Audited & dismissed',
                },
              ].map((stage) => {
                const total = incidents.length || 1;
                const pct = Math.round((stage.count / total) * 100);
                return (
                  <div
                    key={stage.id}
                    onClick={() => onNavigate('incidents', { statusFilter: stage.id })}
                    style={{
                      padding: '0.85rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: stage.bgColor,
                      border: `1px solid ${stage.borderColor}`,
                      cursor: 'pointer',
                      transition: 'all var(--transition-fast)',
                    }}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onNavigate('incidents', { statusFilter: stage.id });
                      }
                    }}
                    title={`Filter incidents by ${stage.label}`}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.35rem' }}>
                      <span style={{ fontSize: '0.78rem', fontWeight: 700, color: stage.color }}>
                        {stage.label}
                      </span>
                      <span
                        style={{
                          fontSize: '1.25rem',
                          fontWeight: 800,
                          fontFamily: 'var(--font-display)',
                          color: stage.color,
                        }}
                      >
                        {stage.count}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
                      {stage.desc}
                    </div>
                    <div
                      style={{
                        height: '4px',
                        width: '100%',
                        backgroundColor: 'rgba(0,0,0,0.06)',
                        borderRadius: '2px',
                        marginTop: '0.5rem',
                        overflow: 'hidden',
                      }}
                    >
                      <div
                        style={{
                          height: '100%',
                          width: `${pct}%`,
                          backgroundColor: stage.color,
                          borderRadius: '2px',
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
            )}
          </div>

          {/* Row 2: Charts (Event Ingestion Trend & Severity Distribution) */}
          <div className="grid-3" style={{ gridTemplateColumns: '2fr 1fr' }}>
            {/* Trend AreaChart (Real SQLite Aggregation via GET /api/events/trend) */}
            <div className="card">
              <div className="card-header" style={{ flexWrap: 'wrap', gap: '0.75rem' }}>
                <div>
                  <div className="card-title">
                    <Activity size={18} color="var(--color-primary)" />
                    <span>Security Event Ingestion Trend (UTC)</span>
                  </div>
                  <div className="card-subtitle">
                    Last {trendHours} hours in 2-hour UTC buckets from <code>GET /api/events/trend</code>
                  </div>
                </div>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.75rem',
                    fontSize: '0.75rem',
                    flexWrap: 'wrap',
                  }}
                >
                  <select
                    aria-label="Event trend time window"
                    className="select"
                    value={trendHours}
                    onChange={(e) => handleTrendHoursChange(Number(e.target.value))}
                    style={{ width: 'auto', padding: '0.25rem 0.5rem', fontSize: '0.75rem' }}
                  >
                    <option value={6}>Last 6 hours</option>
                    <option value={12}>Last 12 hours</option>
                    <option value={24}>Last 24 hours</option>
                    <option value={48}>Last 48 hours</option>
                    <option value={72}>Last 72 hours</option>
                    <option value={168}>Last 7 days</option>
                  </select>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                    <span
                      style={{
                        width: '8px',
                        height: '8px',
                        borderRadius: '50%',
                        backgroundColor: 'var(--color-primary)',
                      }}
                    />
                    Total Events
                  </span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                    <span
                      style={{
                        width: '8px',
                        height: '8px',
                        borderRadius: '50%',
                        backgroundColor: '#D97706',
                      }}
                    />
                    Flagged
                  </span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                    <span
                      style={{
                        width: '8px',
                        height: '8px',
                        borderRadius: '50%',
                        backgroundColor: 'var(--severity-critical)',
                      }}
                    />
                    Blocked
                  </span>
                </div>
              </div>

              <div style={{ height: '260px', width: '100%', marginTop: '0.5rem' }}>
                {isTrendLoading && !eventTrend ? (
                  <LoadingSpinner minHeight="240px" message="Aggregating security events from SQLite..." />
                ) : trendError ? (
                  <div
                    role="alert"
                    style={{
                      height: '100%',
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '0.75rem',
                      padding: '1.25rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: 'var(--color-danger-bg)',
                      border: '1px solid var(--color-danger-border)',
                      color: 'var(--color-danger-text)',
                      textAlign: 'center',
                      fontSize: '0.825rem',
                    }}
                  >
                    <div>
                      <strong>Event trend telemetry unavailable:</strong> {trendError}
                    </div>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => void fetchEventTrendOnly(trendHours, false)}
                    >
                      Retry Trend Query
                    </button>
                  </div>
                ) : !mappedTrend.hasEvents ? (
                  <div
                    style={{
                      height: '100%',
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '0.4rem',
                      padding: '1.5rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: 'var(--bg-secondary)',
                      border: '1px dashed var(--border-color)',
                      color: 'var(--text-secondary)',
                      textAlign: 'center',
                      fontSize: '0.85rem',
                    }}
                  >
                    <strong style={{ color: 'var(--text-main)' }}>
                      No security events recorded in the last {mappedTrend.hours} hours
                    </strong>
                    <span>
                      Queried {mappedTrend.chartData.length} two-hour UTC buckets from SQLite (`0` matching events).
                    </span>
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={mappedTrend.chartData}
                      margin={{ top: 10, right: 10, left: -20, bottom: 0 }}
                    >
                      <defs>
                        <linearGradient id="colorEvents" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#2563EB" stopOpacity={0.25} />
                          <stop offset="95%" stopColor="#2563EB" stopOpacity={0.0} />
                        </linearGradient>
                        <linearGradient id="colorFlagged" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#D97706" stopOpacity={0.22} />
                          <stop offset="95%" stopColor="#D97706" stopOpacity={0.0} />
                        </linearGradient>
                        <linearGradient id="colorBlocked" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#DC2626" stopOpacity={0.3} />
                          <stop offset="95%" stopColor="#DC2626" stopOpacity={0.0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" vertical={false} />
                      <XAxis dataKey="time" stroke="var(--chart-axis)" fontSize={11} tickLine={false} />
                      <YAxis stroke="var(--chart-axis)" fontSize={11} tickLine={false} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: 'var(--bg-main)',
                          border: '1px solid var(--border-color)',
                          borderRadius: '8px',
                          boxShadow: 'var(--shadow-md)',
                          fontSize: '12px',
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="totalEvents"
                        stroke="#2563EB"
                        strokeWidth={2}
                        fillOpacity={1}
                        fill="url(#colorEvents)"
                        name="Total Events"
                      />
                      <Area
                        type="monotone"
                        dataKey="flaggedEvents"
                        stroke="#D97706"
                        strokeWidth={2}
                        fillOpacity={1}
                        fill="url(#colorFlagged)"
                        name="Flagged Events"
                      />
                      <Area
                        type="monotone"
                        dataKey="blockedEvents"
                        stroke="#DC2626"
                        strokeWidth={2}
                        fillOpacity={1}
                        fill="url(#colorBlocked)"
                        name="Blocked Events"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
            </div>

            {/* Severity Distribution BarChart (Derived directly from SQLite rules) */}
            <div className="card">
              <div className="card-header">
                <div>
                  <div className="card-title">
                    <ShieldAlert size={18} color="var(--severity-critical)" />
                    <span>Rule Severity Breakdown</span>
                  </div>
                  <div className="card-subtitle">
                    Distribution across all {detectionRules.length} detection rules in SQLite ({activeRulesCount} active)
                  </div>
                </div>
              </div>

              <div style={{ height: '260px', width: '100%', marginTop: '0.5rem' }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={severityDistribution}
                    margin={{ top: 15, right: 10, left: -20, bottom: 0 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" vertical={false} />
                    <XAxis dataKey="severity" stroke="var(--chart-axis)" fontSize={11} tickLine={false} />
                    <YAxis stroke="var(--chart-axis)" fontSize={11} tickLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'var(--bg-main)',
                        border: '1px solid var(--border-color)',
                        borderRadius: '8px',
                        boxShadow: 'var(--shadow-md)',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                      {severityDistribution.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.fill} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Row 3: Recent Security Events Table */}
          <div className="card">
            <div className="card-header">
              <div>
                <div className="card-title">
                  <Terminal size={18} color="var(--color-primary)" />
                  <span>Recent Security Events Log Stream</span>
                </div>
                <div className="card-subtitle">
                  Latest security events retrieved from <code>GET /api/events</code>
                </div>
              </div>
              <button
                onClick={() => onNavigate('events')}
                className="btn btn-secondary btn-sm"
              >
                <span>View All Ingested Events</span>
                <ArrowRight size={14} />
              </button>
            </div>

            <div className="table-container">
              <table className="table">
                <thead>
                  <tr>
                    <th>Event ID & Time</th>
                    <th>Source IP / Host</th>
                    <th>Destination</th>
                    <th>Event Classification</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>MITRE Tactic</th>
                    <th>Inspect</th>
                  </tr>
                </thead>
                <tbody>
                  {recentEvents.map((evt) => (
                    <tr key={evt.id}>
                      <td>
                        <div
                          style={{
                            fontWeight: 600,
                            color: 'var(--text-main)',
                            fontSize: '0.8rem',
                            fontFamily: 'var(--font-mono)',
                          }}
                        >
                          {evt.id.length > 12 ? `${evt.id.slice(0, 8)}...` : evt.id}
                        </div>
                        <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                          {evt.timestamp}
                        </div>
                      </td>
                      <td>
                        <div
                          style={{
                            fontFamily: 'var(--font-mono)',
                            fontWeight: 600,
                            fontSize: '0.8rem',
                          }}
                        >
                          {evt.sourceIp}
                        </div>
                        <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                          Geo: {evt.sourceLocation}
                        </div>
                      </td>
                      <td>
                        <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}>
                          {evt.destinationIp}:{evt.port}
                        </div>
                        <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                          Proto: {evt.protocol}
                        </div>
                      </td>
                      <td style={{ fontWeight: 500, fontSize: '0.825rem' }}>{evt.eventType}</td>
                      <td>
                        <Badge variant={evt.severity} showDot>
                          {evt.severity}
                        </Badge>
                      </td>
                      <td>
                        <span
                          style={{
                            fontSize: '0.75rem',
                            fontWeight: 600,
                            color:
                              evt.status === 'blocked'
                                ? 'var(--severity-critical)'
                                : evt.status === 'flagged'
                                ? 'var(--severity-high)'
                                : 'var(--severity-low)',
                          }}
                        >
                          {evt.status.toUpperCase()}
                        </span>
                      </td>
                      <td style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                        <code>{evt.mitreTactic}</code>
                      </td>
                      <td>
                        <button
                          onClick={() => setSelectedEvent(evt)}
                          className="btn btn-secondary btn-sm"
                          title="Inspect Raw JSON Payload"
                        >
                          <Eye size={13} />
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Row 4: Panels Grid (Top Detections & Recent Incidents) */}
          <div className="grid-2">
            {/* Top Detections Panel */}
            <div className="card">
              <div className="card-header">
                <div>
                  <div className="card-title">
                    <Crosshair size={18} color="var(--severity-high)" />
                    <span>Top Detection Rules Active</span>
                  </div>
                  <div className="card-subtitle">
                    Deterministic rules ordered by breach triggers
                  </div>
                </div>
                <button
                  onClick={() => onNavigate('detection')}
                  className="btn btn-ghost btn-sm"
                  style={{ color: 'var(--color-primary)' }}
                >
                  Configure Rules →
                </button>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                {detectionRules.slice(0, 4).map((rule) => (
                  <div
                    key={rule.id}
                    style={{
                      padding: '0.85rem',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                      backgroundColor: 'var(--bg-secondary)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '1rem',
                    }}
                  >
                    <div>
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '0.5rem',
                          marginBottom: '0.2rem',
                        }}
                      >
                        <code
                          style={{
                            fontSize: '0.75rem',
                            fontWeight: 700,
                            color: 'var(--color-primary)',
                          }}
                        >
                          {rule.code}
                        </code>
                        <Badge variant={rule.severity}>{rule.severity}</Badge>
                        <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                          MITRE {rule.mitreId}
                        </span>
                      </div>
                      <div
                        style={{
                          fontSize: '0.85rem',
                          fontWeight: 600,
                          color: 'var(--text-main)',
                        }}
                      >
                        {rule.name}
                      </div>
                    </div>

                    <div style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <div
                        style={{
                          fontSize: '1.1rem',
                          fontWeight: 800,
                          color: 'var(--text-main)',
                        }}
                      >
                        {rule.triggersCount}
                      </div>
                      <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                        triggers ({rule.threshold})
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Recent Incidents Panel */}
            <div className="card">
              <div className="card-header">
                <div>
                  <div className="card-title">
                    <AlertTriangle size={18} color="var(--severity-critical)" />
                    <span>Active Incident Triage Queue</span>
                  </div>
                  <div className="card-subtitle">
                    Live cases from <code>GET /api/incidents</code>
                  </div>
                </div>
                <button
                  onClick={() => onNavigate('incidents')}
                  className="btn btn-ghost btn-sm"
                  style={{ color: 'var(--color-primary)' }}
                >
                  Manage Incidents →
                </button>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                {incidents.slice(0, 4).map((inc) => (
                  <div
                    key={inc.id}
                    onClick={() => onNavigate('incidents', { incidentId: inc.id })}
                    style={{
                      padding: '0.85rem',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                      backgroundColor: 'var(--bg-main)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.45rem',
                      cursor: 'pointer',
                      transition: 'all var(--transition-fast)',
                    }}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onNavigate('incidents', { incidentId: inc.id });
                      }
                    }}
                    title={`Open incident ${inc.id} in Incident Response`}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <span
                          style={{
                            fontFamily: 'var(--font-mono)',
                            fontWeight: 700,
                            fontSize: '0.775rem',
                            color: 'var(--color-primary)',
                          }}
                        >
                          {inc.id}
                        </span>
                        <Badge variant={inc.severity}>{inc.severity}</Badge>
                      </div>
                      {(() => {
                        const badgeStyle = getIncidentStatusBadgeStyle(inc.status);
                        return (
                          <span
                            style={{
                              fontSize: '0.725rem',
                              fontWeight: 600,
                              padding: '0.15rem 0.45rem',
                              borderRadius: 'var(--radius-sm)',
                              backgroundColor: badgeStyle.backgroundColor,
                              color: badgeStyle.color,
                              border: '1px solid rgba(0,0,0,0.06)',
                            }}
                          >
                            {formatIncidentStatusLabel(inc.status)}
                          </span>
                        );
                      })()}
                    </div>

                    <div
                      style={{
                        fontSize: '0.875rem',
                        fontWeight: 600,
                        color: 'var(--text-main)',
                        lineHeight: 1.3,
                      }}
                    >
                      {inc.title}
                    </div>

                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        fontSize: '0.75rem',
                        color: 'var(--text-secondary)',
                        paddingTop: '0.35rem',
                        borderTop: '1px solid var(--border-color)',
                      }}
                    >
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                        Asset: <code style={{ fontSize: '0.725rem' }}>{inc.affectedAsset}</code>
                      </span>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onNavigate('incidents', { incidentId: inc.id });
                        }}
                        className="btn btn-secondary btn-sm"
                        style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem' }}
                      >
                        Triage Case →
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Row 5: System Health & AI Copilot Preview */}
          <div className="grid-2">
            {/* System Health Panel (Live Backend Health & Honest Component Counts) */}
            <div className="card">
              <div className="card-header">
                <div>
                  <div className="card-title">
                    <Server size={18} color="var(--status-active)" />
                    <span>SIEM Platform Infrastructure Health</span>
                  </div>
                  <div className="card-subtitle">
                    Live FastAPI gateway health, SQLite component counts, and instrumentation boundaries
                  </div>
                </div>
                <Badge
                  variant={
                    !gatewayHealth.reachable
                      ? 'critical'
                      : gatewayHealth.apiHealthy && gatewayHealth.dbHealthy
                      ? 'low'
                      : 'high'
                  }
                  showDot
                >
                  {gatewayHealth.badgeLabel}
                </Badge>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                {/* Core API Gateway & SQLite Health Row */}
                {gatewayHealth.reachable ? (
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '0.65rem 0.85rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: gatewayHealth.dbHealthy ? 'var(--color-success-bg)' : 'var(--color-warning-bg)',
                      border: gatewayHealth.dbHealthy ? '1px solid var(--color-success-border)' : '1px solid var(--color-warning-border)',
                    }}
                  >
                    <div>
                      <div
                        style={{
                          fontSize: '0.825rem',
                          fontWeight: 600,
                          color: gatewayHealth.dbHealthy ? 'var(--color-success-text)' : 'var(--color-warning-text)',
                        }}
                      >
                        Core API Gateway ({gatewayHealth.appName})
                      </div>
                      <div
                        style={{
                          fontSize: '0.725rem',
                          color: gatewayHealth.dbHealthy ? 'var(--color-success)' : 'var(--color-warning-text)',
                        }}
                      >
                        API: {gatewayHealth.apiStatusLabel} · Database: {gatewayHealth.databaseStatusLabel} · Env: {gatewayHealth.environment}
                      </div>
                    </div>

                    <div style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <div
                        style={{
                          fontSize: '0.775rem',
                          fontWeight: 700,
                          color: gatewayHealth.dbHealthy ? 'var(--color-success)' : 'var(--color-warning)',
                        }}
                      >
                        v{gatewayHealth.version}
                      </div>
                      <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                        GET /api/health
                      </div>
                    </div>
                  </div>
                ) : (
                  <div
                    role="alert"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '0.65rem 0.85rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: 'var(--color-danger-bg)',
                      border: '1px solid var(--color-danger-border)',
                      color: 'var(--color-danger-text)',
                    }}
                  >
                    <div>
                      <div style={{ fontSize: '0.825rem', fontWeight: 600 }}>
                        Core API Gateway — Unavailable
                      </div>
                      <div style={{ fontSize: '0.725rem' }}>
                        Database: {gatewayHealth.databaseStatusLabel} · {gatewayHealth.errorMessage}
                      </div>
                    </div>
                    <div style={{ fontSize: '0.75rem', fontWeight: 700, whiteSpace: 'nowrap' }}>
                      Unreachable
                    </div>
                  </div>
                )}

                {/* Real Detection Engine Component Count */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '0.65rem 0.85rem',
                    borderRadius: 'var(--radius-md)',
                    backgroundColor: 'var(--bg-secondary)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '0.825rem', fontWeight: 600, color: 'var(--text-main)' }}>
                      Deterministic Detection Engine
                    </div>
                    <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                      {activeRulesCount} active detection rules ({detectionRules.length} total in SQLite)
                    </div>
                  </div>
                  <div style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    <div style={{ fontSize: '0.775rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                      {activeRulesCount} active
                    </div>
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                      GET /api/detection-rules
                    </div>
                  </div>
                </div>

                {/* Real Stored Security Events Count */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '0.65rem 0.85rem',
                    borderRadius: 'var(--radius-md)',
                    backgroundColor: 'var(--bg-secondary)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '0.825rem', fontWeight: 600, color: 'var(--text-main)' }}>
                      Security Event Store
                    </div>
                    <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                      Stored security events persisted in SQLite telemetry table
                    </div>
                  </div>
                  <div style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    <div style={{ fontSize: '0.775rem', fontWeight: 700, color: 'var(--text-main)' }}>
                      {totalEventCount.toLocaleString()} stored
                    </div>
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                      GET /api/events
                    </div>
                  </div>
                </div>

                {/* SLA Instrumentation Boundary Notice */}
                <div
                  style={{
                    padding: '0.65rem 0.85rem',
                    borderRadius: 'var(--radius-md)',
                    backgroundColor: 'var(--bg-secondary)',
                    border: '1px dashed var(--border-color)',
                    fontSize: '0.75rem',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <strong style={{ color: 'var(--text-main)' }}>SLA Instrumentation Status:</strong>{' '}
                  {SLA_LIMITATION_NOTICE} Throughput (EPS) and subsystem response times are unavailable in this build.
                </div>
              </div>
            </div>

            {/* AI Copilot Investigation Assistant Preview */}
            <div className="card" style={{ borderColor: 'var(--color-primary-border)', backgroundColor: 'var(--bg-secondary)' }}>
              <div className="card-header">
                <div>
                  <div className="card-title" style={{ color: 'var(--color-primary)' }}>
                    <Sparkles size={18} color="var(--color-primary)" />
                    <span>Quick Copilot (Rule-Based Analysis)</span>
                  </div>
                  <div className="card-subtitle">
                    Deterministic database queries for incidents, events, detection findings, and rule playbooks
                  </div>
                </div>
                <button
                  onClick={() => onNavigate('assistant')}
                  className="btn btn-primary btn-sm"
                >
                  Open Full Copilot →
                </button>
              </div>

              <div>
                <form
                  onSubmit={handleQuickAiAsk}
                  style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.85rem' }}
                >
                  <input
                    type="text"
                    className="input"
                    placeholder="Ask e.g. 'How many incidents are currently open?' or 'What are the latest security events?'"
                    value={quickPrompt}
                    onChange={(e) => setQuickPrompt(e.target.value)}
                    disabled={isAiLoading}
                    maxLength={500}
                    style={{ backgroundColor: 'var(--bg-main)' }}
                  />
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={isAiLoading || quickPrompt.trim().length < 2}
                  >
                    <Send size={15} />
                    {isAiLoading ? 'Querying...' : 'Ask'}
                  </button>
                </form>

                {isAiLoading && (
                  <div
                    style={{
                      padding: '0.75rem',
                      fontSize: '0.8rem',
                      color: 'var(--text-secondary)',
                      backgroundColor: 'var(--bg-main)',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                    }}
                  >
                    Querying backend Rule-Based Security Analysis Engine and live database records...
                  </div>
                )}

                {!isAiLoading && aiError && (
                  <div
                    style={{
                      padding: '0.85rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: 'var(--color-danger-bg)',
                      border: '1px solid var(--color-danger-border)',
                      fontSize: '0.8rem',
                      lineHeight: 1.5,
                      color: 'var(--color-danger-text)',
                    }}
                  >
                    <strong>Backend Analysis Error:</strong> {aiError}
                  </div>
                )}

                {!isAiLoading && !aiError && aiResult && (
                  <div
                    style={{
                      padding: '0.85rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: aiResult.supported ? 'var(--bg-main)' : 'var(--color-warning-bg)',
                      border: aiResult.supported ? '1px solid var(--color-primary-border)' : '1px solid var(--color-warning-border)',
                      fontSize: '0.8rem',
                      lineHeight: 1.5,
                      color: 'var(--text-main)',
                      boxShadow: 'var(--shadow-xs)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.55rem',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <span style={{ fontSize: '0.7rem', fontWeight: 700, color: aiResult.supported ? 'var(--color-primary)' : 'var(--color-warning-text)', textTransform: 'uppercase' }}>
                        {aiResult.supported ? aiResult.analysis_type : 'Unsupported Query'}
                      </span>
                      <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                        Intent: {aiResult.intent}
                      </span>
                    </div>

                    <div>{aiResult.answer}</div>

                    {aiResult.citations.length > 0 && (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', paddingTop: '0.35rem', borderTop: '1px solid var(--border-color)' }}>
                        <span style={{ fontSize: '0.7rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                          Database Citations:
                        </span>
                        {aiResult.citations.map((cit, idx) => (
                          <div
                            key={`${cit.entity_id}-${idx}`}
                            style={{
                              fontSize: '0.74rem',
                              padding: '0.3rem 0.5rem',
                              backgroundColor: 'var(--bg-secondary)',
                              borderRadius: 'var(--radius-sm)',
                              display: 'flex',
                              justifyContent: 'space-between',
                              gap: '0.5rem',
                              flexWrap: 'wrap',
                            }}
                          >
                            <span style={{ fontWeight: 600 }}>{cit.label}</span>
                            {cit.detail && (
                              <span style={{ color: 'var(--text-secondary)' }}>{cit.detail}</span>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {!aiResult.supported && aiResult.supported_topics.length > 0 && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', paddingTop: '0.35rem', borderTop: '1px solid var(--color-warning-border)' }}>
                        {aiResult.supported_topics.slice(0, 5).map((topic) => (
                          <button
                            key={topic}
                            type="button"
                            onClick={() => {
                              setQuickPrompt(topic);
                              void submitQuickAiQuery(topic);
                            }}
                            style={{
                              padding: '0.22rem 0.55rem',
                              borderRadius: 'var(--radius-full)',
                              fontSize: '0.7rem',
                              border: '1px solid var(--color-warning-border)',
                              backgroundColor: 'var(--bg-main)',
                              cursor: 'pointer',
                              color: 'var(--color-warning-text)',
                            }}
                          >
                            {topic}
                          </button>
                        ))}
                      </div>
                    )}

                    <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>
                      {aiResult.disclaimer}
                    </div>
                  </div>
                )}

                {!aiResult && !aiError && !isAiLoading && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    <span
                      style={{
                        fontSize: '0.75rem',
                        fontWeight: 600,
                        color: 'var(--text-secondary)',
                      }}
                    >
                      Supported Quick Queries (Live Database):
                    </span>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                      {[
                        'How many incidents are currently open?',
                        'Are there any critical incidents?',
                        'Which incidents need attention?',
                        'What are the latest security events?',
                        'What relevant detection findings are available?',
                      ].map((s, i) => (
                        <button
                          key={i}
                          type="button"
                          onClick={() => setQuickPrompt(s)}
                          style={{
                            padding: '0.3rem 0.6rem',
                            borderRadius: 'var(--radius-full)',
                            fontSize: '0.725rem',
                            border: '1px solid var(--border-color)',
                            backgroundColor: 'var(--bg-main)',
                            cursor: 'pointer',
                            color: 'var(--color-primary)',
                          }}
                        >
                          + {s}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </>
      )}

      {/* Raw Event Inspect Modal */}
      {selectedEvent && (
        <Modal
          isOpen={true}
          onClose={() => setSelectedEvent(null)}
          title={`Security Event Inspector: ${selectedEvent.id}`}
          subtitle={`${selectedEvent.eventType} · Timestamp: ${selectedEvent.timestamp}`}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div className="grid-2">
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Source Address:
                </span>
                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                  {selectedEvent.sourceIp} ({selectedEvent.sourceLocation})
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Destination Asset:
                </span>
                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                  {selectedEvent.destinationIp}:{selectedEvent.port} ({selectedEvent.protocol})
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  MITRE ATT&CK:
                </span>
                <div style={{ fontWeight: 600 }}>{selectedEvent.mitreTactic}</div>
              </div>
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Enforcement Action:
                </span>
                <div>
                  <Badge variant={selectedEvent.severity}>
                    {selectedEvent.status.toUpperCase()}
                  </Badge>
                </div>
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.775rem', fontWeight: 700, marginBottom: '0.35rem' }}>
                Normalized JSON Telemetry Payload:
              </div>
              <pre
                style={{
                  padding: '1rem',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-color)',
                  fontSize: '0.75rem',
                  overflowX: 'auto',
                  lineHeight: 1.45,
                }}
              >
                {JSON.stringify(selectedEvent.rawPayload, null, 2)}
              </pre>
            </div>

            <div
              style={{
                display: 'flex',
                justifyContent: 'flex-end',
                gap: '0.75rem',
                marginTop: '0.5rem',
              }}
            >
              <button onClick={() => setSelectedEvent(null)} className="btn btn-secondary">
                Close Inspector
              </button>
              <button
                onClick={() => {
                  setSelectedEvent(null);
                  onNavigate('incidents');
                }}
                className="btn btn-primary"
              >
                Escalate to Incident →
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

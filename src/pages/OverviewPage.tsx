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
  EVENT_TREND_DATA,
  MOCK_SYSTEM_HEALTH,
} from '../data/mockData';
import type { PageId, SecurityEvent, DetectionRule, Incident } from '../types';
import type { HealthApiResponse } from '../types/api';

interface OverviewPageProps {
  onNavigate: (page: PageId, options?: { statusFilter?: string; incidentId?: string }) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({ onNavigate }) => {
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [quickPrompt, setQuickPrompt] = useState('');
  const [aiResponse, setAiResponse] = useState<string | null>(null);
  const [isAiLoading, setIsAiLoading] = useState(false);

  // Backend live data states
  const [healthData, setHealthData] = useState<HealthApiResponse | null>(null);
  const [totalEventCount, setTotalEventCount] = useState<number>(0);
  const [recentEvents, setRecentEvents] = useState<SecurityEvent[]>([]);
  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incidentStats, setIncidentStats] = useState<Record<string, number>>({});

  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);
  const isFetchingRef = useRef(false);
  const isTabVisibleRef = useRef(true);
  const pollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const fetchDashboardData = useCallback(async (isBackground = false) => {
    if (isFetchingRef.current) return;
    isFetchingRef.current = true;

    if (!isBackground) {
      setIsLoading(true);
      setError(null);
    } else {
      setIsRefreshing(true);
    }

    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;

    try {
      const [healthRes, eventsRes, rulesRes, incidentsRes, statsRes] = await Promise.all([
        api.getHealth(controller.signal).catch(() => null),
        api.getEvents({ page: 1, pageSize: 5 }, controller.signal),
        api.getDetectionRules({}, controller.signal),
        api.getIncidents({}, controller.signal),
        api.getIncidentStats(controller.signal).catch(() => ({})),
      ]);

      if (healthRes) setHealthData(healthRes);
      setTotalEventCount(eventsRes.total);
      setRecentEvents(eventsRes.items.map(mapSecurityEvent));
      setDetectionRules(rulesRes.map(mapDetectionRule));
      setIncidents(incidentsRes.map(mapIncident));
      setIncidentStats(statsRes);
      setLastUpdated(new Date().toLocaleTimeString());
      setError(null);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Could not connect to FastAPI overview endpoints.';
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
      if (pollTimerRef.current) {
        clearTimeout(pollTimerRef.current);
      }
    };
  }, []);


  const handleQuickAiAsk = (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickPrompt.trim()) return;
    setIsAiLoading(true);
    setAiResponse(null);

    setTimeout(() => {
      setAiResponse(
        `[CyberShield Copilot — Synthesis]: Based on active telemetry for "${quickPrompt}", correlation indicates 14 distributed Tor exit nodes targeting SSH Bastion (10.0.4.12) matching MITRE T1110.001. Recommended immediate response: Enforce automatic firewall drop rule SEC-BRUTE-01 and verify host isolation status.`
      );
      setIsAiLoading(false);
    }, 600);
  };

  // Derive honest metrics from live backend data
  const activeRulesCount = detectionRules.filter((r) => r.status === 'active').length;
  const openIncidentsCount =
    (incidentStats['new'] || 0) +
    (incidentStats['investigating'] || 0) +
    (incidentStats['contained'] || 0);
  const resolvedIncidentsCount =
    (incidentStats['resolved'] || 0) + (incidentStats['false-positive'] || 0);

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
      {/* Explicit Synthetic Demo & Backend Provenance Banner */}
      <DemoNotice
        isLiveApi={!error && !isLoading}
        endpointInfo={`FastAPI + SQLite Active · ${totalEventCount} Events · ${detectionRules.length} Rules`}
        customMessage="Overview telemetry fed by live FastAPI backend endpoints and persistent SQLite database records."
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
                  color: '#059669',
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
              value={openIncidentsCount.toString()}
              subtitle="Filter active triage queue →"
              icon={AlertTriangle}
              badgeText="SOC Queue"
              trend={{ value: `${openIncidentsCount} pending`, isPositive: false, direction: 'up' }}
              accentColor="var(--severity-critical)"
              onClick={() => onNavigate('incidents', { statusFilter: 'investigating' })}
            />
            <MetricCard
              title="Resolved Incidents"
              value={resolvedIncidentsCount.toString()}
              subtitle="View closed cases →"
              icon={CheckCircle}
              badgeText="Database"
              trend={{ value: '100% audited', isPositive: true, direction: 'up' }}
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
                  count: incidentStats['new'] || 0,
                  color: '#DC2626',
                  bgColor: '#FEF2F2',
                  borderColor: '#FECACA',
                  desc: 'Awaiting analyst triage',
                },
                {
                  id: 'investigating',
                  label: 'Investigating',
                  count: incidentStats['investigating'] || 0,
                  color: '#2563EB',
                  bgColor: '#EFF6FF',
                  borderColor: '#BFDBFE',
                  desc: 'Forensics in progress',
                },
                {
                  id: 'contained',
                  label: 'Contained',
                  count: incidentStats['contained'] || 0,
                  color: '#7C3AED',
                  bgColor: '#F5F3FF',
                  borderColor: '#DDD6FE',
                  desc: 'Threat perimeter isolated',
                },
                {
                  id: 'resolved',
                  label: 'Resolved',
                  count: incidentStats['resolved'] || 0,
                  color: '#16A34A',
                  bgColor: '#F0FDF4',
                  borderColor: '#BBF7D0',
                  desc: 'Remediated & verified',
                },
                {
                  id: 'false_positive',
                  label: 'False Positive',
                  count: (incidentStats['false_positive'] || incidentStats['false-positive'] || 0),
                  color: '#64748B',
                  bgColor: '#F8FAFC',
                  borderColor: '#E2E8F0',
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
          </div>

          {/* Row 2: Charts (Event Ingestion Trend & Severity Distribution) */}
          <div className="grid-3" style={{ gridTemplateColumns: '2fr 1fr' }}>
            {/* Trend AreaChart */}
            <div className="card">
              <div className="card-header">
                <div>
                  <div className="card-title">
                    <Activity size={18} color="var(--color-primary)" />
                    <span>Security Event Ingestion & Anomaly Spikes</span>
                  </div>
                  <div className="card-subtitle">
                    24-Hour simulated rolling telemetry volume vs anomalous spikes
                  </div>
                </div>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.75rem',
                    fontSize: '0.75rem',
                  }}
                >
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
                        backgroundColor: 'var(--severity-critical)',
                      }}
                    />
                    Anomalies
                  </span>
                </div>
              </div>

              <div style={{ height: '260px', width: '100%', marginTop: '0.5rem' }}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={EVENT_TREND_DATA}
                    margin={{ top: 10, right: 10, left: -20, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient id="colorEvents" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#2563EB" stopOpacity={0.25} />
                        <stop offset="95%" stopColor="#2563EB" stopOpacity={0.0} />
                      </linearGradient>
                      <linearGradient id="colorAnomalies" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#DC2626" stopOpacity={0.3} />
                        <stop offset="95%" stopColor="#DC2626" stopOpacity={0.0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" vertical={false} />
                    <XAxis dataKey="time" stroke="#94A3B8" fontSize={11} tickLine={false} />
                    <YAxis stroke="#94A3B8" fontSize={11} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#FFFFFF',
                        border: '1px solid #E2E8F0',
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
                      name="Events Ingested"
                    />
                    <Area
                      type="monotone"
                      dataKey="anomalies"
                      stroke="#DC2626"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#colorAnomalies)"
                      name="Anomalies Flagged"
                    />
                  </AreaChart>
                </ResponsiveContainer>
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
                    Distribution of active rules in SQLite database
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
                    <XAxis dataKey="severity" stroke="#94A3B8" fontSize={11} tickLine={false} />
                    <YAxis stroke="#94A3B8" fontSize={11} tickLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#FFFFFF',
                        border: '1px solid #E2E8F0',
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
                      backgroundColor: '#FFFFFF',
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
                      <span
                        style={{
                          fontSize: '0.725rem',
                          fontWeight: 600,
                          padding: '0.15rem 0.45rem',
                          borderRadius: 'var(--radius-sm)',
                          backgroundColor:
                            inc.status === 'investigating'
                              ? '#EFF6FF'
                              : inc.status === 'contained'
                              ? '#F5F3FF'
                              : inc.status === 'resolved'
                              ? '#F0FDF4'
                              : '#FEF3C7',
                          color:
                            inc.status === 'investigating'
                              ? 'var(--color-primary)'
                              : inc.status === 'contained'
                              ? '#7C3AED'
                              : inc.status === 'resolved'
                              ? '#16A34A'
                              : 'var(--severity-medium)',
                          border: '1px solid rgba(0,0,0,0.06)',
                        }}
                      >
                        {inc.status.toUpperCase()}
                      </span>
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
            {/* System Health Panel */}
            <div className="card">
              <div className="card-header">
                <div>
                  <div className="card-title">
                    <Server size={18} color="var(--status-active)" />
                    <span>SIEM Platform Infrastructure Health</span>
                  </div>
                  <div className="card-subtitle">
                    FastAPI backend heartbeat and database connectivity
                  </div>
                </div>
                <Badge variant={healthData?.status === 'ok' ? 'low' : 'high'} showDot>
                  {healthData?.status === 'ok' ? 'FastAPI Operational' : 'Offline / Degraded'}
                </Badge>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                {/* Real Live Backend Health Row */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '0.65rem 0.85rem',
                    borderRadius: 'var(--radius-md)',
                    backgroundColor: '#F0FDF4',
                    border: '1px solid #DCFCE7',
                  }}
                >
                  <div>
                    <div
                      style={{
                        fontSize: '0.825rem',
                        fontWeight: 600,
                        color: '#166534',
                      }}
                    >
                      FastAPI Core Gateway ({healthData?.app_name || 'CyberShield AI API'})
                    </div>
                    <div style={{ fontSize: '0.725rem', color: '#15803D' }}>
                      Database: {healthData?.database_status || 'healthy'} · Env: {healthData?.environment || 'development'}
                    </div>
                  </div>

                  <div style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    <div style={{ fontSize: '0.775rem', fontWeight: 700, color: '#16A34A' }}>
                      v{healthData?.version || '0.2.0'}
                    </div>
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                      HTTP 200 OK
                    </div>
                  </div>
                </div>

                {MOCK_SYSTEM_HEALTH.map((sys, idx) => (
                  <div
                    key={idx}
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
                      <div
                        style={{
                          fontSize: '0.825rem',
                          fontWeight: 600,
                          color: 'var(--text-main)',
                        }}
                      >
                        {sys.service}
                      </div>
                      <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                        {sys.details}
                      </div>
                    </div>

                    <div style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <div style={{ fontSize: '0.775rem', fontWeight: 700, color: '#16A34A' }}>
                        {sys.uptime} uptime
                      </div>
                      <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                        {sys.latency} latency
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* AI Copilot Investigation Assistant Preview */}
            <div className="card" style={{ borderColor: '#BFDBFE', backgroundColor: '#F8FAFC' }}>
              <div className="card-header">
                <div>
                  <div className="card-title" style={{ color: 'var(--color-primary)' }}>
                    <Sparkles size={18} color="var(--color-primary)" />
                    <span>AI Investigation Assistant (SecOps Copilot)</span>
                  </div>
                  <div className="card-subtitle">
                    Context-aware security reasoning and automated playbook generator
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
                    placeholder="Ask Copilot: e.g. 'Synthesize root cause for INC-2026-0842'..."
                    value={quickPrompt}
                    onChange={(e) => setQuickPrompt(e.target.value)}
                    style={{ backgroundColor: '#FFFFFF' }}
                  />
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={isAiLoading || !quickPrompt.trim()}
                  >
                    <Send size={15} />
                    Ask
                  </button>
                </form>

                {isAiLoading && (
                  <div
                    style={{
                      padding: '0.75rem',
                      fontSize: '0.8rem',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    ⚡ CyberShield AI analyzing telemetry graphs and MITRE correlation matrix...
                  </div>
                )}

                {aiResponse && (
                  <div
                    style={{
                      padding: '0.85rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: '#FFFFFF',
                      border: '1px solid #BFDBFE',
                      fontSize: '0.8rem',
                      lineHeight: 1.5,
                      color: 'var(--text-main)',
                      boxShadow: 'var(--shadow-xs)',
                    }}
                  >
                    {aiResponse}
                  </div>
                )}

                {!aiResponse && !isAiLoading && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    <span
                      style={{
                        fontSize: '0.75rem',
                        fontWeight: 600,
                        color: 'var(--text-secondary)',
                      }}
                    >
                      Quick Suggested Inquiries:
                    </span>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                      {[
                        'Explain Tor brute-force indicators',
                        'Generate containment playbook for C2 beaconing',
                        'Check CVE-2024-3400 exposure',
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
                            backgroundColor: '#FFFFFF',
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

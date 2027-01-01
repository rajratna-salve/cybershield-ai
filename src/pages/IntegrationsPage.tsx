import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  XCircle,
  RefreshCw,
  Power,
  Settings2,
  Activity,
  Plus,
  Radio,
  Trash2,
  ArrowUpRight,
  ShieldAlert,
  Server,
  Cloud,
  Lock,
  Layers,
  Database,
  Check,
} from 'lucide-react';
import { apiClient, ApiClientError } from '../api/client';
import { DemoNotice } from '../components/common/DemoNotice';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { Modal } from '../components/common/Modal';
import type {
  ConnectorApiResponse,
  ConnectorCategory,
  ConnectorCreatePayload,
  ConnectorStatus,
  ConnectorTestApiResponse,
  ConnectorType,
} from '../types/api';

const CATEGORY_ICONS: Record<string, React.ReactNode> = {
  cloud: <Cloud size={14} />,
  identity: <Lock size={14} />,
  edr: <ShieldAlert size={14} />,
  network: <Server size={14} />,
  siem: <Layers size={14} />,
};

export const IntegrationsPage: React.FC = () => {
  const [connectors, setConnectors] = useState<ConnectorApiResponse[]>([]);
  const [summary, setSummary] = useState({
    total: 0,
    connected_count: 0,
    degraded_count: 0,
    disconnected_count: 0,
    error_count: 0,
    total_events_ingested: 0,
    total_events_per_sec: 0,
  });
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [successBanner, setSuccessBanner] = useState<string | null>(null);

  // Filters
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  // Modals
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [editConnector, setEditConnector] = useState<ConnectorApiResponse | null>(null);
  const [testResult, setTestResult] = useState<ConnectorTestApiResponse | null>(null);
  const [isTestingId, setIsTestingId] = useState<string | null>(null);
  const [isIngestingId, setIsIngestingId] = useState<string | null>(null);
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);

  // Create Form State
  const [newName, setNewName] = useState('');
  const [newType, setNewType] = useState<ConnectorType>('syslog');
  const [newCategory, setNewCategory] = useState<ConnectorCategory>('network');
  const [newDescription, setNewDescription] = useState('');
  const [newEndpoint, setNewEndpoint] = useState('');
  const [newEps, setNewEps] = useState<number>(100);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const abortControllerRef = useRef<AbortController | null>(null);

  const fetchConnectors = useCallback(async () => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const ac = new AbortController();
    abortControllerRef.current = ac;

    setIsLoading(true);
    setError(null);

    try {
      const data = await apiClient.getConnectors(
        {
          category: categoryFilter !== 'all' ? categoryFilter : undefined,
          status: statusFilter !== 'all' ? statusFilter : undefined,
        },
        ac.signal
      );
      setConnectors(data.items);
      setSummary({
        total: data.total,
        connected_count: data.connected_count,
        degraded_count: data.degraded_count,
        disconnected_count: data.disconnected_count,
        error_count: data.error_count,
        total_events_ingested: data.total_events_ingested,
        total_events_per_sec: data.total_events_per_sec,
      });
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Unable to reach backend connectors API (/api/connectors).';
      setError(msg);
      setConnectors([]);
      setSummary({
        total: 0,
        connected_count: 0,
        degraded_count: 0,
        disconnected_count: 0,
        error_count: 0,
        total_events_ingested: 0,
        total_events_per_sec: 0,
      });
    } finally {
      setIsLoading(false);
    }
  }, [categoryFilter, statusFilter]);

  useEffect(() => {
    fetchConnectors();
    return () => {
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
    };
  }, [fetchConnectors]);

  // Auto-dismiss success banner
  useEffect(() => {
    if (successBanner) {
      const timer = setTimeout(() => setSuccessBanner(null), 4000);
      return () => clearTimeout(timer);
    }
  }, [successBanner]);

  // Toggle Connector Status
  const handleToggleStatus = async (item: ConnectorApiResponse) => {
    const nextStatus: ConnectorStatus = item.status === 'connected' ? 'disconnected' : 'connected';
    try {
      await apiClient.updateConnector(item.id, { status: nextStatus });
      setConnectors((prev) =>
        prev.map((c) => (c.id === item.id ? { ...c, status: nextStatus } : c))
      );
      setSuccessBanner(`Connector "${item.name}" status updated to ${nextStatus}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status');
    }
  };

  // Test Connector
  const handleTestConnector = async (id: string) => {
    setIsTestingId(id);
    setError(null);
    try {
      const res = await apiClient.testConnector(id);
      setTestResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Handshake test failed.');
    } finally {
      setIsTestingId(null);
    }
  };

  // Simulate Event Ingestion
  const handleIngestTelemetry = async (item: ConnectorApiResponse) => {
    setIsIngestingId(item.id);
    setError(null);
    try {
      const res = await apiClient.ingestConnectorTelemetry(item.id, {
        source_ip: '198.51.100.77',
        destination_ip: '10.0.0.4',
        port: 443,
        protocol: 'TCP',
        event_type: `Telemetry Stream Ingestion [${item.name}]`,
        severity: 'medium',
        status: 'flagged',
        mitre_tactic: 'Defense Evasion',
      });
      setConnectors((prev) =>
        prev.map((c) =>
          c.id === item.id
            ? { ...c, events_ingested_count: res.events_ingested_count, last_event_at: res.ingested_at }
            : c
        )
      );
      setSuccessBanner(`Simulated telemetry ingested as SecurityEvent (${res.event_id}) via ${item.name}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to ingest telemetry event.');
    } finally {
      setIsIngestingId(null);
    }
  };

  // Create Connector Form Submit
  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;

    setIsSubmitting(true);
    setError(null);

    const payload: ConnectorCreatePayload = {
      name: newName.trim(),
      connector_type: newType,
      category: newCategory,
      description: newDescription.trim() || undefined,
      config: newEndpoint.trim() ? JSON.stringify({ endpoint: newEndpoint.trim() }) : undefined,
      events_per_sec: newEps || 0,
    };

    try {
      const created = await apiClient.createConnector(payload);
      setConnectors((prev) => [created, ...prev]);
      setSuccessBanner(`Connector "${created.name}" provisioned successfully.`);
      setIsCreateOpen(false);
      setNewName('');
      setNewDescription('');
      setNewEndpoint('');
      fetchConnectors();
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(err.message);
      } else {
        setError(err instanceof Error ? err.message : 'Failed to create connector.');
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  // Edit Connector Form Submit
  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editConnector) return;

    setIsSubmitting(true);
    setError(null);

    try {
      const updated = await apiClient.updateConnector(editConnector.id, {
        name: editConnector.name,
        category: editConnector.category,
        status: editConnector.status,
        description: editConnector.description || undefined,
        config: editConnector.config || undefined,
        events_per_sec: editConnector.events_per_sec,
      });

      setConnectors((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      setSuccessBanner(`Configuration saved for "${updated.name}".`);
      setEditConnector(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update configuration.');
    } finally {
      setIsSubmitting(false);
    }
  };

  // Delete Connector
  const handleDeleteConnector = async (id: string) => {
    try {
      await apiClient.deleteConnector(id);
      setConnectors((prev) => prev.filter((c) => c.id !== id));
      setSuccessBanner('Connector permanently decommissioned.');
      setDeleteConfirmId(null);
      fetchConnectors();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete connector.');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Simulated Telemetry Connector Hub — Connector records and ingested SecurityEvents persist in the database, while connectivity handshakes and sample telemetry ingestion are simulated locally without external network connections." />

      {/* Top Banner / Metrics Overview */}
      <div className="grid-4">
        <div className="card" style={{ padding: '1.25rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: 600 }}>Active Connectors</span>
            <Radio size={16} color="var(--color-primary)" />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, marginTop: '0.4rem', color: 'var(--text-main)' }}>
            {summary.connected_count} <span style={{ fontSize: '0.875rem', fontWeight: 500, color: 'var(--text-secondary)' }}>/ {summary.total}</span>
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--color-success)', fontWeight: 600, marginTop: '0.25rem', display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
            <CheckCircle2 size={13} /> {summary.connected_count} streams healthy
          </div>
        </div>

        <div className="card" style={{ padding: '1.25rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: 600 }}>Throughput Rate</span>
            <Activity size={16} color="var(--color-emerald)" />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, marginTop: '0.4rem', color: 'var(--color-emerald)' }}>
            {summary.total_events_per_sec.toLocaleString()} <span style={{ fontSize: '0.875rem', fontWeight: 500 }}>EPS</span>
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
            Aggregate stream ingestion
          </div>
        </div>

        <div className="card" style={{ padding: '1.25rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: 600 }}>Telemetry Ingested</span>
            <Database size={16} color="var(--accent-indigo)" />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, marginTop: '0.4rem', color: 'var(--accent-indigo)' }}>
            {summary.total_events_ingested.toLocaleString()}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
            Simulated &amp; persisted SecurityEvents
          </div>
        </div>

        <div className="card" style={{ padding: '1.25rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: 600 }}>Stream Health</span>
            <CheckCircle2 size={16} color="var(--color-success)" />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, marginTop: '0.4rem', color: summary.error_count > 0 ? 'var(--color-danger)' : 'var(--color-success)' }}>
            {summary.error_count === 0 && summary.degraded_count === 0 ? '100%' : `${Math.round((summary.connected_count / (summary.total || 1)) * 100)}%`}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
            {summary.disconnected_count} offline, {summary.error_count} degraded
          </div>
        </div>
      </div>

      {/* Action / Notification Banner */}
      {successBanner && (
        <div role="status" style={{ padding: '0.75rem 1rem', backgroundColor: 'var(--color-emerald-bg)', border: '1px solid var(--color-emerald-border)', borderRadius: 'var(--radius-md)', color: 'var(--color-success-text)', fontSize: '0.825rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Check size={16} />
          <span>{successBanner}</span>
        </div>
      )}

      {error && (
        <div role="alert" style={{ padding: '0.75rem 1rem', backgroundColor: 'var(--color-danger-bg)', border: '1px solid var(--color-danger-border)', borderRadius: 'var(--radius-md)', color: 'var(--color-danger-text)', fontSize: '0.825rem', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <XCircle size={16} />
            <span>{error}</span>
          </div>
          <button
            type="button"
            aria-label="Dismiss error"
            onClick={() => setError(null)}
            style={{ padding: '0.1rem 0.4rem', border: 'none', background: 'transparent', cursor: 'pointer', color: 'var(--color-danger-text)', fontSize: '0.9rem' }}
          >
            ✕
          </button>
        </div>
      )}

      {/* Control Header & Category Filters */}
      <div className="card" style={{ padding: '1rem 1.25rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '1rem' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '0.5rem' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-muted)', marginRight: '0.25rem' }}>Category:</span>
            {['all', 'cloud', 'identity', 'edr', 'network', 'siem'].map((cat) => (
              <button
                key={cat}
                onClick={() => setCategoryFilter(cat)}
                className={`btn btn-sm ${categoryFilter === cat ? 'btn-primary' : 'btn-secondary'}`}
                style={{ textTransform: 'capitalize' }}
              >
                {cat}
              </button>
            ))}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            <select
              className="select"
              style={{ width: '150px' }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter connectors by status"
            >
              <option value="all">All Statuses</option>
              <option value="connected">Connected</option>
              <option value="degraded">Degraded</option>
              <option value="disconnected">Disconnected</option>
              <option value="error">Error</option>
            </select>
            <button
              onClick={fetchConnectors}
              disabled={isLoading}
              className="btn btn-secondary btn-sm"
              title="Refresh connectors state from database"
            >
              <RefreshCw size={13} className={isLoading ? 'spin' : ''} />
              <span>Refresh</span>
            </button>
            <button
              onClick={() => setIsCreateOpen(true)}
              className="btn btn-primary btn-sm"
            >
              <Plus size={14} />
              <span>Add Connector</span>
            </button>
          </div>
        </div>
      </div>

      {/* Connectors Grid */}
      {isLoading && connectors.length === 0 ? (
        <LoadingSpinner message="Loading telemetry connectors from database..." />
      ) : error && connectors.length === 0 ? (
        <ErrorMessage
          title="Unable to Load Connectors"
          message={error}
          onRetry={fetchConnectors}
        />
      ) : connectors.length === 0 ? (
        <div className="card" style={{ padding: '3rem', textAlign: 'center', color: 'var(--text-muted)' }}>
          <Radio size={32} style={{ margin: '0 auto 0.75rem auto', opacity: 0.5 }} />
          <h4 style={{ margin: '0 0 0.5rem 0' }}>No Ingestion Connectors Found</h4>
          <p style={{ margin: '0 0 1rem 0', fontSize: '0.85rem' }}>No connectors match the selected filters.</p>
          <button onClick={() => { setCategoryFilter('all'); setStatusFilter('all'); }} className="btn btn-secondary btn-sm">
            Clear Filters
          </button>
        </div>
      ) : (
        <div className="grid-2">
          {connectors.map((item) => {
            const isConnected = item.status === 'connected';
            const isDegraded = item.status === 'degraded';
            return (
              <div
                key={item.id}
                className="card"
                style={{
                  padding: '1.25rem',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  borderTop: isConnected
                    ? '3px solid var(--color-emerald)'
                    : isDegraded
                    ? '3px solid var(--color-warning)'
                    : '3px solid var(--border-hover)',
                  transition: 'transform 0.15s ease, box-shadow 0.15s ease',
                }}
              >
                <div>
                  {/* Top Bar: Category badge & Power toggle */}
                  <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: '0.75rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <span
                        style={{
                          fontSize: '0.7rem',
                          fontWeight: 700,
                          textTransform: 'uppercase',
                          color: 'var(--color-primary)',
                          backgroundColor: 'rgba(37, 99, 235, 0.08)',
                          padding: '0.2rem 0.5rem',
                          borderRadius: 'var(--radius-full)',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.3rem',
                        }}
                      >
                        {CATEGORY_ICONS[item.category] || <Server size={13} />}
                        {item.category}
                      </span>
                      <span
                        style={{
                          fontSize: '0.675rem',
                          fontFamily: 'monospace',
                          color: 'var(--text-muted)',
                        }}
                      >
                        {item.connector_type}
                      </span>
                    </div>

                    <button
                      onClick={() => handleToggleStatus(item)}
                      style={{
                        padding: '0.25rem 0.6rem',
                        borderRadius: 'var(--radius-full)',
                        fontSize: '0.725rem',
                        fontWeight: 600,
                        cursor: 'pointer',
                        border: '1px solid',
                        backgroundColor: isConnected ? 'var(--color-emerald-bg)' : isDegraded ? 'var(--color-warning-bg)' : 'var(--bg-hover)',
                        color: isConnected ? 'var(--color-success)' : isDegraded ? 'var(--color-warning)' : 'var(--text-muted)',
                        borderColor: isConnected ? 'var(--color-emerald-border)' : isDegraded ? 'var(--color-warning-border)' : 'var(--border-color)',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '0.35rem',
                      }}
                      title={isConnected ? 'Click to pause ingestion' : 'Click to activate stream'}
                    >
                      <Power size={12} />
                      {isConnected ? 'Connected' : isDegraded ? 'Degraded' : 'Offline'}
                    </button>
                  </div>

                  {/* Title & Description */}
                  <h4 style={{ margin: '0 0 0.4rem 0', fontSize: '1.05rem', fontWeight: 700 }}>
                    {item.name}
                  </h4>
                  <p style={{ fontSize: '0.825rem', color: 'var(--text-secondary)', marginBottom: '1rem', lineHeight: 1.45 }}>
                    {item.description || 'Normalized real-time security telemetry ingestion connector.'}
                  </p>
                </div>

                <div>
                  {/* Telemetry Stats Bar */}
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(3, 1fr)',
                      gap: '0.5rem',
                      padding: '0.65rem 0.85rem',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: 'var(--bg-secondary)',
                      fontSize: '0.75rem',
                      marginBottom: '0.85rem',
                    }}
                  >
                    <div>
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.675rem' }}>Throughput</div>
                      <strong style={{ color: 'var(--color-emerald)' }}>{item.events_per_sec.toLocaleString()} EPS</strong>
                    </div>
                    <div>
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.675rem' }}>Ingested Total</div>
                      <strong>{item.events_ingested_count.toLocaleString()}</strong>
                    </div>
                    <div>
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.675rem' }}>Heartbeat</div>
                      <div style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {item.last_heartbeat_at ? 'Active Now' : 'Pending'}
                      </div>
                    </div>
                  </div>

                  {/* Endpoint Key & Action Buttons */}
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem' }}>
                    <code
                      style={{
                        fontSize: '0.725rem',
                        color: 'var(--text-muted)',
                        maxWidth: '160px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={item.config || item.id}
                    >
                      {item.config || item.id}
                    </code>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <button
                        onClick={() => handleTestConnector(item.id)}
                        disabled={isTestingId === item.id}
                        className="btn btn-secondary btn-sm"
                        style={{ padding: '0.3rem 0.5rem', fontSize: '0.725rem' }}
                        title="Run simulated connector handshake check"
                      >
                        <RefreshCw size={12} className={isTestingId === item.id ? 'spin' : ''} />
                        <span>Test Link (Sim)</span>
                      </button>

                      <button
                        onClick={() => handleIngestTelemetry(item)}
                        disabled={isIngestingId === item.id}
                        className="btn btn-secondary btn-sm"
                        style={{ padding: '0.3rem 0.5rem', fontSize: '0.725rem' }}
                        title="Simulate sample telemetry ingestion into SecurityEvents"
                      >
                        <ArrowUpRight size={12} />
                        <span>Simulate Ingest</span>
                      </button>

                      <button
                        onClick={() => setEditConnector(item)}
                        className="btn btn-secondary btn-sm"
                        style={{ padding: '0.3rem 0.5rem', fontSize: '0.725rem' }}
                        title="Edit connector settings"
                      >
                        <Settings2 size={12} />
                      </button>

                      <button
                        onClick={() => setDeleteConfirmId(item.id)}
                        className="btn btn-secondary btn-sm"
                        style={{ padding: '0.3rem 0.5rem', fontSize: '0.725rem', color: 'var(--color-danger)' }}
                        title="Decommission connector (Admin only)"
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Modal: Test Handshake Results */}
      {testResult && (
        <Modal
          isOpen={true}
          onClose={() => setTestResult(null)}
          title="Simulated Handshake & Latency Diagnostic"
          subtitle={`Connector Target: ${testResult.connector_id} (No external network call performed)`}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div
              style={{
                padding: '1rem',
                borderRadius: 'var(--radius-md)',
                backgroundColor: testResult.status === 'success' ? 'var(--color-emerald-bg)' : 'var(--color-danger-bg)',
                border: testResult.status === 'success' ? '1px solid var(--color-emerald-border)' : '1px solid var(--color-danger-border)',
                color: testResult.status === 'success' ? 'var(--color-success-text)' : 'var(--color-danger-text)',
                display: 'flex',
                alignItems: 'center',
                gap: '0.75rem',
              }}
            >
              {testResult.status === 'success' ? <CheckCircle2 size={24} /> : <XCircle size={24} />}
              <div>
                <h4 style={{ margin: 0, fontSize: '0.95rem' }}>
                  {testResult.status === 'success' ? 'Simulated Handshake Successful' : 'Simulated Connection Failed'}
                </h4>
                <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.8rem' }}>
                  {testResult.handshake_status}
                </p>
              </div>
            </div>

            <div className="grid-2">
              <div className="card" style={{ padding: '0.75rem' }}>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Simulated Check Duration</span>
                <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--color-primary)', marginTop: '0.25rem' }}>
                  {testResult.latency_ms} ms
                </div>
              </div>
              <div className="card" style={{ padding: '0.75rem' }}>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Execution Mode</span>
                <div style={{ fontSize: '0.875rem', fontWeight: 600, marginTop: '0.25rem' }}>
                  {testResult.details.simulated ? 'Simulated (No External Network)' : String(testResult.details.handshake_protocol || 'Simulated')}
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '0.5rem' }}>
              <button onClick={() => setTestResult(null)} className="btn btn-primary">
                Close Diagnostic
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* Modal: Create Connector */}
      {isCreateOpen && (
        <Modal
          isOpen={true}
          onClose={() => setIsCreateOpen(false)}
          title="Add Telemetry Ingestion Connector"
          subtitle="Provision a persistent ingestion stream from enterprise data sources"
        >
          <form onSubmit={handleCreateSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Connector Name:
              </label>
              <input
                type="text"
                className="input"
                required
                placeholder="e.g. Core Palo Alto Firewall Ingest"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
            </div>

            <div className="grid-2">
              <div>
                <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Connector Protocol / Source:
                </label>
                <select
                  className="select"
                  value={newType}
                  onChange={(e) => setNewType(e.target.value as ConnectorType)}
                >
                  <option value="syslog">Syslog / Zeek (UDP/TLS)</option>
                  <option value="webhook">REST Webhook Receiver</option>
                  <option value="aws_cloudtrail">AWS CloudTrail Audit</option>
                  <option value="okta">Okta Identity Logs</option>
                  <option value="crowdstrike">CrowdStrike Falcon Sensor</option>
                  <option value="azure_sentinel">Azure Sentinel Forwarder</option>
                  <option value="osquery">osquery Live Daemon</option>
                  <option value="generic_json">Generic JSON Stream</option>
                </select>
              </div>

              <div>
                <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Architectural Category:
                </label>
                <select
                  className="select"
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value as ConnectorCategory)}
                >
                  <option value="network">Network & Firewall</option>
                  <option value="cloud">Cloud Infrastructure</option>
                  <option value="identity">Identity & Access (IAM)</option>
                  <option value="edr">Endpoint Detection (EDR)</option>
                  <option value="siem">SIEM & Data Lake</option>
                </select>
              </div>
            </div>

            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Endpoint URL / URI / ARN:
              </label>
              <input
                type="text"
                className="input"
                placeholder="e.g. syslog+tls://10.0.0.1:6514 or https://api.endpoint.com"
                value={newEndpoint}
                onChange={(e) => setNewEndpoint(e.target.value)}
              />
            </div>

            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Expected Stream Velocity (EPS):
              </label>
              <input
                type="number"
                min={0}
                className="input"
                value={newEps}
                onChange={(e) => setNewEps(parseInt(e.target.value, 10) || 0)}
              />
            </div>

            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Operational Description:
              </label>
              <textarea
                className="input"
                rows={2}
                placeholder="Describe data origin, zone, and network route..."
                value={newDescription}
                onChange={(e) => setNewDescription(e.target.value)}
              />
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button
                type="button"
                onClick={() => setIsCreateOpen(false)}
                className="btn btn-secondary"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isSubmitting}
                className="btn btn-primary"
              >
                {isSubmitting ? 'Provisioning...' : 'Provision Connector'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {/* Modal: Edit Connector Configuration */}
      {editConnector && (
        <Modal
          isOpen={true}
          onClose={() => setEditConnector(null)}
          title={`Connector Configuration: ${editConnector.name}`}
          subtitle={`Protocol: ${editConnector.connector_type}`}
        >
          <form onSubmit={handleEditSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Connector Name:
              </label>
              <input
                type="text"
                className="input"
                required
                value={editConnector.name}
                onChange={(e) => setEditConnector({ ...editConnector, name: e.target.value })}
              />
            </div>

            <div className="grid-2">
              <div>
                <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Category:
                </label>
                <select
                  className="select"
                  value={editConnector.category}
                  onChange={(e) => setEditConnector({ ...editConnector, category: e.target.value as ConnectorCategory })}
                >
                  <option value="network">Network</option>
                  <option value="cloud">Cloud</option>
                  <option value="identity">Identity</option>
                  <option value="edr">EDR</option>
                  <option value="siem">SIEM</option>
                </select>
              </div>

              <div>
                <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Operational Status:
                </label>
                <select
                  className="select"
                  value={editConnector.status}
                  onChange={(e) => setEditConnector({ ...editConnector, status: e.target.value as ConnectorStatus })}
                >
                  <option value="connected">Connected (Streaming)</option>
                  <option value="degraded">Degraded (Backpressure)</option>
                  <option value="disconnected">Disconnected (Offline)</option>
                  <option value="error">Error (Faulted)</option>
                </select>
              </div>
            </div>

            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Configuration Parameters (JSON / URI):
              </label>
              <input
                type="text"
                className="input"
                value={editConnector.config || ''}
                onChange={(e) => setEditConnector({ ...editConnector, config: e.target.value })}
              />
            </div>

            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Expected Stream Velocity (EPS):
              </label>
              <input
                type="number"
                min={0}
                className="input"
                value={editConnector.events_per_sec}
                onChange={(e) => setEditConnector({ ...editConnector, events_per_sec: parseInt(e.target.value, 10) || 0 })}
              />
            </div>

            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Operational Description:
              </label>
              <textarea
                className="input"
                rows={2}
                value={editConnector.description || ''}
                onChange={(e) => setEditConnector({ ...editConnector, description: e.target.value })}
              />
            </div>

            <div style={{ padding: '0.85rem', backgroundColor: 'var(--bg-secondary)', borderRadius: 'var(--radius-md)', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              🔒 All configuration updates are cryptographically hashed and appended to the immutable SOC audit log.
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button
                type="button"
                onClick={() => setEditConnector(null)}
                className="btn btn-secondary"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isSubmitting}
                className="btn btn-primary"
              >
                {isSubmitting ? 'Saving...' : 'Save Configuration'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {/* Modal: Confirm Delete */}
      {deleteConfirmId && (
        <Modal
          isOpen={true}
          onClose={() => setDeleteConfirmId(null)}
          title="Decommission Telemetry Connector"
          subtitle="Admin Authorization Required"
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div style={{ padding: '1rem', backgroundColor: 'var(--color-danger-bg)', border: '1px solid var(--color-danger-border)', borderRadius: 'var(--radius-md)', color: 'var(--color-danger-text)', fontSize: '0.825rem', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <AlertTriangle size={24} />
              <div>
                <strong>Warning: Irreversible Decommissioning</strong>
                <p style={{ margin: '0.2rem 0 0 0' }}>
                  Decommissioning connector <code>{deleteConfirmId}</code> will permanently discontinue this ingestion stream. An immutable audit record will be logged.
                </p>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button onClick={() => setDeleteConfirmId(null)} className="btn btn-secondary">
                Cancel
              </button>
              <button onClick={() => handleDeleteConnector(deleteConfirmId)} className="btn btn-danger">
                Confirm Decommission
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

import React, { useCallback, useEffect, useState } from 'react';
import {
  Bell,
  Check,
  VolumeX,
  Radio,
  MessageSquare,
  RefreshCw,
  Clock,
  ShieldAlert,
  CheckCheck,
  Search,
} from 'lucide-react';
import { api } from '../api/client';
import { useNotifications } from '../context/useNotifications';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { Modal } from '../components/common/Modal';
import type {
  AlertNotificationApiResponse,
  AlertSummaryApiResponse,
} from '../types/api';

interface AlertsPageProps {
  initialSearchTerm?: string;
  onClearNavParams?: () => void;
}

export const AlertsPage: React.FC<AlertsPageProps> = ({
  initialSearchTerm,
  onClearNavParams,
}) => {
  const { refreshNotifications } = useNotifications();
  const [alerts, setAlerts] = useState<AlertNotificationApiResponse[]>([]);
  const [summary, setSummary] = useState<AlertSummaryApiResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [searchTerm, setSearchTerm] = useState<string>(initialSearchTerm || '');
  const [channelFilter, setChannelFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');

  useEffect(() => {
    if (initialSearchTerm !== undefined) {
      setSearchTerm(initialSearchTerm);
      onClearNavParams?.();
    }
  }, [initialSearchTerm, onClearNavParams]);

  // Action states
  const [actionLoadingId, setActionLoadingId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [silenceModalAlert, setSilenceModalAlert] = useState<AlertNotificationApiResponse | null>(null);
  const [silenceDuration, setSilenceDuration] = useState<number>(60);
  const [silenceReason, setSilenceReason] = useState<string>('');
  const [silenceError, setSilenceError] = useState<string | null>(null);
  const [silenceSubmitting, setSilenceSubmitting] = useState<boolean>(false);
  const [debouncedSearch, setDebouncedSearch] = useState<string>(initialSearchTerm || '');

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchTerm);
    }, 250);
    return () => clearTimeout(timer);
  }, [searchTerm]);

  const fetchAlertsAndSummary = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [alertsRes, summaryRes] = await Promise.all([
        api.listAlerts({
          page: 1,
          page_size: 100,
          channel: channelFilter !== 'all' ? channelFilter : undefined,
          status: statusFilter !== 'all' ? statusFilter : undefined,
          severity: severityFilter !== 'all' ? severityFilter : undefined,
          search: debouncedSearch.trim() ? debouncedSearch.trim() : undefined,
        }),
        api.getAlertSummary(),
      ]);
      setAlerts(alertsRes.items);
      setSummary(summaryRes);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to retrieve live alert notifications.';
      setError(msg);
    } finally {
      setIsLoading(false);
    }
  }, [debouncedSearch, channelFilter, statusFilter, severityFilter]);

  useEffect(() => {
    fetchAlertsAndSummary();
  }, [fetchAlertsAndSummary]);

  const handleAcknowledge = async (alertId: string) => {
    setActionLoadingId(alertId);
    setActionError(null);
    try {
      const updated = await api.acknowledgeAlert(alertId);
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? updated : a)));
      // Refresh summary counters and shared notification state
      api.getAlertSummary().then(setSummary).catch(() => {});
      void refreshNotifications();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to acknowledge alert.';
      setActionError(msg);
    } finally {
      setActionLoadingId(null);
    }
  };

  const handleSilenceSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!silenceModalAlert) return;
    if (silenceReason.trim().length < 3) {
      setSilenceError('Please enter a valid justification for muting recurrence (min 3 characters).');
      return;
    }

    setSilenceSubmitting(true);
    setSilenceError(null);
    try {
      const updated = await api.silenceAlert(silenceModalAlert.id, {
        silence_duration_minutes: silenceDuration,
        reason: silenceReason.trim(),
      });
      setAlerts((prev) => prev.map((a) => (a.id === silenceModalAlert.id ? updated : a)));
      setSilenceModalAlert(null);
      setSilenceReason('');
      api.getAlertSummary().then(setSummary).catch(() => {});
      void refreshNotifications();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to silence alert.';
      setSilenceError(msg);
    } finally {
      setSilenceSubmitting(false);
    }
  };

  const handleResolve = async (alertId: string) => {
    setActionLoadingId(alertId);
    setActionError(null);
    try {
      const updated = await api.resolveAlert(alertId);
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? updated : a)));
      api.getAlertSummary().then(setSummary).catch(() => {});
      void refreshNotifications();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to resolve alert.';
      setActionError(msg);
    } finally {
      setActionLoadingId(null);
    }
  };

  // Find channel counts from summary
  const pagerDutyCount =
    summary?.by_channel.find((c) => c.channel.toLowerCase().includes('pagerduty'))?.active_count ?? 0;
  const slackCount =
    summary?.by_channel.find((c) => c.channel.toLowerCase().includes('slack'))?.active_count ?? 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Simulated External Alert Delivery — Database-backed alert notification pipeline. Alert lifecycle states and audit logs persist in the database; PagerDuty, Slack, Email, and Webhook deliveries are simulated locally with no external network transmission." />

      {error && <ErrorMessage message={error} onRetry={fetchAlertsAndSummary} />}

      {actionError && (
        <div
          role="alert"
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: 'var(--color-danger-bg)',
            border: '1px solid var(--color-danger-border)',
            borderRadius: 'var(--radius-md)',
            color: 'var(--color-danger-text)',
            fontSize: '0.825rem',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.5rem',
          }}
        >
          <span>{actionError}</span>
          <button
            type="button"
            aria-label="Dismiss alert error"
            onClick={() => setActionError(null)}
            style={{ background: 'none', border: 'none', color: 'var(--color-danger-text)', cursor: 'pointer' }}
          >
            ✕
          </button>
        </div>
      )}

      {/* Overview Cards */}
      <div className="grid-3">
        <div className="card">
          <div className="card-title">
            <Radio size={16} color="var(--severity-critical)" />
            <span>PagerDuty Escalation</span>
          </div>
          <div style={{ fontSize: '1.4rem', fontWeight: 800, marginTop: '0.4rem' }}>
            {pagerDutyCount > 0 ? `${pagerDutyCount} Active (P1/P2)` : 'Standby (0 Active)'}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            Simulated on-call wake-up payload for Critical severity events (no live external PagerDuty transmission).
          </div>
        </div>

        <div className="card">
          <div className="card-title">
            <MessageSquare size={16} color="var(--color-primary)" />
            <span>Slack #soc-critical Webhook</span>
          </div>
          <div style={{ fontSize: '1.4rem', fontWeight: 800, marginTop: '0.4rem' }}>
            {slackCount > 0 ? `${slackCount} Active Dispatches` : 'All Acknowledged'}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            Simulated Slack alert card generation with interactive local SOC triage workflows.
          </div>
        </div>

        <div className="card">
          <div className="card-title">
            <Bell size={16} color="var(--severity-high)" />
            <span>Alert Rate Limiter</span>
          </div>
          <div style={{ fontSize: '1.4rem', fontWeight: 800, marginTop: '0.4rem' }}>
            {summary?.rate_limiter_active ? 'Deduping Active' : 'Off'}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            Suppresses duplicate alerts for identical incidents on the same channel within 15 minutes.
          </div>
        </div>
      </div>

      {/* Alerts Table */}
      <div className="card">
        <div className="card-header" style={{ flexWrap: 'wrap', gap: '0.75rem' }}>
          <div className="card-title">
            <Bell size={18} color="var(--color-primary)" />
            <span>Dispatched Alert Notifications ({alerts.length})</span>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', alignItems: 'center' }}>
            <div className="input-with-icon" style={{ width: '210px' }}>
              <span className="input-icon">
                <Search size={14} />
              </span>
              <input
                type="text"
                className="input"
                placeholder="Search title, asset, rule..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                aria-label="Filter alerts by keyword"
              />
            </div>

            <select
              className="select"
              style={{ width: '150px' }}
              value={channelFilter}
              onChange={(e) => setChannelFilter(e.target.value)}
              aria-label="Filter alerts by channel"
            >
              <option value="all">All Channels</option>
              <option value="PagerDuty">PagerDuty</option>
              <option value="Slack">Slack</option>
              <option value="Email">Email</option>
              <option value="Webhook">Webhook</option>
            </select>

            <select
              className="select"
              style={{ width: '150px' }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter alerts by status"
            >
              <option value="all">All Statuses</option>
              <option value="dispatched">Dispatched</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="muted">Muted</option>
              <option value="resolved">Resolved</option>
            </select>

            <select
              className="select"
              style={{ width: '130px' }}
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter alerts by severity"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <button
              onClick={fetchAlertsAndSummary}
              className="btn btn-secondary btn-sm"
              disabled={isLoading}
              title="Refresh alert feed"
            >
              <RefreshCw size={13} className={isLoading ? 'animate-spin' : ''} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {isLoading && alerts.length === 0 ? (
          <LoadingSpinner message="Loading live alert notifications..." />
        ) : alerts.length === 0 ? (
          <EmptyState
            title="No Alerts Found"
            description="No alerts match the selected filter criteria."
            onReset={() => {
              setSearchTerm('');
              setChannelFilter('all');
              setStatusFilter('all');
              setSeverityFilter('all');
            }}
          />
        ) : (
        <div className="table-container">
          <table className="table">
            <thead>
              <tr>
                <th>Alert ID & Time</th>
                <th>Alert Title & Target</th>
                <th>Severity</th>
                <th>Dispatch Channel</th>
                <th>Triage Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alertItem) => (
                  <tr key={alertItem.id}>
                    <td>
                      <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>{alertItem.id}</div>
                      <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                        {new Date(alertItem.created_at).toLocaleString()}
                      </div>
                    </td>
                    <td>
                      <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>
                        {alertItem.title}
                      </div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '0.15rem' }}>
                        Asset: <code>{alertItem.target_asset}</code>
                        {alertItem.rule_code && <span style={{ marginLeft: '0.5rem' }}>Rule: <code>{alertItem.rule_code}</code></span>}
                      </div>
                    </td>
                    <td>
                      <Badge variant={alertItem.severity} showDot>
                        {alertItem.severity}
                      </Badge>
                    </td>
                    <td style={{ fontSize: '0.8rem' }}>
                      <code>{alertItem.channel}</code>
                      <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
                        Simulated delivery
                      </div>
                    </td>
                    <td>
                      <span
                        style={{
                          fontSize: '0.75rem',
                          fontWeight: 700,
                          padding: '0.2rem 0.5rem',
                          borderRadius: '4px',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.3rem',
                          color:
                            alertItem.status === 'dispatched'
                              ? 'var(--severity-critical)'
                              : alertItem.status === 'acknowledged'
                              ? 'var(--color-success)'
                              : alertItem.status === 'muted'
                              ? 'var(--color-warning)'
                              : 'var(--text-muted)',
                        }}
                      >
                        {alertItem.status === 'dispatched' && <ShieldAlert size={12} />}
                        {alertItem.status === 'acknowledged' && <CheckCheck size={12} />}
                        {alertItem.status === 'muted' && <Clock size={12} />}
                        {alertItem.status.toUpperCase()}
                      </span>
                      {alertItem.acknowledged_by && (
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
                          by {alertItem.acknowledged_by}
                        </div>
                      )}
                      {alertItem.silence_reason && (
                        <div style={{ fontSize: '0.7rem', color: 'var(--color-warning)', marginTop: '0.15rem' }}>
                          Muted: {alertItem.silence_reason}
                        </div>
                      )}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                        {alertItem.status === 'dispatched' && (
                          <button
                            onClick={() => handleAcknowledge(alertItem.id)}
                            disabled={actionLoadingId === alertItem.id}
                            className="btn btn-secondary btn-sm"
                            title="Acknowledge alert"
                          >
                            <Check size={13} />
                            <span>Acknowledge</span>
                          </button>
                        )}

                        {alertItem.status !== 'muted' && alertItem.status !== 'resolved' && (
                          <button
                            onClick={() => {
                              setSilenceModalAlert(alertItem);
                              setSilenceReason('');
                              setSilenceError(null);
                            }}
                            className="btn btn-ghost btn-sm"
                            title="Mute alert recurrence"
                          >
                            <VolumeX size={13} />
                          </button>
                        )}

                        {alertItem.status === 'acknowledged' && (
                          <button
                            onClick={() => handleResolve(alertItem.id)}
                            disabled={actionLoadingId === alertItem.id}
                            className="btn btn-ghost btn-sm"
                            title="Mark as resolved"
                          >
                            Resolve
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
        )}
      </div>

      {/* Silence/Mute Recurrence Modal */}
      {silenceModalAlert && (
        <Modal
          isOpen={true}
          onClose={() => setSilenceModalAlert(null)}
          title={`Mute Alert Recurrence: ${silenceModalAlert.id}`}
          subtitle="Suppress repeated notifications for this finding during maintenance or triage."
        >
          <form onSubmit={handleSilenceSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {silenceError && (
              <div
                role="alert"
                style={{
                  padding: '0.65rem 0.85rem',
                  backgroundColor: 'var(--color-danger-bg)',
                  border: '1px solid var(--color-danger-border)',
                  borderRadius: 'var(--radius-sm)',
                  color: 'var(--color-danger-text)',
                  fontSize: '0.8rem',
                }}
              >
                {silenceError}
              </div>
            )}
            <div>
              <label htmlFor="silence-duration-select" style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Suppression Duration
              </label>
              <select
                id="silence-duration-select"
                className="select"
                style={{ width: '100%' }}
                value={silenceDuration}
                onChange={(e) => setSilenceDuration(Number(e.target.value))}
              >
                <option value={15}>15 Minutes</option>
                <option value={30}>30 Minutes</option>
                <option value={60}>1 Hour</option>
                <option value={120}>2 Hours</option>
                <option value={360}>6 Hours</option>
                <option value={1440}>24 Hours</option>
              </select>
            </div>

            <div>
              <label htmlFor="silence-reason-textarea" style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Justification & Triage Notes <span style={{ color: 'var(--severity-critical)' }}>*</span>
              </label>
              <textarea
                id="silence-reason-textarea"
                className="input"
                style={{ width: '100%', minHeight: '80px', resize: 'vertical' }}
                placeholder="e.g., Scheduled penetration testing on subnet; secondary firewall rules active."
                value={silenceReason}
                onChange={(e) => setSilenceReason(e.target.value)}
                required
                minLength={3}
              />
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.5rem' }}>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setSilenceModalAlert(null)}
                disabled={silenceSubmitting}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={silenceSubmitting || silenceReason.trim().length < 3}
              >
                {silenceSubmitting ? 'Muting...' : 'Confirm Silence'}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
};

import React, { useState } from 'react';
import {
  X,
  Check,
  BellRing,
  ExternalLink,
  RefreshCw,
  VolumeX,
  CheckCircle2,
  AlertCircle,
  Clock,
} from 'lucide-react';
import { Badge } from './Badge';
import { LoadingSpinner } from './LoadingSpinner';
import { ErrorMessage } from './ErrorMessage';
import { EmptyState } from './EmptyState';
import { useNotifications } from '../../context/useNotifications';
import type { PageId } from '../../types';

interface NotificationDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigate: (
    page: PageId,
    options?: { statusFilter?: string; incidentId?: string }
  ) => void;
}

export const NotificationDrawer: React.FC<NotificationDrawerProps> = ({
  isOpen,
  onClose,
  onNavigate,
}) => {
  const {
    alerts,
    unreadCount,
    hasLoaded,
    isLoading,
    isRefreshing,
    busyAlertId,
    error,
    actionError,
    actionSuccess,
    refreshNotifications,
    acknowledgeNotification,
    silenceNotification,
    resolveNotification,
    clearActionFeedback,
  } = useNotifications();

  const [silencingAlertId, setSilencingAlertId] = useState<string | null>(null);
  const [silenceDuration, setSilenceDuration] = useState<number>(60);
  const [silenceReason, setSilenceReason] = useState<string>('');

  if (!isOpen) return null;

  const handleClose = () => {
    setSilencingAlertId(null);
    setSilenceReason('');
    clearActionFeedback();
    onClose();
  };

  const handleSilenceSubmit = async (e: React.FormEvent, alertId: string) => {
    e.preventDefault();
    if (silenceReason.trim().length < 3) return;
    const ok = await silenceNotification(alertId, {
      silence_duration_minutes: silenceDuration,
      reason: silenceReason.trim(),
    });
    if (ok) {
      setSilencingAlertId(null);
      setSilenceReason('');
    }
  };

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        backgroundColor: 'rgba(15, 23, 42, 0.35)',
        backdropFilter: 'blur(2px)',
        zIndex: 9000,
        display: 'flex',
        justifyContent: 'flex-end',
      }}
      onClick={handleClose}
    >
      <div
        style={{
          width: '100%',
          maxWidth: '440px',
          height: '100%',
          backgroundColor: 'var(--bg-main)',
          boxShadow: 'var(--shadow-lg)',
          display: 'flex',
          flexDirection: 'column',
          borderLeft: '1px solid var(--border-color)',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Drawer Header */}
        <div
          style={{
            padding: '1.15rem 1.5rem',
            borderBottom: '1px solid var(--border-color)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <BellRing size={18} color="var(--color-primary)" />
            <h3 style={{ margin: 0, fontSize: '1.05rem' }}>
              Security Alerts Feed
            </h3>
            {hasLoaded && !error && (
              <Badge variant={unreadCount > 0 ? 'critical' : 'neutral'}>
                {unreadCount} Active
              </Badge>
            )}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
            <button
              type="button"
              onClick={() => void refreshNotifications()}
              disabled={isLoading || isRefreshing}
              className="btn-icon"
              title="Refresh notifications from backend"
              style={{
                width: '32px',
                height: '32px',
                border: '1px solid var(--border-color)',
                background: 'var(--bg-main)',
              }}
            >
              <RefreshCw
                size={15}
                className={isLoading || isRefreshing ? 'spin' : ''}
              />
            </button>
            <button
              type="button"
              onClick={handleClose}
              className="btn-icon"
              aria-label="Close notifications drawer"
              style={{
                width: '32px',
                height: '32px',
                border: 'none',
                background: 'transparent',
              }}
            >
              <X size={18} />
            </button>
          </div>
        </div>

        {/* Simulated Delivery Notice */}
        <div
          style={{
            padding: '0.55rem 1.5rem',
            backgroundColor: 'var(--bg-secondary)',
            borderBottom: '1px solid var(--border-color)',
            fontSize: '0.72rem',
            color: 'var(--text-secondary)',
          }}
        >
          Database-backed alerts · External channel delivery (Slack/PagerDuty/Email/Webhook) is simulated locally.
        </div>

        {/* Action Feedback Banners */}
        {actionError && (
          <div
            style={{
              margin: '0.75rem 1rem 0',
              padding: '0.65rem 0.85rem',
              backgroundColor: 'var(--color-danger-bg)',
              border: '1px solid var(--color-danger-border)',
              borderRadius: 'var(--radius-md)',
              color: 'var(--color-danger-text)',
              fontSize: '0.78rem',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.5rem',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <AlertCircle size={15} style={{ flexShrink: 0 }} />
              <span>{actionError}</span>
            </div>
            <button
              type="button"
              onClick={clearActionFeedback}
              style={{
                border: 'none',
                background: 'transparent',
                cursor: 'pointer',
                color: 'var(--color-danger-text)',
                padding: 0,
              }}
              aria-label="Dismiss error"
            >
              <X size={14} />
            </button>
          </div>
        )}

        {actionSuccess && (
          <div
            style={{
              margin: '0.75rem 1rem 0',
              padding: '0.65rem 0.85rem',
              backgroundColor: 'var(--color-success-bg)',
              border: '1px solid var(--color-success-border)',
              borderRadius: 'var(--radius-md)',
              color: 'var(--color-success-text)',
              fontSize: '0.78rem',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.5rem',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <CheckCircle2 size={15} style={{ flexShrink: 0 }} />
              <span>{actionSuccess}</span>
            </div>
            <button
              type="button"
              onClick={clearActionFeedback}
              style={{
                border: 'none',
                background: 'transparent',
                cursor: 'pointer',
                color: 'var(--color-success-text)',
                padding: 0,
              }}
              aria-label="Dismiss notice"
            >
              <X size={14} />
            </button>
          </div>
        )}

        {/* Alerts List */}
        <div style={{ flex: 1, overflowY: 'auto', padding: '1rem' }}>
          {isLoading && !hasLoaded ? (
            <LoadingSpinner
              minHeight="220px"
              message="Loading notifications from backend..."
            />
          ) : error && alerts.length === 0 ? (
            <ErrorMessage
              title="Notifications Unavailable"
              message={error}
              onRetry={() => void refreshNotifications()}
              minHeight="200px"
            />
          ) : alerts.length === 0 ? (
            <EmptyState
              title="No Active Notifications"
              description="No security alert notifications are currently stored in the database."
            />
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
              {error && (
                <ErrorMessage
                  title="Refresh Failed"
                  message={error}
                  onRetry={() => void refreshNotifications()}
                  minHeight="120px"
                />
              )}
              {alerts.map((alert) => {
                const isBusy = busyAlertId === alert.id;
                const isActive = alert.status === 'dispatched';
                const isSilencing = silencingAlertId === alert.id;

                return (
                  <div
                    key={alert.id}
                    style={{
                      padding: '1rem',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                      backgroundColor: isActive ? 'var(--bg-secondary)' : 'var(--bg-main)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.45rem',
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: '0.5rem',
                      }}
                    >
                      <Badge variant={alert.severity} showDot>
                        {alert.severity}
                      </Badge>
                      <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                        {new Date(alert.created_at).toLocaleString()}
                      </span>
                    </div>

                    <div
                      style={{
                        fontSize: '0.85rem',
                        fontWeight: 600,
                        color: 'var(--text-main)',
                        lineHeight: 1.35,
                      }}
                    >
                      {alert.title}
                    </div>

                    <div
                      style={{
                        fontSize: '0.775rem',
                        color: 'var(--text-secondary)',
                        lineHeight: 1.4,
                      }}
                    >
                      {alert.summary}
                    </div>

                    <div
                      style={{
                        fontSize: '0.725rem',
                        color: 'var(--text-secondary)',
                        display: 'flex',
                        flexWrap: 'wrap',
                        gap: '0.5rem',
                      }}
                    >
                      <span>
                        Channel: <strong>{alert.channel}</strong> (Simulated)
                      </span>
                      <span>
                        Asset: <code>{alert.target_asset}</code>
                      </span>
                    </div>

                    {alert.status === 'muted' && alert.silence_reason && (
                      <div
                        style={{
                          fontSize: '0.72rem',
                          color: 'var(--color-warning-text)',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '0.3rem',
                        }}
                      >
                        <Clock size={12} />
                        <span>Muted: {alert.silence_reason}</span>
                      </div>
                    )}

                    {/* Inline Silence Form */}
                    {isSilencing && (
                      <form
                        onSubmit={(e) => void handleSilenceSubmit(e, alert.id)}
                        style={{
                          marginTop: '0.4rem',
                          padding: '0.65rem',
                          borderRadius: 'var(--radius-sm)',
                          backgroundColor: 'var(--color-warning-bg)',
                          border: '1px solid var(--color-warning-border)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.45rem',
                        }}
                      >
                        <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                          <label
                            htmlFor={`silence-dur-${alert.id}`}
                            style={{ fontSize: '0.72rem', fontWeight: 600 }}
                          >
                            Duration:
                          </label>
                          <select
                            id={`silence-dur-${alert.id}`}
                            className="select"
                            style={{ fontSize: '0.75rem', padding: '0.25rem 0.45rem' }}
                            value={silenceDuration}
                            onChange={(e) => setSilenceDuration(Number(e.target.value))}
                            disabled={isBusy}
                          >
                            <option value={15}>15 min</option>
                            <option value={60}>1 hour</option>
                            <option value={120}>2 hours</option>
                            <option value={360}>6 hours</option>
                            <option value={1440}>24 hours</option>
                          </select>
                        </div>
                        <input
                          type="text"
                          className="input"
                          style={{ fontSize: '0.76rem', backgroundColor: 'var(--bg-main)' }}
                          placeholder="Justification (min 3 chars)..."
                          value={silenceReason}
                          onChange={(e) => setSilenceReason(e.target.value)}
                          minLength={3}
                          required
                          disabled={isBusy}
                        />
                        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.4rem' }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => {
                              setSilencingAlertId(null);
                              setSilenceReason('');
                            }}
                            disabled={isBusy}
                          >
                            Cancel
                          </button>
                          <button
                            type="submit"
                            className="btn btn-primary btn-sm"
                            disabled={isBusy || silenceReason.trim().length < 3}
                          >
                            {isBusy ? 'Muting...' : 'Confirm Mute'}
                          </button>
                        </div>
                      </form>
                    )}

                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        flexWrap: 'wrap',
                        gap: '0.4rem',
                        marginTop: '0.35rem',
                        paddingTop: '0.5rem',
                        borderTop: '1px solid var(--border-subtle)',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                        {alert.status === 'dispatched' && (
                          <button
                            type="button"
                            onClick={() => void acknowledgeNotification(alert.id)}
                            disabled={isBusy}
                            className="btn btn-secondary btn-sm"
                          >
                            <Check size={14} />
                            {isBusy ? 'Saving...' : 'Acknowledge'}
                          </button>
                        )}

                        {alert.status === 'acknowledged' && (
                          <>
                            <span
                              style={{
                                fontSize: '0.75rem',
                                color: 'var(--severity-low)',
                                fontWeight: 600,
                              }}
                            >
                              ✓ Acknowledged
                            </span>
                            <button
                              type="button"
                              onClick={() => void resolveNotification(alert.id)}
                              disabled={isBusy}
                              className="btn btn-ghost btn-sm"
                            >
                              {isBusy ? 'Saving...' : 'Resolve'}
                            </button>
                          </>
                        )}

                        {alert.status === 'muted' && (
                          <span
                            style={{
                              fontSize: '0.75rem',
                              color: 'var(--color-warning-text)',
                              fontWeight: 600,
                            }}
                          >
                            Muted
                          </span>
                        )}

                        {alert.status === 'resolved' && (
                          <span
                            style={{
                              fontSize: '0.75rem',
                              color: 'var(--text-muted)',
                              fontWeight: 600,
                            }}
                          >
                            Resolved
                          </span>
                        )}

                        {alert.status !== 'muted' && alert.status !== 'resolved' && !isSilencing && (
                          <button
                            type="button"
                            onClick={() => {
                              setSilencingAlertId(alert.id);
                              setSilenceReason('');
                            }}
                            disabled={isBusy}
                            className="btn btn-ghost btn-sm"
                            title="Mute alert recurrence"
                          >
                            <VolumeX size={13} />
                            <span>Mute</span>
                          </button>
                        )}
                      </div>

                      {alert.incident_id && (
                        <button
                          type="button"
                          onClick={() => {
                            const incId = alert.incident_id ?? undefined;
                            handleClose();
                            onNavigate('incidents', { incidentId: incId });
                          }}
                          className="btn btn-ghost btn-sm"
                          style={{ fontSize: '0.75rem', color: 'var(--color-primary)' }}
                        >
                          Investigate <ExternalLink size={12} />
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Drawer Footer */}
        <div
          style={{
            padding: '1rem 1.5rem',
            borderTop: '1px solid var(--border-color)',
            backgroundColor: 'var(--bg-secondary)',
          }}
        >
          <button
            type="button"
            onClick={() => {
              handleClose();
              onNavigate('alerts');
            }}
            className="btn btn-primary"
            style={{ width: '100%' }}
          >
            View All Alert Dispatches →
          </button>
        </div>
      </div>
    </div>
  );
};

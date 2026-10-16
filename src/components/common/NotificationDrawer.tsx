import React, { useState } from 'react';
import { X, Check, BellRing, ExternalLink } from 'lucide-react';
import { MOCK_ALERTS } from '../../data/mockData';
import { Badge } from './Badge';
import type { AlertNotification, PageId } from '../../types';

interface NotificationDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigate: (page: PageId) => void;
}

export const NotificationDrawer: React.FC<NotificationDrawerProps> = ({
  isOpen,
  onClose,
  onNavigate,
}) => {
  const [alerts, setAlerts] = useState<AlertNotification[]>(MOCK_ALERTS);

  if (!isOpen) return null;

  const handleAcknowledge = (id: string) => {
    setAlerts((prev) =>
      prev.map((a) => (a.id === id ? { ...a, status: 'acknowledged' } : a))
    );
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
      onClick={onClose}
    >
      <div
        style={{
          width: '100%',
          maxWidth: '420px',
          height: '100%',
          backgroundColor: '#FFFFFF',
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
            padding: '1.25rem 1.5rem',
            borderBottom: '1px solid var(--border-color)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <BellRing size={18} color="var(--color-primary)" />
            <h3 style={{ margin: 0, fontSize: '1.05rem' }}>Security Alerts Feed</h3>
          </div>
          <button
            onClick={onClose}
            className="btn-icon"
            style={{ width: '32px', height: '32px', border: 'none', background: 'transparent' }}
          >
            <X size={18} />
          </button>
        </div>

        {/* Alerts List */}
        <div style={{ flex: 1, overflowY: 'auto', padding: '1rem' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {alerts.map((alert) => (
              <div
                key={alert.id}
                style={{
                  padding: '1rem',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--border-color)',
                  backgroundColor: alert.status === 'dispatched' ? 'var(--bg-secondary)' : '#FFFFFF',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.5rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <Badge variant={alert.severity} showDot>
                    {alert.severity}
                  </Badge>
                  <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                    {alert.timestamp}
                  </span>
                </div>

                <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-main)', lineHeight: 1.35 }}>
                  {alert.title}
                </div>

                <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Channel: <strong>{alert.channel}</strong>
                </div>

                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    marginTop: '0.5rem',
                    paddingTop: '0.5rem',
                    borderTop: '1px solid var(--border-subtle)',
                  }}
                >
                  {alert.status === 'dispatched' ? (
                    <button
                      onClick={() => handleAcknowledge(alert.id)}
                      className="btn btn-secondary btn-sm"
                    >
                      <Check size={14} />
                      Acknowledge
                    </button>
                  ) : (
                    <span style={{ fontSize: '0.75rem', color: 'var(--severity-low)', fontWeight: 600 }}>
                      ✓ Acknowledged
                    </span>
                  )}

                  {alert.incidentId && (
                    <button
                      onClick={() => {
                        onClose();
                        onNavigate('incidents');
                      }}
                      className="btn btn-ghost btn-sm"
                      style={{ fontSize: '0.75rem', color: 'var(--color-primary)' }}
                    >
                      Investigate <ExternalLink size={12} />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Drawer Footer */}
        <div style={{ padding: '1rem 1.5rem', borderTop: '1px solid var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}>
          <button
            onClick={() => {
              onClose();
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

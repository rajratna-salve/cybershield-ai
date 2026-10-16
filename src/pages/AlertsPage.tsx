import React, { useState } from 'react';
import {
  Bell,
  Check,
  VolumeX,
  Radio,
  MessageSquare,
} from 'lucide-react';
import { MOCK_ALERTS } from '../data/mockData';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import type { AlertNotification } from '../types';

export const AlertsPage: React.FC = () => {
  const [alerts, setAlerts] = useState<AlertNotification[]>(MOCK_ALERTS);
  const [channelFilter, setChannelFilter] = useState('all');

  const handleStatusChange = (id: string, status: AlertNotification['status']) => {
    setAlerts((prev) =>
      prev.map((a) => (a.id === id ? { ...a, status } : a))
    );
  };

  const filteredAlerts = alerts.filter(
    (a) => channelFilter === 'all' || a.channel.includes(channelFilter)
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Alert dispatch simulation routing critical findings to external webhooks and on-call rotations." />

      {/* Overview Cards */}
      <div className="grid-3">
        <div className="card">
          <div className="card-title">
            <Radio size={16} color="var(--severity-critical)" />
            <span>PagerDuty Escalation</span>
          </div>
          <div style={{ fontSize: '1.4rem', fontWeight: 800, marginTop: '0.4rem' }}>
            Active (P1/P2)
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            Immediate phone/SMS wake-up policy for Critical severity events.
          </div>
        </div>

        <div className="card">
          <div className="card-title">
            <MessageSquare size={16} color="var(--color-primary)" />
            <span>Slack #soc-critical Webhook</span>
          </div>
          <div style={{ fontSize: '1.4rem', fontWeight: 800, marginTop: '0.4rem' }}>
            Connected
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            Streaming rich alert cards with interactive 1-click containment buttons.
          </div>
        </div>

        <div className="card">
          <div className="card-title">
            <Bell size={16} color="var(--severity-high)" />
            <span>Alert Rate Limiter</span>
          </div>
          <div style={{ fontSize: '1.4rem', fontWeight: 800, marginTop: '0.4rem' }}>
            Deduping Active
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            Suppresses duplicate alerts for identical source IPs within 5 minutes.
          </div>
        </div>
      </div>

      {/* Alerts Table */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <Bell size={18} color="var(--color-primary)" />
            <span>Dispatched Alert History</span>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <select
              className="select"
              style={{ width: '180px' }}
              value={channelFilter}
              onChange={(e) => setChannelFilter(e.target.value)}
            >
              <option value="all">All Channels</option>
              <option value="PagerDuty">PagerDuty</option>
              <option value="Slack">Slack</option>
              <option value="Email">Email</option>
            </select>
          </div>
        </div>

        <div className="table-container">
          <table className="table">
            <thead>
              <tr>
                <th>Alert ID & Time</th>
                <th>Alert Title</th>
                <th>Severity</th>
                <th>Dispatch Channel</th>
                <th>Triage Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredAlerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>{alert.id}</div>
                    <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                      {alert.timestamp}
                    </div>
                  </td>
                  <td style={{ fontWeight: 600, fontSize: '0.85rem' }}>
                    {alert.title}
                  </td>
                  <td>
                    <Badge variant={alert.severity} showDot>
                      {alert.severity}
                    </Badge>
                  </td>
                  <td style={{ fontSize: '0.8rem' }}>
                    <code>{alert.channel}</code>
                  </td>
                  <td>
                    <span
                      style={{
                        fontSize: '0.75rem',
                        fontWeight: 600,
                        color:
                          alert.status === 'dispatched'
                            ? 'var(--severity-critical)'
                            : alert.status === 'acknowledged'
                            ? 'var(--severity-low)'
                            : 'var(--text-muted)',
                      }}
                    >
                      {alert.status.toUpperCase()}
                    </span>
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: '0.4rem' }}>
                      {alert.status === 'dispatched' ? (
                        <button
                          onClick={() => handleStatusChange(alert.id, 'acknowledged')}
                          className="btn btn-secondary btn-sm"
                        >
                          <Check size={13} />
                          Acknowledge
                        </button>
                      ) : (
                        <span style={{ fontSize: '0.75rem', color: 'var(--severity-low)', fontWeight: 600 }}>
                          ✓ Acknowledged
                        </span>
                      )}

                      {alert.status !== 'muted' && (
                        <button
                          onClick={() => handleStatusChange(alert.id, 'muted')}
                          className="btn btn-ghost btn-sm"
                          title="Mute alert recurrence"
                        >
                          <VolumeX size={13} />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

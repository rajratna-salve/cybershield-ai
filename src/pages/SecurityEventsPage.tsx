import React, { useState } from 'react';
import {
  Activity,
  Search,
  Download,
  Eye,
  Pause,
  Play,
  RotateCcw,
} from 'lucide-react';
import { MOCK_SECURITY_EVENTS } from '../data/mockData';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import type { SecurityEvent } from '../types';

export const SecurityEventsPage: React.FC = () => {
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [isStreaming, setIsStreaming] = useState(true);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const filteredEvents = MOCK_SECURITY_EVENTS.filter((evt) => {
    const matchesSearch =
      evt.id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      evt.sourceIp.includes(searchTerm) ||
      evt.eventType.toLowerCase().includes(searchTerm.toLowerCase()) ||
      evt.destinationIp.includes(searchTerm);

    const matchesSeverity =
      severityFilter === 'all' || evt.severity === severityFilter;

    const matchesStatus =
      statusFilter === 'all' || evt.status === statusFilter;

    return matchesSearch && matchesSeverity && matchesStatus;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Streaming synthetic network syslog, auth.log, and Zeek/Suricata intrusion event packets." />

      {/* Control Header & Filters */}
      <div className="card" style={{ padding: '1rem 1.25rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '1rem' }}>
          {/* Search Input */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flex: 1, minWidth: '280px' }}>
            <div className="input-with-icon" style={{ width: '100%' }}>
              <span className="input-icon">
                <Search size={16} />
              </span>
              <input
                type="text"
                className="input"
                placeholder="Filter by Event ID, Source IP, Attack Type, or Asset..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>
          </div>

          {/* Select Filters & Actions */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            {/* Severity Select */}
            <select
              className="select"
              style={{ width: '130px' }}
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            {/* Status Select */}
            <select
              className="select"
              style={{ width: '130px' }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="all">All Actions</option>
              <option value="blocked">Blocked</option>
              <option value="flagged">Flagged</option>
              <option value="allowed">Allowed</option>
            </select>

            {/* Stream Pause/Resume Toggle */}
            <button
              onClick={() => setIsStreaming(!isStreaming)}
              className={`btn ${isStreaming ? 'btn-secondary' : 'btn-primary'} btn-sm`}
            >
              {isStreaming ? (
                <>
                  <Pause size={14} />
                  <span>Pause Feed</span>
                </>
              ) : (
                <>
                  <Play size={14} />
                  <span>Resume Stream</span>
                </>
              )}
            </button>

            {/* Reset Filter Button */}
            {(searchTerm || severityFilter !== 'all' || statusFilter !== 'all') && (
              <button
                onClick={() => {
                  setSearchTerm('');
                  setSeverityFilter('all');
                  setStatusFilter('all');
                }}
                className="btn btn-ghost btn-sm"
                title="Reset Filters"
              >
                <RotateCcw size={14} />
              </button>
            )}

            {/* Export Button */}
            <button
              onClick={() => alert('Simulated CSV Export: Filtered log records downloaded.')}
              className="btn btn-secondary btn-sm"
            >
              <Download size={14} />
              <span>Export CSV</span>
            </button>
          </div>
        </div>
      </div>

      {/* Events Table */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <Activity size={18} color="var(--color-primary)" />
            <span>Ingested Security Events ({filteredEvents.length} Matched)</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
            <span
              style={{
                width: '8px',
                height: '8px',
                borderRadius: '50%',
                backgroundColor: isStreaming ? '#16A34A' : '#D97706',
              }}
            />
            <span>{isStreaming ? 'Ingestion Pipeline Active' : 'Stream Paused by Analyst'}</span>
          </div>
        </div>

        <div className="table-container">
          <table className="table">
            <thead>
              <tr>
                <th>Event ID & Timestamp</th>
                <th>Source Address & Geolocation</th>
                <th>Destination Endpoint</th>
                <th>Classification</th>
                <th>Severity</th>
                <th>Action</th>
                <th>MITRE Technique</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {filteredEvents.map((evt) => (
                <tr key={evt.id}>
                  <td>
                    <div style={{ fontWeight: 600, color: 'var(--text-main)', fontSize: '0.8rem' }}>
                      {evt.id}
                    </div>
                    <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                      {evt.timestamp}
                    </div>
                  </td>
                  <td>
                    <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, fontSize: '0.8rem' }}>
                      {evt.sourceIp}
                    </div>
                    <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                      {evt.sourceLocation}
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
                  <td style={{ fontWeight: 500, fontSize: '0.825rem' }}>
                    {evt.eventType}
                  </td>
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
                  <td style={{ fontSize: '0.75rem' }}>
                    <code style={{ color: 'var(--text-secondary)' }}>{evt.mitreTactic}</code>
                  </td>
                  <td>
                    <button
                      onClick={() => setSelectedEvent(evt)}
                      className="btn btn-secondary btn-sm"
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

      {/* JSON Inspector Modal */}
      {selectedEvent && (
        <Modal
          isOpen={true}
          onClose={() => setSelectedEvent(null)}
          title={`Raw Event Payload: ${selectedEvent.id}`}
          subtitle={`${selectedEvent.eventType} · Normalized at ${selectedEvent.timestamp}`}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div className="grid-2">
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Source:</span>
                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                  {selectedEvent.sourceIp} ({selectedEvent.sourceLocation})
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Destination:</span>
                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                  {selectedEvent.destinationIp}:{selectedEvent.port}
                </div>
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.775rem', fontWeight: 600, marginBottom: '0.35rem' }}>
                Normalized JSON Attributes:
              </div>
              <pre
                style={{
                  padding: '1rem',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-color)',
                  fontSize: '0.75rem',
                  lineHeight: 1.45,
                  overflowX: 'auto',
                }}
              >
                {JSON.stringify(selectedEvent.rawPayload, null, 2)}
              </pre>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button onClick={() => setSelectedEvent(null)} className="btn btn-secondary">
                Close
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

import React, { useState } from 'react';
import {
  Clock,
  CheckCircle2,
  Lock,
  Search,
} from 'lucide-react';
import { MOCK_INCIDENTS } from '../data/mockData';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import type { Incident } from '../types';

export const IncidentsPage: React.FC = () => {
  const [incidents, setIncidents] = useState<Incident[]>(MOCK_INCIDENTS);
  const [statusFilter, setStatusFilter] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [actionSuccessMessage, setActionSuccessMessage] = useState<string | null>(null);

  const filteredIncidents = incidents.filter((inc) => {
    const matchesStatus = statusFilter === 'all' || inc.status === statusFilter;
    const matchesSearch =
      inc.id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      inc.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
      inc.affectedAsset.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesStatus && matchesSearch;
  });

  const handleUpdateStatus = (id: string, newStatus: Incident['status']) => {
    setIncidents((prev) =>
      prev.map((inc) => (inc.id === id ? { ...inc, status: newStatus } : inc))
    );
    if (selectedIncident && selectedIncident.id === id) {
      setSelectedIncident({ ...selectedIncident, status: newStatus });
    }
    setActionSuccessMessage(`Incident ${id} status updated to ${newStatus.toUpperCase()}`);
    setTimeout(() => setActionSuccessMessage(null), 3000);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Incident Response workflow simulation for SOC Tier 1/2 Analysts." />

      {/* Control Header */}
      <div className="card" style={{ padding: '1.25rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '1rem' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem' }}>Active Incident Response Queue</h3>
            <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Track threat containment lifecycle, assign investigation leads, and document forensic evidence.
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div className="input-with-icon" style={{ width: '240px' }}>
              <span className="input-icon">
                <Search size={15} />
              </span>
              <input
                type="text"
                className="input"
                placeholder="Search incident ID, asset..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>

            <select
              className="select"
              style={{ width: '150px' }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="all">All States</option>
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        </div>
      </div>

      {actionSuccessMessage && (
        <div
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: '#F0FDF4',
            border: '1px solid #DCFCE7',
            borderRadius: 'var(--radius-md)',
            color: '#16A34A',
            fontSize: '0.825rem',
            fontWeight: 600,
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <CheckCircle2 size={16} />
          {actionSuccessMessage}
        </div>
      )}

      {/* Incidents List */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
        {filteredIncidents.map((inc) => (
          <div
            key={inc.id}
            className="card"
            style={{
              padding: '1.25rem',
              cursor: 'pointer',
              transition: 'all var(--transition-fast)',
              borderLeft: `4px solid ${
                inc.severity === 'critical'
                  ? 'var(--severity-critical)'
                  : inc.severity === 'high'
                  ? 'var(--severity-high)'
                  : 'var(--severity-medium)'
              }`,
            }}
            onClick={() => setSelectedIncident(inc)}
          >
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem' }}>
              <div style={{ flex: 1, minWidth: '280px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.35rem' }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, fontSize: '0.825rem', color: 'var(--color-primary)' }}>
                    {inc.id}
                  </span>
                  <Badge variant={inc.severity} showDot>
                    {inc.severity}
                  </Badge>
                  <span
                    style={{
                      fontSize: '0.725rem',
                      fontWeight: 600,
                      padding: '0.15rem 0.5rem',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor:
                        inc.status === 'investigating'
                          ? '#EFF6FF'
                          : inc.status === 'contained'
                          ? '#F0FDF4'
                          : inc.status === 'new'
                          ? '#FFFBEB'
                          : 'var(--bg-secondary)',
                      color:
                        inc.status === 'investigating'
                          ? 'var(--color-primary)'
                          : inc.status === 'contained'
                          ? '#16A34A'
                          : inc.status === 'new'
                          ? '#D97706'
                          : 'var(--text-secondary)',
                      border: '1px solid rgba(0,0,0,0.06)',
                    }}
                  >
                    {inc.status.toUpperCase()}
                  </span>
                </div>

                <h4 style={{ margin: '0.25rem 0 0.35rem 0', fontSize: '1rem', fontWeight: 700 }}>
                  {inc.title}
                </h4>

                <p style={{ fontSize: '0.825rem', color: 'var(--text-secondary)', marginBottom: '0.65rem', lineHeight: 1.4 }}>
                  {inc.summary}
                </p>

                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '1.25rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  <span>
                    Affected Target: <strong>{inc.affectedAsset}</strong>
                  </span>
                  <span>
                    Correlated Events: <strong>{inc.eventsCount} logs</strong>
                  </span>
                  <span>
                    MITRE: <code>{inc.mitreTactic}</code>
                  </span>
                </div>
              </div>

              {/* Assignee & Timestamp */}
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.5rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <div
                    style={{
                      width: '26px',
                      height: '26px',
                      borderRadius: '50%',
                      backgroundColor: '#EFF6FF',
                      color: 'var(--color-primary)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontWeight: 700,
                      fontSize: '0.7rem',
                      border: '1px solid #BFDBFE',
                    }}
                  >
                    {inc.assignee.avatar}
                  </div>
                  <span style={{ fontSize: '0.8rem', fontWeight: 600 }}>{inc.assignee.name}</span>
                </div>

                <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)', display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
                  <Clock size={12} />
                  Opened {inc.createdAt}
                </div>

                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedIncident(inc);
                  }}
                  className="btn btn-secondary btn-sm"
                >
                  View Case Details →
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Incident Detail & Triage Modal */}
      {selectedIncident && (
        <Modal
          isOpen={true}
          onClose={() => setSelectedIncident(null)}
          title={`Incident Case File: ${selectedIncident.id}`}
          subtitle={`${selectedIncident.title}`}
          maxWidth="720px"
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            {/* Metadata Bar */}
            <div className="grid-3" style={{ padding: '0.85rem', backgroundColor: 'var(--bg-secondary)', borderRadius: 'var(--radius-md)' }}>
              <div>
                <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>Severity Level</span>
                <div>
                  <Badge variant={selectedIncident.severity} showDot>
                    {selectedIncident.severity}
                  </Badge>
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>Current Status</span>
                <div style={{ fontWeight: 700, fontSize: '0.85rem', color: 'var(--color-primary)' }}>
                  {selectedIncident.status.toUpperCase()}
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>Assigned Lead</span>
                <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>{selectedIncident.assignee.name}</div>
              </div>
            </div>

            {/* Incident Summary & Target */}
            <div>
              <h5 style={{ fontSize: '0.85rem', fontWeight: 700, marginBottom: '0.35rem' }}>
                Executive Case Summary:
              </h5>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-main)', lineHeight: 1.5 }}>
                {selectedIncident.summary}
              </p>
            </div>

            {/* MITRE and Asset Info */}
            <div className="grid-2">
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Affected Infrastructure:</span>
                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, fontSize: '0.85rem' }}>
                  {selectedIncident.affectedAsset}
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>MITRE ATT&CK Mapping:</span>
                <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>
                  {selectedIncident.mitreTactic}
                </div>
              </div>
            </div>

            {/* Containment & Response Actions */}
            <div>
              <h5 style={{ fontSize: '0.85rem', fontWeight: 700, marginBottom: '0.5rem' }}>
                Containment & State Transition Controls:
              </h5>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                <button
                  onClick={() => handleUpdateStatus(selectedIncident.id, 'investigating')}
                  className="btn btn-secondary btn-sm"
                  disabled={selectedIncident.status === 'investigating'}
                >
                  Mark Under Investigation
                </button>
                <button
                  onClick={() => handleUpdateStatus(selectedIncident.id, 'contained')}
                  className="btn btn-secondary btn-sm"
                  style={{ color: 'var(--severity-high)' }}
                  disabled={selectedIncident.status === 'contained'}
                >
                  <Lock size={13} />
                  Isolate Asset & Contain
                </button>
                <button
                  onClick={() => handleUpdateStatus(selectedIncident.id, 'resolved')}
                  className="btn btn-primary btn-sm"
                  disabled={selectedIncident.status === 'resolved'}
                >
                  <CheckCircle2 size={13} />
                  Mark Resolved
                </button>
                <button
                  onClick={() => handleUpdateStatus(selectedIncident.id, 'false-positive')}
                  className="btn btn-ghost btn-sm"
                  disabled={selectedIncident.status === 'false-positive'}
                >
                  Close as False Positive
                </button>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button onClick={() => setSelectedIncident(null)} className="btn btn-secondary">
                Close Case Window
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

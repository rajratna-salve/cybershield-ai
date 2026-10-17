import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Clock,
  CheckCircle2,
  Lock,
  Search,
  Info,
  MessageSquare,
  Send,
  AlertCircle,
  ShieldAlert,
  Loader2,
} from 'lucide-react';
import { api, mapIncident, mapIncidentNote, ApiClientError } from '../api/client';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { EmptyState } from '../components/common/EmptyState';
import { useAuth } from '../context/AuthContext';
import type { Incident } from '../types';

export const IncidentsPage: React.FC = () => {
  const { user, role, canTriageIncidents } = useAuth();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incidentStats, setIncidentStats] = useState<Record<string, number>>({});
  const [statusFilter, setStatusFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);

  const [actionSuccessMessage, setActionSuccessMessage] = useState<string | null>(null);
  const [actionErrorMessage, setActionErrorMessage] = useState<string | null>(null);
  const [isMutating, setIsMutating] = useState(false);

  // Forensic notes state
  const [noteContent, setNoteContent] = useState('');
  const [isSubmittingNote, setIsSubmittingNote] = useState(false);

  // Status transition reason
  const [pendingStatus, setPendingStatus] = useState<string | null>(null);
  const [transitionReason, setTransitionReason] = useState('');

  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);

  const fetchIncidents = useCallback(async (statVal: string, sevVal: string) => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setIsLoading(true);
    setError(null);

    try {
      // Fetch incidents list and summary stats in parallel
      const [incidentsRes, statsRes] = await Promise.all([
        api.getIncidents(
          {
            status: statVal !== 'all' ? statVal : undefined,
            severity: sevVal !== 'all' ? sevVal : undefined,
          },
          controller.signal
        ),
        api.getIncidentStats(controller.signal).catch(() => ({})),
      ]);

      setIncidents(incidentsRes.map(mapIncident));
      setIncidentStats(statsRes);
      setIsLoading(false);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setIsLoading(false);
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Could not connect to FastAPI incidents endpoint.';
      setError(msg);
    }
  }, []);

  useEffect(() => {
    fetchIncidents(statusFilter, severityFilter);
  }, [statusFilter, severityFilter, fetchIncidents]);

  // Load single incident with full notes history when selected
  const handleSelectIncident = async (inc: Incident) => {
    setSelectedIncident(inc);
    setActionErrorMessage(null);
    setPendingStatus(null);
    setTransitionReason('');
    try {
      const full = await api.getIncidentById(inc.id);
      setSelectedIncident(mapIncident(full));
    } catch {
      // Keep existing inc as fallback
    }
  };

  const handleExecuteStatusChange = async (targetStatus: string, reasonText?: string) => {
    if (!selectedIncident) return;
    setIsMutating(true);
    setActionErrorMessage(null);

    try {
      const updatedApi = await api.updateIncidentStatus(selectedIncident.id, {
        status: targetStatus,
        reason: reasonText?.trim() || undefined,
        operator: user?.fullName || user?.username || 'Analyst',
        role: user?.role || 'SOC Operator',
      });
      const updated = mapIncident(updatedApi);

      setIncidents((prev) =>
        prev.map((item) => (item.id === updated.id ? updated : item))
      );
      setSelectedIncident(updated);

      // Refresh live server counts
      api.getIncidentStats().then(setIncidentStats).catch(() => {});

      setPendingStatus(null);
      setTransitionReason('');
      setActionSuccessMessage(
        `Incident ${updated.id} transitioned to ${targetStatus.toUpperCase().replace('-', '_')} in SQLite & recorded in Audit Log.`
      );
      setTimeout(() => setActionSuccessMessage(null), 6000);
    } catch (err: unknown) {
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Failed to update incident status in backend.';
      setActionErrorMessage(msg);
    } finally {
      setIsMutating(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident || !noteContent.trim() || isSubmittingNote) return;

    setIsSubmittingNote(true);
    setActionErrorMessage(null);

    try {
      const newNoteApi = await api.addIncidentNote(selectedIncident.id, {
        content: noteContent.trim(),
        author_name: user?.fullName || user?.username || 'Analyst',
        author_role: user?.role || 'SOC Operator',
      });
      const newNote = mapIncidentNote(newNoteApi);

      const updatedNotes = [newNote, ...(selectedIncident.notes || [])];
      const updatedIncident: Incident = {
        ...selectedIncident,
        updatedAt: new Date().toISOString().replace('T', ' ').substring(0, 19),
        notes: updatedNotes,
      };

      setSelectedIncident(updatedIncident);
      setIncidents((prev) =>
        prev.map((item) => (item.id === updatedIncident.id ? updatedIncident : item))
      );

      setNoteContent('');
      setActionSuccessMessage(
        'Forensic investigation note persisted to SQLite and hashed in audit trail.'
      );
      setTimeout(() => setActionSuccessMessage(null), 5000);
    } catch (err: unknown) {
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Failed to save investigation note.';
      setActionErrorMessage(msg);
    } finally {
      setIsSubmittingNote(false);
    }
  };

  const filteredIncidents = incidents.filter((inc) => {
    const term = searchTerm.toLowerCase();
    const matchesSearch =
      inc.id.toLowerCase().includes(term) ||
      inc.title.toLowerCase().includes(term) ||
      inc.affectedAsset.toLowerCase().includes(term) ||
      inc.summary.toLowerCase().includes(term);
    return matchesSearch;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice
        isLiveApi={!error && !isLoading}
        endpointInfo="GET /api/incidents · PATCH /api/incidents/{id}/status · POST /api/incidents/{id}/notes"
        customMessage="Database-backed incident response queue. Status changes and forensic notes are persisted in SQLite with cryptographic SHA-256 audit logging."
      />

      {/* Control Header & Server Stats */}
      <div className="card" style={{ padding: '1.25rem' }}>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
          }}
        >
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem' }}>Active Incident Response Queue</h3>
            <p
              style={{
                margin: '0.2rem 0 0 0',
                fontSize: '0.8rem',
                color: 'var(--text-secondary)',
              }}
            >
              Track threat containment lifecycle, assign leads, and document forensic evidence ({incidents.length} Records in Database).
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            {/* Search Input */}
            <div className="input-with-icon" style={{ width: '220px' }}>
              <span className="input-icon">
                <Search size={15} />
              </span>
              <input
                type="text"
                className="input"
                placeholder="Search ID, title, asset..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>

            {/* Severity Filter */}
            <select
              className="select"
              style={{ width: '130px' }}
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter incidents by severity"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            {/* Status Filter */}
            <select
              className="select"
              style={{ width: '150px' }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter incidents by status"
            >
              <option value="all">All States</option>
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>
        </div>

        {/* Server Status Metric Pills */}
        {Object.keys(incidentStats).length > 0 && (
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.75rem',
              marginTop: '1rem',
              paddingTop: '0.85rem',
              borderTop: '1px solid var(--border-color)',
              fontSize: '0.775rem',
            }}
          >
            <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
              Live Server Counts:
            </span>
            {Object.entries(incidentStats).map(([st, cnt]) => (
              <span
                key={st}
                style={{
                  padding: '0.15rem 0.5rem',
                  borderRadius: 'var(--radius-sm)',
                  backgroundColor: 'var(--bg-secondary)',
                  border: '1px solid var(--border-color)',
                  color: 'var(--text-main)',
                  fontWeight: 600,
                }}
              >
                {st.toUpperCase().replace('-', '_')}: {cnt}
              </span>
            ))}
          </div>
        )}
      </div>

      {actionSuccessMessage && (
        <div
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: '#EFF6FF',
            border: '1px solid #BFDBFE',
            borderRadius: 'var(--radius-md)',
            color: '#1E40AF',
            fontSize: '0.825rem',
            fontWeight: 500,
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <Info size={16} />
          {actionSuccessMessage}
        </div>
      )}

      {/* Loading State */}
      {isLoading && <LoadingSpinner message="Fetching incidents from /api/incidents..." />}

      {/* Error State */}
      {!isLoading && error && (
        <ErrorMessage
          title="Unable to Load Incident Queue"
          message={error}
          onRetry={() => fetchIncidents(statusFilter, severityFilter)}
        />
      )}

      {/* Empty State */}
      {!isLoading && !error && filteredIncidents.length === 0 && (
        <EmptyState
          title="No Incidents Found"
          description="The incidents queue returned 0 matches for the active filter."
          onReset={() => {
            setSearchTerm('');
            setStatusFilter('all');
            setSeverityFilter('all');
          }}
        />
      )}

      {/* Incidents List */}
      {!isLoading && !error && filteredIncidents.length > 0 && (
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
              onClick={() => handleSelectIncident(inc)}
            >
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'flex-start',
                  justifyContent: 'space-between',
                  gap: '1rem',
                }}
              >
                <div style={{ flex: 1, minWidth: '280px' }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      marginBottom: '0.35rem',
                      flexWrap: 'wrap',
                    }}
                  >
                    <span
                      style={{
                        fontFamily: 'var(--font-mono)',
                        fontWeight: 700,
                        fontSize: '0.825rem',
                        color: 'var(--color-primary)',
                      }}
                    >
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
                        border: '1px solid var(--border-color)',
                      }}
                    >
                      {inc.status.toUpperCase().replace('-', '_')}
                    </span>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                      Asset: <strong>{inc.affectedAsset}</strong>
                    </span>
                  </div>

                  <h4
                    style={{
                      margin: '0.35rem 0 0.45rem 0',
                      fontSize: '1rem',
                      fontWeight: 700,
                      color: 'var(--text-main)',
                    }}
                  >
                    {inc.title}
                  </h4>

                  <p
                    style={{
                      fontSize: '0.825rem',
                      color: 'var(--text-secondary)',
                      lineHeight: 1.45,
                      marginBottom: '0.75rem',
                    }}
                  >
                    {inc.summary}
                  </p>

                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      gap: '1.25rem',
                      fontSize: '0.75rem',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    <span>
                      Correlated Events: <strong>{inc.eventsCount}</strong>
                    </span>
                    <span>
                      MITRE: <code>{inc.mitreTactic}</code>
                    </span>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
                      <Clock size={12} />
                      Created: {inc.createdAt}
                    </span>
                    {inc.notes && inc.notes.length > 0 && (
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem', color: 'var(--color-primary)' }}>
                        <MessageSquare size={12} />
                        <strong>{inc.notes.length}</strong> {inc.notes.length === 1 ? 'Note' : 'Notes'}
                      </span>
                    )}
                  </div>
                </div>

                {/* Assignee / Response Lead Info */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.65rem',
                    backgroundColor: 'var(--bg-secondary)',
                    padding: '0.5rem 0.75rem',
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <div
                    style={{
                      width: '28px',
                      height: '28px',
                      borderRadius: '50%',
                      backgroundColor: '#EFF6FF',
                      color: 'var(--color-primary)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontWeight: 700,
                      fontSize: '0.725rem',
                      border: '1px solid #BFDBFE',
                    }}
                  >
                    {inc.assignee.avatar}
                  </div>
                  <div>
                    <div
                      style={{
                        fontSize: '0.775rem',
                        fontWeight: 600,
                        color: 'var(--text-main)',
                      }}
                    >
                      {inc.assignee.name}
                    </div>
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-secondary)' }}>
                      {inc.assignee.role}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Incident Forensic Modal */}
      {selectedIncident && (
        <Modal
          isOpen={true}
          onClose={() => {
            setSelectedIncident(null);
            setPendingStatus(null);
            setActionErrorMessage(null);
          }}
          title={`Forensic Case File: ${selectedIncident.id}`}
          subtitle={`${selectedIncident.title} · Asset: ${selectedIncident.affectedAsset}`}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            {actionErrorMessage && (
              <div
                style={{
                  padding: '0.75rem 1rem',
                  backgroundColor: '#FEF2F2',
                  border: '1px solid #FECACA',
                  borderRadius: 'var(--radius-md)',
                  color: '#991B1B',
                  fontSize: '0.825rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                }}
              >
                <AlertCircle size={16} />
                {actionErrorMessage}
              </div>
            )}

            <div className="grid-2">
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Current Status:
                </span>
                <div style={{ marginTop: '0.25rem' }}>
                  <Badge variant={selectedIncident.severity} showDot>
                    {selectedIncident.status.toUpperCase().replace('-', '_')}
                  </Badge>
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Assigned Lead:
                </span>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', marginTop: '0.25rem' }}>
                  {selectedIncident.assignee.name} ({selectedIncident.assignee.role})
                </div>
              </div>
            </div>

            <div>
              <div
                style={{
                  fontSize: '0.8rem',
                  fontWeight: 600,
                  marginBottom: '0.35rem',
                  color: 'var(--text-main)',
                }}
              >
                Executive Incident Summary & Forensic Findings:
              </div>
              <p
                style={{
                  fontSize: '0.825rem',
                  color: 'var(--text-secondary)',
                  lineHeight: 1.5,
                  padding: '0.85rem',
                  backgroundColor: 'var(--bg-secondary)',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--border-color)',
                  margin: 0,
                }}
              >
                {selectedIncident.summary}
              </p>
            </div>

            {/* Status Transition Controls */}
            <div
              style={{
                border: '1px solid var(--border-color)',
                borderRadius: 'var(--radius-md)',
                padding: '1rem',
                backgroundColor: 'var(--bg-surface)',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.4rem',
                  fontSize: '0.75rem',
                  fontWeight: 600,
                  color: 'var(--color-primary)',
                  marginBottom: '0.35rem',
                }}
              >
                <ShieldAlert size={14} />
                <span>Incident Triage & Status Transitions</span>
              </div>
              <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', margin: '0 0 0.75rem 0' }}>
                Status updates are committed directly to SQLite via <code>PATCH /api/incidents/{selectedIncident.id}/status</code> and logged in the immutable audit trail.
                (Note: Containment status records operational triage decisions; physical network firewall blocking is simulated).
              </p>

              {!canTriageIncidents ? (
                <div
                  style={{
                    padding: '0.75rem 1rem',
                    backgroundColor: '#F8FAFC',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-color)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.65rem',
                    fontSize: '0.8rem',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <Lock size={15} color="var(--color-primary)" />
                  <span>
                    <strong>Read-Only Mode:</strong> Your account tier is <strong>{role.toUpperCase()}</strong>. Transitioning incident lifecycle statuses is restricted to Security Analysts and SOC Administrators.
                  </span>
                </div>
              ) : (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginBottom: pendingStatus ? '0.75rem' : '0' }}>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingStatus('investigating');
                      setTransitionReason('');
                    }}
                    className={`btn btn-sm ${
                      pendingStatus === 'investigating' ? 'btn-primary' : 'btn-secondary'
                    }`}
                    disabled={selectedIncident.status === 'investigating' || isMutating}
                  >
                    Mark Under Investigation
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingStatus('contained');
                      setTransitionReason('');
                    }}
                    className={`btn btn-sm ${
                      pendingStatus === 'contained' ? 'btn-primary' : 'btn-secondary'
                    }`}
                    style={{ color: pendingStatus === 'contained' ? '#fff' : 'var(--severity-high)' }}
                    disabled={selectedIncident.status === 'contained' || isMutating}
                  >
                    <Lock size={13} />
                    Record Containment
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingStatus('resolved');
                      setTransitionReason('');
                    }}
                    className={`btn btn-sm ${
                      pendingStatus === 'resolved' ? 'btn-primary' : 'btn-secondary'
                    }`}
                    style={{ color: pendingStatus === 'resolved' ? '#fff' : '#16A34A' }}
                    disabled={selectedIncident.status === 'resolved' || isMutating}
                  >
                    <CheckCircle2 size={13} />
                    Mark Resolved
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingStatus('false_positive');
                      setTransitionReason('');
                    }}
                    className={`btn btn-sm ${
                      pendingStatus === 'false_positive' ? 'btn-primary' : 'btn-ghost'
                    }`}
                    disabled={
                      selectedIncident.status === 'false_positive' ||
                      selectedIncident.status === 'false-positive' ||
                      isMutating
                    }
                  >
                    Close as False Positive
                  </button>
                </div>
              )}


              {/* Transition Reason Prompt when status is selected */}
              {pendingStatus && (
                <div
                  style={{
                    marginTop: '0.75rem',
                    padding: '0.75rem',
                    backgroundColor: 'var(--bg-secondary)',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <label
                    style={{
                      display: 'block',
                      fontSize: '0.75rem',
                      fontWeight: 600,
                      marginBottom: '0.35rem',
                      color: 'var(--text-main)',
                    }}
                  >
                    Reason for transitioning to {pendingStatus.toUpperCase().replace('-', '_')} (Optional):
                  </label>
                  <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                    <input
                      type="text"
                      className="input"
                      placeholder="e.g. Memory dump acquired, threat neutralized..."
                      value={transitionReason}
                      onChange={(e) => setTransitionReason(e.target.value)}
                      style={{ flex: 1, minWidth: '220px', fontSize: '0.8rem' }}
                      disabled={isMutating}
                    />
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => handleExecuteStatusChange(pendingStatus, transitionReason)}
                      disabled={isMutating}
                    >
                      {isMutating ? (
                        <>
                          <Loader2 size={13} className="spin" />
                          Updating...
                        </>
                      ) : (
                        'Confirm Transition'
                      )}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setPendingStatus(null)}
                      disabled={isMutating}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Forensic Investigation Notes & History Timeline */}
            <div
              style={{
                border: '1px solid var(--border-color)',
                borderRadius: 'var(--radius-md)',
                padding: '1rem',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: '0.75rem',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    fontSize: '0.825rem',
                    fontWeight: 600,
                    color: 'var(--text-main)',
                  }}
                >
                  <MessageSquare size={15} />
                  <span>Investigation Notes & Activity Timeline</span>
                  <span
                    style={{
                      fontSize: '0.7rem',
                      fontWeight: 700,
                      padding: '0.1rem 0.4rem',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'var(--bg-secondary)',
                      color: 'var(--color-primary)',
                      border: '1px solid var(--border-color)',
                    }}
                  >
                    {selectedIncident.notes?.length || 0}
                  </span>
                </div>
                <span style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
                  Active Operator: <strong>{user?.fullName || user?.username || 'Rajratna'}</strong> ({user?.role || role})
                </span>
              </div>


              {/* Add Note Input Form or Read-Only Notice */}
              {!canTriageIncidents ? (
                <div
                  style={{
                    padding: '0.75rem 1rem',
                    marginBottom: '1rem',
                    backgroundColor: '#F8FAFC',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-color)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.65rem',
                    fontSize: '0.8rem',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <Lock size={15} color="var(--color-primary)" />
                  <span>
                    <strong>Read-Only Mode:</strong> Adding forensic investigation notes requires Security Analyst or Administrator permissions.
                  </span>
                </div>
              ) : (
                <form onSubmit={handleAddNote} style={{ marginBottom: '1rem' }}>
                  <div style={{ position: 'relative' }}>
                    <textarea
                      className="input"
                      rows={2}
                      placeholder="Document evidence, containment steps, IOC hashes, or forensic notes..."
                      value={noteContent}
                      onChange={(e) => setNoteContent(e.target.value)}
                      style={{
                        width: '100%',
                        padding: '0.5rem 0.75rem',
                        fontSize: '0.8rem',
                        fontFamily: 'inherit',
                        resize: 'vertical',
                      }}
                      disabled={isSubmittingNote}
                    />
                  </div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'flex-end',
                      marginTop: '0.4rem',
                    }}
                  >
                    <button
                      type="submit"
                      className="btn btn-primary btn-sm"
                      disabled={isSubmittingNote || !noteContent.trim()}
                    >
                      {isSubmittingNote ? (
                        <>
                          <Loader2 size={13} className="spin" />
                          Saving Note...
                        </>
                      ) : (
                        <>
                          <Send size={13} />
                          Add Forensic Note
                        </>
                      )}
                    </button>
                  </div>
                </form>
              )}


              {/* Notes List */}
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.65rem',
                  maxHeight: '260px',
                  overflowY: 'auto',
                }}
              >
                {!selectedIncident.notes || selectedIncident.notes.length === 0 ? (
                  <div
                    style={{
                      padding: '1rem',
                      textAlign: 'center',
                      fontSize: '0.775rem',
                      color: 'var(--text-secondary)',
                      backgroundColor: 'var(--bg-secondary)',
                      borderRadius: 'var(--radius-sm)',
                    }}
                  >
                    No notes recorded yet. Add the first forensic finding above.
                  </div>
                ) : (
                  selectedIncident.notes.map((note) => (
                    <div
                      key={note.id}
                      style={{
                        padding: '0.65rem 0.85rem',
                        borderRadius: 'var(--radius-sm)',
                        backgroundColor:
                          note.noteType === 'status_change'
                            ? '#F8FAFC'
                            : 'var(--bg-secondary)',
                        border: '1px solid var(--border-color)',
                        fontSize: '0.775rem',
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '0.5rem',
                          marginBottom: '0.25rem',
                          flexWrap: 'wrap',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                          <span
                            style={{
                              fontWeight: 700,
                              color: 'var(--text-main)',
                            }}
                          >
                            {note.authorName}
                          </span>
                          <span
                            style={{
                              fontSize: '0.675rem',
                              color: 'var(--text-secondary)',
                            }}
                          >
                            ({note.authorRole})
                          </span>
                          <span
                            style={{
                              fontSize: '0.65rem',
                              fontWeight: 600,
                              padding: '0.1rem 0.35rem',
                              borderRadius: 'var(--radius-sm)',
                              backgroundColor:
                                note.noteType === 'status_change'
                                  ? '#EFF6FF'
                                  : '#F3F4F6',
                              color:
                                note.noteType === 'status_change'
                                  ? 'var(--color-primary)'
                                  : 'var(--text-main)',
                              border: '1px solid var(--border-color)',
                            }}
                          >
                            {note.noteType === 'status_change' ? 'Status Transition' : 'Forensic Note'}
                          </span>
                        </div>
                        <span
                          style={{
                            fontSize: '0.675rem',
                            color: 'var(--text-secondary)',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.2rem',
                          }}
                        >
                          <Clock size={11} />
                          {note.createdAt}
                        </span>
                      </div>
                      <div
                        style={{
                          color: 'var(--text-main)',
                          lineHeight: 1.45,
                          whiteSpace: 'pre-wrap',
                        }}
                      >
                        {note.content}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button
                onClick={() => {
                  setSelectedIncident(null);
                  setPendingStatus(null);
                  setActionErrorMessage(null);
                }}
                className="btn btn-secondary"
              >
                Close Case Window
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

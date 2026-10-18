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
  ArrowUpDown,
  RotateCcw,
  SlidersHorizontal,
  Sparkles,
  Bot,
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
import type { AIIncidentAnalysisResponse } from '../types/api';

interface IncidentsPageProps {
  initialStatusFilter?: string;
  initialSelectedIncidentId?: string;
  onClearNavParams?: () => void;
}

export const IncidentsPage: React.FC<IncidentsPageProps> = ({
  initialStatusFilter,
  initialSelectedIncidentId,
  onClearNavParams,
}) => {
  const { user, role, canTriageIncidents } = useAuth();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incidentStats, setIncidentStats] = useState<Record<string, number>>({});
  const [statusFilter, setStatusFilter] = useState(initialStatusFilter || 'all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [sortBy, setSortBy] = useState<'created_at' | 'updated_at' | 'events_count' | 'severity'>('created_at');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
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

  // AI Security Analysis state
  const [aiAnalysis, setAiAnalysis] = useState<AIIncidentAnalysisResponse | null>(null);
  const [isLoadingAiAnalysis, setIsLoadingAiAnalysis] = useState(false);
  const [aiAnalysisError, setAiAnalysisError] = useState<string | null>(null);

  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);

  // Load single incident with full notes history when selected
  const handleSelectIncident = useCallback(async (inc: Incident) => {
    setSelectedIncident(inc);
    setActionErrorMessage(null);
    setPendingStatus(null);
    setTransitionReason('');
    setAiAnalysis(null);
    setAiAnalysisError(null);
    try {
      const full = await api.getIncidentById(inc.id);
      setSelectedIncident(mapIncident(full));
    } catch {
      // Keep existing inc as fallback
    }
  }, []);

  const handleRunAiAnalysis = async () => {
    if (!selectedIncident) return;
    setIsLoadingAiAnalysis(true);
    setAiAnalysisError(null);
    try {
      const res = await api.analyzeIncident(selectedIncident.id);
      setAiAnalysis(res);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to generate AI analysis.';
      setAiAnalysisError(msg);
    } finally {
      setIsLoadingAiAnalysis(false);
    }
  };

  const fetchIncidents = useCallback(
    async (
      statVal: string,
      sevVal: string,
      sortField: 'created_at' | 'updated_at' | 'events_count' | 'severity',
      sortDir: 'desc' | 'asc'
    ) => {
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
              sortBy: sortField,
              sortOrder: sortDir,
            },
            controller.signal
          ),
          api.getIncidentStats(controller.signal).catch(() => ({})),
        ]);

        const mapped = incidentsRes.map(mapIncident);
        setIncidents(mapped);
        setIncidentStats(statsRes);
        setIsLoading(false);

        // Auto-select incident if initialSelectedIncidentId is provided
        if (initialSelectedIncidentId) {
          const match = mapped.find((i) => i.id === initialSelectedIncidentId);
          if (match) {
            handleSelectIncident(match);
          } else {
            api
              .getIncidentById(initialSelectedIncidentId)
              .then((res) => setSelectedIncident(mapIncident(res)))
              .catch(() => {});
          }
        }
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setIsLoading(false);
        const msg =
          err instanceof ApiClientError
            ? err.message
            : 'Could not connect to FastAPI incidents endpoint.';
        setError(msg);
      }
    },
    [initialSelectedIncidentId, handleSelectIncident]
  );

  useEffect(() => {
    if (initialStatusFilter) {
      setStatusFilter(initialStatusFilter);
    }
  }, [initialStatusFilter]);

  useEffect(() => {
    fetchIncidents(statusFilter, severityFilter, sortBy, sortOrder);
  }, [statusFilter, severityFilter, sortBy, sortOrder, fetchIncidents]);

  const handleExecuteStatusChange = async (targetStatus: string, reasonText?: string) => {
    if (!selectedIncident) return;
    if (!canTriageIncidents) {
      setActionErrorMessage('Permission denied: Viewer accounts have read-only access and cannot alter incident status.');
      return;
    }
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
    if (!canTriageIncidents) {
      setActionErrorMessage('Permission denied: Viewer accounts have read-only access and cannot add forensic notes.');
      return;
    }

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

  const hasActiveFilters =
    statusFilter !== 'all' ||
    severityFilter !== 'all' ||
    searchTerm.trim() !== '' ||
    sortBy !== 'created_at' ||
    sortOrder !== 'desc';

  const handleResetFilters = () => {
    setStatusFilter('all');
    setSeverityFilter('all');
    setSearchTerm('');
    setSortBy('created_at');
    setSortOrder('desc');
    if (onClearNavParams) {
      onClearNavParams();
    }
  };

  const handleSortChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const [field, order] = e.target.value.split(':') as [
      'created_at' | 'updated_at' | 'events_count' | 'severity',
      'desc' | 'asc',
    ];
    setSortBy(field);
    setSortOrder(order);
  };

  const statusTabs = [
    { id: 'all', label: 'All Incidents', count: Object.values(incidentStats).reduce((a, b) => a + b, 0) || incidents.length },
    { id: 'new', label: 'New', count: incidentStats['new'] || 0 },
    { id: 'investigating', label: 'Investigating', count: incidentStats['investigating'] || 0 },
    { id: 'contained', label: 'Contained', count: incidentStats['contained'] || 0 },
    { id: 'resolved', label: 'Resolved', count: incidentStats['resolved'] || 0 },
    { id: 'false_positive', label: 'False Positive', count: incidentStats['false_positive'] || 0 },
  ];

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
              Track threat containment lifecycle, assign leads, and document forensic evidence ({incidents.length} Records displayed).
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
                aria-label="Search incidents"
              />
            </div>

            {/* Severity Filter */}
            <select
              className="select"
              style={{ width: '135px' }}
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

            {/* Status Dropdown Filter */}
            <select
              className="select"
              style={{ width: '145px' }}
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

            {/* Sort Dropdown */}
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <ArrowUpDown size={14} style={{ color: 'var(--text-secondary)' }} />
              <select
                className="select"
                style={{ width: '185px' }}
                value={`${sortBy}:${sortOrder}`}
                onChange={handleSortChange}
                aria-label="Sort incidents by field and direction"
              >
                <option value="created_at:desc">Newest Created</option>
                <option value="created_at:asc">Oldest Created</option>
                <option value="updated_at:desc">Recently Updated</option>
                <option value="events_count:desc">Most Telemetry Events</option>
                <option value="events_count:asc">Least Telemetry Events</option>
                <option value="severity:desc">Severity (Critical First)</option>
                <option value="severity:asc">Severity (Low First)</option>
              </select>
            </div>

            {/* Reset Filters Shortcut */}
            {hasActiveFilters && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleResetFilters}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.45rem 0.75rem' }}
                title="Reset all search, status, severity, and sorting filters"
              >
                <RotateCcw size={13} />
                <span>Reset Filters</span>
              </button>
            )}
          </div>
        </div>

        {/* Status Filter Tab Pills */}
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: '0.5rem',
            marginTop: '1rem',
            paddingTop: '0.85rem',
            borderTop: '1px solid var(--border-color)',
            alignItems: 'center',
          }}
        >
          <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)', marginRight: '0.25rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
            <SlidersHorizontal size={13} />
            Lifecycle Stage:
          </span>
          {statusTabs.map((tab) => {
            const isActive = statusFilter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStatusFilter(tab.id)}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.4rem',
                  padding: '0.3rem 0.65rem',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.75rem',
                  fontWeight: isActive ? 700 : 500,
                  backgroundColor: isActive ? 'var(--color-primary)' : 'var(--bg-secondary)',
                  color: isActive ? '#ffffff' : 'var(--text-main)',
                  border: isActive ? '1px solid var(--color-primary)' : '1px solid var(--border-color)',
                  cursor: 'pointer',
                  transition: 'all var(--transition-fast)',
                }}
              >
                <span>{tab.label}</span>
                <span
                  style={{
                    fontSize: '0.675rem',
                    padding: '0.1rem 0.35rem',
                    borderRadius: '10px',
                    backgroundColor: isActive ? 'rgba(255, 255, 255, 0.25)' : 'var(--bg-surface)',
                    color: isActive ? '#ffffff' : 'var(--text-secondary)',
                    fontWeight: 700,
                  }}
                >
                  {tab.count}
                </span>
              </button>
            );
          })}
        </div>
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
          onRetry={() => fetchIncidents(statusFilter, severityFilter, sortBy, sortOrder)}
        />
      )}

      {/* Empty State */}
      {!isLoading && !error && filteredIncidents.length === 0 && (
        <EmptyState
          title="No Incidents Found"
          description="The incidents queue returned 0 matches for the active filter parameters."
          onReset={handleResetFilters}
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

            {/* AI Security Analysis Section */}
            <div
              style={{
                backgroundColor: '#F8FAFC',
                border: '1px solid #E2E8F0',
                borderRadius: 'var(--radius-md)',
                padding: '0.85rem 1rem',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  flexWrap: 'wrap',
                  gap: '0.5rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <div
                    style={{
                      width: '28px',
                      height: '28px',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: '#EFF6FF',
                      color: 'var(--color-primary)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      border: '1px solid #BFDBFE',
                    }}
                  >
                    <Sparkles size={16} />
                  </div>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '0.85rem', color: 'var(--text-main)' }}>
                      AI Security Analysis Engine
                    </div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                      Deterministic rule-based correlation from SQLite database records
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={handleRunAiAnalysis}
                  disabled={isLoadingAiAnalysis}
                  style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}
                >
                  {isLoadingAiAnalysis ? (
                    <>
                      <Loader2 size={14} className="spin" />
                      <span>Analyzing...</span>
                    </>
                  ) : (
                    <>
                      <Bot size={14} />
                      <span>{aiAnalysis ? 'Re-run Analysis' : '🤖 AI Analysis'}</span>
                    </>
                  )}
                </button>
              </div>

              {aiAnalysisError && (
                <div
                  style={{
                    marginTop: '0.75rem',
                    padding: '0.5rem 0.75rem',
                    backgroundColor: '#FEF2F2',
                    border: '1px solid #FECACA',
                    borderRadius: 'var(--radius-sm)',
                    color: '#991B1B',
                    fontSize: '0.75rem',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                  }}
                >
                  <AlertCircle size={14} />
                  <span>{aiAnalysisError}</span>
                </div>
              )}

              {aiAnalysis && (
                <div
                  style={{
                    marginTop: '0.85rem',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.75rem',
                    fontSize: '0.8rem',
                  }}
                >
                  {/* Executive Summary */}
                  <div
                    style={{
                      padding: '0.75rem',
                      backgroundColor: '#FFFFFF',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-color)',
                      lineHeight: 1.5,
                      color: 'var(--text-secondary)',
                    }}
                  >
                    <div style={{ fontWeight: 600, color: 'var(--text-main)', marginBottom: '0.25rem' }}>
                      Executive Summary:
                    </div>
                    {aiAnalysis.executive_summary}
                  </div>

                  {/* Risk Assessment & Metrics */}
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(110px, 1fr))',
                      gap: '0.5rem',
                      padding: '0.5rem',
                      backgroundColor: '#FFFFFF',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-color)',
                    }}
                  >
                    <div>
                      <span style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>Risk Level</span>
                      <div style={{ fontWeight: 700, fontSize: '0.8rem', color: aiAnalysis.risk_assessment.risk_level === 'Critical' ? '#DC2626' : '#D97706' }}>
                        {aiAnalysis.risk_assessment.risk_level}
                      </div>
                    </div>
                    <div>
                      <span style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>Priority</span>
                      <div style={{ fontWeight: 600, fontSize: '0.75rem' }}>
                        {aiAnalysis.risk_assessment.priority}
                      </div>
                    </div>
                    <div>
                      <span style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>Correlated Events</span>
                      <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>
                        {aiAnalysis.risk_assessment.correlated_events}
                      </div>
                    </div>
                    <div>
                      <span style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>Asset</span>
                      <div style={{ fontWeight: 600, fontSize: '0.75rem' }}>
                        {aiAnalysis.affected_assets.join(', ') || 'N/A'}
                      </div>
                    </div>
                  </div>

                  {/* MITRE ATT&CK Mapping */}
                  {aiAnalysis.mitre_mapping.length > 0 && (
                    <div
                      style={{
                        padding: '0.65rem',
                        backgroundColor: '#FFFFFF',
                        borderRadius: 'var(--radius-sm)',
                        border: '1px solid var(--border-color)',
                      }}
                    >
                      <div style={{ fontWeight: 600, fontSize: '0.75rem', color: 'var(--text-main)', marginBottom: '0.35rem' }}>
                        MITRE ATT&CK Correlation:
                      </div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                        {aiAnalysis.mitre_mapping.map((m, idx) => (
                          <span
                            key={idx}
                            style={{
                              padding: '0.15rem 0.45rem',
                              borderRadius: 'var(--radius-sm)',
                              backgroundColor: '#EFF6FF',
                              color: 'var(--color-primary)',
                              fontSize: '0.725rem',
                              fontWeight: 600,
                              border: '1px solid #BFDBFE',
                            }}
                          >
                            📌 {m.technique_id} — {m.technique_name} ({m.source})
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Recommended Actions */}
                  {aiAnalysis.recommended_actions.length > 0 && (
                    <div
                      style={{
                        padding: '0.65rem',
                        backgroundColor: '#FFFFFF',
                        borderRadius: 'var(--radius-sm)',
                        border: '1px solid var(--border-color)',
                      }}
                    >
                      <div style={{ fontWeight: 600, fontSize: '0.75rem', color: 'var(--text-main)', marginBottom: '0.25rem' }}>
                        Recommended Actions:
                      </div>
                      <ul style={{ margin: 0, paddingLeft: '1.25rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                        {aiAnalysis.recommended_actions.map((act, idx) => (
                          <li key={idx} style={{ marginBottom: '0.2rem' }}>
                            {act}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Evidence summary footer */}
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', display: 'flex', justifyContent: 'space-between' }}>
                    <span>Evidence: {aiAnalysis.evidence_citations.related_events_count} events · {aiAnalysis.evidence_citations.related_indicators_count} threat indicators</span>
                    <span>Advisory only</span>
                  </div>
                </div>
              )}
            </div>

            {/* Visual Lifecycle Stepper */}
            <div
              style={{
                backgroundColor: 'var(--bg-secondary)',
                borderRadius: 'var(--radius-md)',
                padding: '0.85rem 1rem',
                border: '1px solid var(--border-color)',
              }}
            >
              <div
                style={{
                  fontSize: '0.7rem',
                  fontWeight: 700,
                  textTransform: 'uppercase',
                  letterSpacing: '0.05em',
                  color: 'var(--text-secondary)',
                  marginBottom: '0.65rem',
                }}
              >
                Incident Lifecycle Pipeline Status
              </div>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
                  gap: '0.5rem',
                }}
              >
                {[
                  { id: 'new', label: '1. Detected', desc: 'Ingested & Correlated' },
                  { id: 'investigating', label: '2. Investigating', desc: 'Forensics & Notes' },
                  { id: 'contained', label: '3. Contained', desc: 'Threat Isolated' },
                  { id: 'resolved', label: '4. Remediated', desc: 'Resolved / Verified' },
                ].map((step, idx) => {
                  const currentStatus = selectedIncident.status;
                  const isCurrent =
                    currentStatus === step.id ||
                    (step.id === 'resolved' && (currentStatus === 'resolved' || currentStatus === 'false_positive'));
                  const stepIndex = ['new', 'investigating', 'contained', 'resolved'].indexOf(
                    currentStatus === 'false_positive' ? 'resolved' : currentStatus
                  );
                  const isPast = stepIndex > idx;

                  return (
                    <div
                      key={step.id}
                      style={{
                        padding: '0.5rem 0.65rem',
                        borderRadius: 'var(--radius-sm)',
                        backgroundColor: isCurrent
                          ? 'var(--color-primary)'
                          : isPast
                          ? '#EFF6FF'
                          : 'var(--bg-surface)',
                        color: isCurrent ? '#ffffff' : isPast ? 'var(--color-primary)' : 'var(--text-secondary)',
                        border: isCurrent
                          ? '1px solid var(--color-primary)'
                          : isPast
                          ? '1px solid #BFDBFE'
                          : '1px solid var(--border-color)',
                        textAlign: 'center',
                        transition: 'all var(--transition-fast)',
                      }}
                    >
                      <div style={{ fontSize: '0.75rem', fontWeight: 700 }}>{step.label}</div>
                      <div
                        style={{
                          fontSize: '0.65rem',
                          opacity: isCurrent ? 0.95 : 0.75,
                          marginTop: '0.15rem',
                        }}
                      >
                        {step.desc}
                      </div>
                    </div>
                  );
                })}
              </div>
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

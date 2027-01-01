import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Activity,
  Search,
  Download,
  Eye,
  Pause,
  Play,
  RotateCcw,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import { api, mapSecurityEvent, ApiClientError } from '../api/client';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { EmptyState } from '../components/common/EmptyState';
import type { SecurityEvent } from '../types';

interface SecurityEventsPageProps {
  initialSearchTerm?: string;
  defaultPageSize?: number;
  defaultAutoRefresh?: boolean;
  onClearNavParams?: () => void;
}

export const SecurityEventsPage: React.FC<SecurityEventsPageProps> = ({
  initialSearchTerm,
  defaultPageSize = 25,
  defaultAutoRefresh = true,
  onClearNavParams,
}) => {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = defaultPageSize;

  const [searchTerm, setSearchTerm] = useState(initialSearchTerm || '');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [isStreaming, setIsStreaming] = useState(defaultAutoRefresh);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  useEffect(() => {
    if (initialSearchTerm !== undefined) {
      setSearchTerm(initialSearchTerm);
      onClearNavParams?.();
    }
  }, [initialSearchTerm, onClearNavParams]);

  useEffect(() => {
    setIsStreaming(defaultAutoRefresh);
  }, [defaultAutoRefresh]);

  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);
  const isFetchingRef = useRef(false);
  const isTabVisibleRef = useRef(true);
  const pollTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Fetch security events from FastAPI backend with non-overlapping guards
  const fetchEvents = useCallback(
    async (
      pageToFetch: number,
      searchVal: string,
      sevVal: string,
      statVal: string,
      isBackground = false
    ) => {
      // Inflight guard: do not fire if another request is actively processing
      if (isFetchingRef.current) return;
      isFetchingRef.current = true;

      if (!isBackground) {
        setIsLoading(true);
        setError(null);
      } else {
        setIsRefreshing(true);
      }

      // Abort previous inflight request
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
      const controller = new AbortController();
      abortControllerRef.current = controller;

      try {
        const response = await api.getEvents(
          {
            page: pageToFetch,
            pageSize,
            severity: sevVal !== 'all' ? sevVal : undefined,
            status: statVal !== 'all' ? statVal : undefined,
            search: searchVal.trim() ? searchVal.trim() : undefined,
          },
          controller.signal
        );

        setEvents(response.items.map(mapSecurityEvent));
        setTotalEvents(response.total);
        setTotalPages(response.total_pages || 1);
        setCurrentPage(response.page);
        setLastUpdated(new Date().toLocaleTimeString());
        setError(null);
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          // Ignored: superseded by newer request
          return;
        }
        const errorMsg =
          err instanceof ApiClientError
            ? err.message
            : 'Could not connect to FastAPI security events endpoint.';
        setError(errorMsg);
      } finally {
        isFetchingRef.current = false;
        setIsLoading(false);
        setIsRefreshing(false);
      }
    },
    [pageSize]
  );

  // Trigger search with debounce for text input
  useEffect(() => {
    const timer = setTimeout(() => {
      fetchEvents(1, searchTerm, severityFilter, statusFilter);
    }, 250);

    return () => clearTimeout(timer);
  }, [searchTerm, severityFilter, statusFilter, fetchEvents]);

  // Sequential Polling Loop (every 5 seconds when streaming is active and tab is visible)
  useEffect(() => {
    if (!isStreaming) {
      if (pollTimeoutRef.current) clearTimeout(pollTimeoutRef.current);
      return;
    }

    let isSubscribed = true;

    const scheduleNextPoll = () => {
      if (!isSubscribed) return;
      if (pollTimeoutRef.current) clearTimeout(pollTimeoutRef.current);

      pollTimeoutRef.current = setTimeout(async () => {
        if (isSubscribed && isTabVisibleRef.current && isStreaming) {
          await fetchEvents(currentPage, searchTerm, severityFilter, statusFilter, true);
        }
        if (isSubscribed && isStreaming) {
          scheduleNextPoll();
        }
      }, 5000);
    };

    scheduleNextPoll();

    return () => {
      isSubscribed = false;
      if (pollTimeoutRef.current) clearTimeout(pollTimeoutRef.current);
    };
  }, [isStreaming, currentPage, searchTerm, severityFilter, statusFilter, fetchEvents]);

  // Visibility change listener: pause polling when tab is hidden, refresh immediately when shown
  useEffect(() => {
    const handleVisibilityChange = () => {
      const isVisible = !document.hidden;
      isTabVisibleRef.current = isVisible;
      if (isVisible && isStreaming) {
        fetchEvents(currentPage, searchTerm, severityFilter, statusFilter, true);
      }
    };

    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [isStreaming, currentPage, searchTerm, severityFilter, statusFilter, fetchEvents]);

  // Teardown timers and controllers on unmount
  useEffect(() => {
    return () => {
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
      if (pollTimeoutRef.current) {
        clearTimeout(pollTimeoutRef.current);
      }
    };
  }, []);

  // Page change handler
  const handlePageChange = (newPage: number) => {
    if (newPage < 1 || newPage > totalPages) return;
    setCurrentPage(newPage);
    fetchEvents(newPage, searchTerm, severityFilter, statusFilter);
  };


  const handleResetFilters = () => {
    setSearchTerm('');
    setSeverityFilter('all');
    setStatusFilter('all');
    setCurrentPage(1);
  };

  // CSV Export for currently loaded events
  const handleExportCsv = () => {
    if (events.length === 0) return;
    const headers = [
      'ID',
      'Timestamp',
      'Source IP',
      'Source Location',
      'Destination IP',
      'Port',
      'Protocol',
      'Event Type',
      'Severity',
      'Status',
      'MITRE Tactic',
    ];
    const rows = events.map((e) => [
      e.id,
      e.timestamp,
      e.sourceIp,
      e.sourceLocation,
      e.destinationIp,
      e.port,
      e.protocol,
      `"${e.eventType.replace(/"/g, '""')}"`,
      e.severity,
      e.status,
      `"${e.mitreTactic}"`,
    ]);

    const csvContent =
      'data:text/csv;charset=utf-8,' +
      [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `cybershield_events_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice
        isLiveApi={!error && !isLoading}
        endpointInfo="GET /api/events (SQLite Ingestion Log)"
        customMessage="Synthetic event ingestion records retrieved directly from the FastAPI / SQLite backend."
      />

      {/* Control Header & Filters */}
      <div className="card" style={{ padding: '1rem 1.25rem' }}>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
          }}
        >
          {/* Search Input */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.75rem',
              flex: 1,
              minWidth: '280px',
            }}
          >
            <div className="input-with-icon" style={{ width: '100%' }}>
              <span className="input-icon">
                <Search size={16} />
              </span>
              <input
                type="text"
                className="input"
                placeholder="Filter by Source IP, Destination IP, or Event Type..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>
          </div>

          {/* Select Filters & Actions */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
            {/* Severity Select */}
            <select
              className="select"
              style={{ width: '130px' }}
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter events by severity"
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
              aria-label="Filter events by action status"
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
              title={isStreaming ? 'Pause streaming feed' : 'Resume streaming feed'}
            >
              {isStreaming ? (
                <>
                  <Pause size={14} />
                  <span>Pause Feed</span>
                </>
              ) : (
                <>
                  <Play size={14} />
                  <span>Resume Feed</span>
                </>
              )}
            </button>

            {/* Live Indicator & Last Updated */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.45rem',
                fontSize: '0.78rem',
                color: 'var(--text-secondary)',
                padding: '0.2rem 0.4rem',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--bg-secondary)',
              }}
            >
              {isStreaming ? (
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.3rem',
                    color: 'var(--color-emerald)',
                    fontWeight: 600,
                  }}
                >
                  <span
                    style={{
                      width: '7px',
                      height: '7px',
                      borderRadius: '50%',
                      backgroundColor: 'var(--color-emerald)',
                      display: 'inline-block',
                    }}
                  />
                  Live (5s)
                </span>
              ) : (
                <span style={{ color: 'var(--text-muted)', fontWeight: 500 }}>Paused</span>
              )}
              {lastUpdated && <span style={{ opacity: 0.85 }}>• {lastUpdated}</span>}
            </div>

            {/* Manual Refresh Button */}
            <button
              onClick={() => fetchEvents(currentPage, searchTerm, severityFilter, statusFilter, true)}
              className="btn btn-ghost btn-sm"
              title="Refresh events now"
              disabled={isRefreshing || isLoading}
            >
              <RefreshCw size={14} style={{ animation: isRefreshing ? 'spin 1s linear infinite' : 'none' }} />
            </button>

            {/* Reset Filter Button */}
            {(searchTerm || severityFilter !== 'all' || statusFilter !== 'all') && (
              <button
                onClick={handleResetFilters}
                className="btn btn-ghost btn-sm"
                title="Reset Filters"
              >
                <RotateCcw size={14} />
              </button>
            )}

            {/* Export Button */}
            <button
              onClick={handleExportCsv}
              className="btn btn-secondary btn-sm"
              disabled={events.length === 0}
              title="Download filtered records as CSV"
            >
              <Download size={14} />
              <span>Export CSV</span>
            </button>
          </div>
        </div>
      </div>


      {/* Events Card / Content */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <Activity size={18} color="var(--color-primary)" />
            <span>
              Ingested Security Events ({totalEvents} Total Database Records)
            </span>
          </div>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              fontSize: '0.75rem',
              color: 'var(--text-secondary)',
            }}
          >
            <span
              style={{
                width: '8px',
                height: '8px',
                borderRadius: '50%',
                backgroundColor: isStreaming ? 'var(--color-success)' : 'var(--color-warning)',
              }}
            />
            <span>{isStreaming ? 'Ingestion Pipeline Active' : 'Stream Paused by Analyst'}</span>
          </div>
        </div>

        {/* Loading State */}
        {isLoading && <LoadingSpinner message="Fetching events from /api/events..." />}

        {/* Error State */}
        {!isLoading && error && (
          <ErrorMessage
            title="Unable to Load Security Events"
            message={error}
            onRetry={() => fetchEvents(currentPage, searchTerm, severityFilter, statusFilter)}
          />
        )}

        {/* Empty State */}
        {!isLoading && !error && events.length === 0 && (
          <EmptyState
            title="No Ingested Security Events Match"
            description="The database returned 0 records for the selected criteria. Try resetting your search filter."
            onReset={handleResetFilters}
          />
        )}

        {/* Table View */}
        {!isLoading && !error && events.length > 0 && (
          <>
            <div className="table-container">
              <table className="table">
                <thead>
                  <tr>
                    <th>Event ID & Timestamp</th>
                    <th>Source Address</th>
                    <th>Destination Endpoint</th>
                    <th>Classification</th>
                    <th>Severity</th>
                    <th>Action</th>
                    <th>MITRE Technique</th>
                    <th>Inspect</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((evt) => (
                    <tr key={evt.id}>
                      <td>
                        <div
                          title={evt.id}
                          style={{
                            fontWeight: 600,
                            color: 'var(--text-main)',
                            fontSize: '0.775rem',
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
                          Geo: {evt.sourceLocation || 'N/A'} (Simulated)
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
                      <td style={{ fontSize: '0.75rem' }}>
                        <code style={{ color: 'var(--text-secondary)' }}>{evt.mitreTactic}</code>
                      </td>
                      <td>
                        <button
                          onClick={() => setSelectedEvent(evt)}
                          className="btn btn-secondary btn-sm"
                          aria-label={`Inspect event ${evt.id}`}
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

            {/* Pagination Controls */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '0.85rem 1.25rem',
                borderTop: '1px solid var(--border-color)',
                fontSize: '0.8rem',
                color: 'var(--text-secondary)',
                flexWrap: 'wrap',
                gap: '0.75rem',
              }}
            >
              <div>
                Showing Page <strong>{currentPage}</strong> of <strong>{totalPages}</strong> ({totalEvents} total events)
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <button
                  onClick={() => handlePageChange(currentPage - 1)}
                  disabled={currentPage <= 1}
                  className="btn btn-secondary btn-sm"
                  aria-label="Previous page"
                >
                  <ChevronLeft size={14} />
                  <span>Previous</span>
                </button>
                <button
                  onClick={() => handlePageChange(currentPage + 1)}
                  disabled={currentPage >= totalPages}
                  className="btn btn-secondary btn-sm"
                  aria-label="Next page"
                >
                  <span>Next</span>
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </>
        )}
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
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Source:
                </span>
                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                  {selectedEvent.sourceIp} ({selectedEvent.sourceLocation})
                </div>
              </div>
              <div>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  Destination:
                </span>
                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                  {selectedEvent.destinationIp}:{selectedEvent.port}
                </div>
              </div>
            </div>

            <div>
              <div
                style={{
                  fontSize: '0.775rem',
                  fontWeight: 600,
                  marginBottom: '0.35rem',
                }}
              >
                Normalized JSON Attributes (Database):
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
                {JSON.stringify(
                  {
                    id: selectedEvent.id,
                    timestamp: selectedEvent.timestamp,
                    source_ip: selectedEvent.sourceIp,
                    destination_ip: selectedEvent.destinationIp,
                    port: selectedEvent.port,
                    protocol: selectedEvent.protocol,
                    classification: selectedEvent.eventType,
                    severity: selectedEvent.severity,
                    action: selectedEvent.status,
                    mitre: selectedEvent.mitreTactic,
                    payload: selectedEvent.rawPayload,
                  },
                  null,
                  2
                )}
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

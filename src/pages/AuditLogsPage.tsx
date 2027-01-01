import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  ScrollText,
  Search,
  CheckCircle2,
  ShieldCheck,
  Hash,
  Download,
  ChevronLeft,
  ChevronRight,
  RotateCcw,
  Lock,
  Copy,
  Check,
} from 'lucide-react';
import { api, mapAuditLog, ApiClientError } from '../api/client';
import { DemoNotice } from '../components/common/DemoNotice';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { EmptyState } from '../components/common/EmptyState';
import { Modal } from '../components/common/Modal';
import { useAuth } from '../context/AuthContext';
import type { AuditLogEntry } from '../types';

export const AuditLogsPage: React.FC = () => {
  const { canViewAuditLogs, role } = useAuth();
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [totalLogs, setTotalLogs] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 25;

  const [searchTerm, setSearchTerm] = useState('');
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showDigestOverview, setShowDigestOverview] = useState(false);
  const [selectedDigestLog, setSelectedDigestLog] = useState<AuditLogEntry | null>(null);
  const [copiedDigest, setCopiedDigest] = useState(false);

  const handleCopyDigest = async (digest: string) => {
    try {
      await navigator.clipboard.writeText(digest);
      setCopiedDigest(true);
      setTimeout(() => setCopiedDigest(false), 2000);
    } catch {
      setCopiedDigest(false);
    }
  };

  const abortControllerRef = useRef<AbortController | null>(null);
  const requestSeqRef = useRef(0);

  const fetchAuditLogs = useCallback(
    async (pageToFetch: number, query: string) => {
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
      const controller = new AbortController();
      abortControllerRef.current = controller;
      const requestId = ++requestSeqRef.current;

      setIsLoading(true);
      setError(null);

      try {
        const trimmed = query.trim();
        const response = await api.getAuditLogs(
          {
            page: pageToFetch,
            pageSize,
            // Search across action, operator, and target fields on the backend
            search: trimmed ? trimmed : undefined,
          },
          controller.signal
        );

        if (controller.signal.aborted || requestId !== requestSeqRef.current) return;

        setLogs(response.items.map(mapAuditLog));
        setTotalLogs(response.total);
        setTotalPages(response.total_pages || 1);
        setCurrentPage(response.page);
        setIsLoading(false);
      } catch (err: unknown) {
        if (
          (err instanceof DOMException && err.name === 'AbortError') ||
          controller.signal.aborted ||
          requestId !== requestSeqRef.current
        ) {
          return;
        }
        setIsLoading(false);
        const msg =
          err instanceof ApiClientError
            ? err.message
            : 'Could not connect to FastAPI audit logs endpoint.';
        setError(msg);
      }
    },
    [pageSize]
  );

  useEffect(() => {
    if (!canViewAuditLogs) return;
    const timer = setTimeout(() => {
      fetchAuditLogs(1, searchTerm);
    }, 250);
    return () => clearTimeout(timer);
  }, [searchTerm, fetchAuditLogs, canViewAuditLogs]);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
    };
  }, []);

  const handlePageChange = (newPage: number) => {
    if (newPage < 1 || newPage > totalPages) return;
    setCurrentPage(newPage);
    fetchAuditLogs(newPage, searchTerm);
  };

  const handleExportJson = () => {
    if (logs.length === 0) return;
    const blob = new Blob([JSON.stringify(logs, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybershield_audit_logs_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  if (!canViewAuditLogs) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        <DemoNotice customMessage="Role-Based Access Control (RBAC): Audit trail access is restricted by policy." />
        <div className="card" style={{ padding: '3.5rem 2rem', textAlign: 'center' }}>
          <div
            style={{
              width: '52px',
              height: '52px',
              borderRadius: '50%',
              backgroundColor: 'var(--color-danger-bg)',
              color: 'var(--color-danger)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              margin: '0 auto 1.25rem auto',
              border: '1px solid var(--color-danger-border)',
            }}
          >
            <Lock size={24} />
          </div>
          <h3 style={{ margin: '0 0 0.5rem 0', fontSize: '1.25rem' }}>
            Access Restricted — Immutable Audit Trail
          </h3>
          <p
            style={{
              maxWidth: '560px',
              margin: '0 auto',
              fontSize: '0.875rem',
              color: 'var(--text-secondary)',
              lineHeight: 1.6,
            }}
          >
            Viewing cryptographic action logs and SHA-256 verification digests is restricted to{' '}
            <strong>Security Analysts</strong> and <strong>SOC Administrators</strong>. Your
            current account role tier is <strong>{role.toUpperCase()}</strong>.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>

      <DemoNotice
        isLiveApi={!error && !isLoading}
        endpointInfo="GET /api/audit-logs (SQLite Audit Trail)"
        customMessage="Operator action records and SHA-256 verification hashes retrieved directly from the FastAPI backend."
      />

      {/* Audit Chain Information Banner */}
      <div
        className="card"
        style={{
          backgroundColor: 'var(--bg-secondary)',
          borderColor: 'var(--border-color)',
          padding: '1rem 1.25rem',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '1rem',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <ShieldCheck size={22} color="var(--color-primary)" />
          <div>
            <div style={{ fontWeight: 700, fontSize: '0.9rem', color: 'var(--text-main)' }}>
              Analyst Action Audit Trail ({totalLogs} Total Records)
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Each record contains a SHA-256 hash computed at creation time for accountability and audit logging.
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setShowDigestOverview(true)}
          className="btn btn-secondary btn-sm"
        >
          Inspect Digest Overview
        </button>
      </div>

      {/* Audit Log Table Card */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <ScrollText size={18} color="var(--color-primary)" />
            <span>SOC Analyst Activity & Enforcement Trail</span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            <div className="input-with-icon" style={{ width: '260px' }}>
              <span className="input-icon">
                <Search size={15} />
              </span>
              <input
                type="text"
                className="input"
                aria-label="Search audit logs by action, operator, or target"
                placeholder="Search action, operator, or target..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>

            {searchTerm && (
              <button
                onClick={() => setSearchTerm('')}
                className="btn btn-ghost btn-sm"
                title="Reset search"
              >
                <RotateCcw size={14} />
              </button>
            )}

            <button
              onClick={handleExportJson}
              className="btn btn-secondary btn-sm"
              disabled={logs.length === 0}
              title="Download currently loaded audit records as JSON"
            >
              <Download size={14} />
              <span>Export JSON</span>
            </button>
          </div>
        </div>

        {/* Loading State */}
        {isLoading && <LoadingSpinner message="Fetching audit logs from /api/audit-logs..." />}

        {/* Error State */}
        {!isLoading && error && (
          <ErrorMessage
            title="Unable to Load Audit Trail"
            message={error}
            onRetry={() => fetchAuditLogs(currentPage, searchTerm)}
          />
        )}

        {/* Empty State */}
        {!isLoading && !error && logs.length === 0 && (
          <EmptyState
            title="No Audit Records Found"
            description="The audit log database returned 0 records matching your query."
            onReset={() => setSearchTerm('')}
          />
        )}

        {/* Audit Table */}
        {!isLoading && !error && logs.length > 0 && (
          <>
            <div className="table-container">
              <table className="table">
                <thead>
                  <tr>
                    <th>Entry ID & Time</th>
                    <th>Operator & Role</th>
                    <th>Action Performed</th>
                    <th>Target Asset / Subject</th>
                    <th>Source IP</th>
                    <th>Status</th>
                    <th>SHA-256 Digest</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log) => (
                    <tr key={log.id}>
                      <td>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}>
                          {log.id.length > 12 ? `${log.id.slice(0, 8)}...` : log.id}
                        </div>
                        <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                          {log.timestamp}
                        </div>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>{log.operator}</div>
                        <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                          {log.role}
                        </div>
                      </td>
                      <td>
                        <code
                          style={{
                            fontSize: '0.75rem',
                            fontWeight: 700,
                            color: log.action.includes('ISOLATE')
                              ? 'var(--severity-critical)'
                              : 'var(--color-primary)',
                          }}
                        >
                          {log.action}
                        </code>
                      </td>
                      <td style={{ fontSize: '0.8rem', fontWeight: 500 }}>{log.target}</td>
                      <td>
                        <code style={{ fontSize: '0.75rem' }}>{log.ipAddress}</code>
                      </td>
                      <td>
                        <span
                          style={{
                            fontSize: '0.725rem',
                            fontWeight: 700,
                            color: log.status === 'SUCCESS' ? 'var(--color-success)' : 'var(--color-danger)',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.25rem',
                          }}
                        >
                          <CheckCircle2 size={12} />
                          {log.status}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          onClick={() => {
                            setCopiedDigest(false);
                            setSelectedDigestLog(log);
                          }}
                          style={{
                            background: 'none',
                            border: 'none',
                            cursor: 'pointer',
                            padding: 0,
                            fontFamily: 'var(--font-mono)',
                            fontSize: '0.725rem',
                            color: 'var(--color-primary)',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.25rem',
                          }}
                          title="Click to inspect full SHA-256 hash"
                        >
                          <Hash size={12} />
                          {log.verificationHash ? `${log.verificationHash.slice(0, 14)}...` : 'N/A'}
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
                Showing Page <strong>{currentPage}</strong> of <strong>{totalPages}</strong> ({totalLogs} total audit entries)
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <button
                  onClick={() => handlePageChange(currentPage - 1)}
                  disabled={currentPage <= 1}
                  className="btn btn-secondary btn-sm"
                  aria-label="Previous audit logs page"
                >
                  <ChevronLeft size={14} />
                  <span>Previous</span>
                </button>
                <button
                  onClick={() => handlePageChange(currentPage + 1)}
                  disabled={currentPage >= totalPages}
                  className="btn btn-secondary btn-sm"
                  aria-label="Next audit logs page"
                >
                  <span>Next</span>
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </>
        )}
      </div>

      {/* Digest Overview Modal */}
      <Modal
        isOpen={showDigestOverview}
        onClose={() => setShowDigestOverview(false)}
        title="Audit Trail Digest Overview"
        subtitle="Cryptographic SHA-256 accountability metadata for the active query."
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem', fontSize: '0.85rem' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
            <div style={{ padding: '0.75rem', borderRadius: 'var(--radius-sm)', backgroundColor: 'var(--bg-secondary)', border: '1px solid var(--border-color)' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontWeight: 700, textTransform: 'uppercase' }}>Total Records</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 800, color: 'var(--text-main)', marginTop: '0.2rem' }}>{totalLogs}</div>
            </div>
            <div style={{ padding: '0.75rem', borderRadius: 'var(--radius-sm)', backgroundColor: 'var(--bg-secondary)', border: '1px solid var(--border-color)' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontWeight: 700, textTransform: 'uppercase' }}>Active Page</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 800, color: 'var(--text-main)', marginTop: '0.2rem' }}>{currentPage} / {totalPages}</div>
            </div>
          </div>
          <p style={{ margin: 0, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            All audit log entries include SHA-256 digests generated by the backend logging and seed pipeline and stored in SQLite for accountability verification.
          </p>
          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setShowDigestOverview(false)}>
              Close
            </button>
          </div>
        </div>
      </Modal>

      {/* Single Record SHA-256 Digest Modal */}
      {selectedDigestLog && (
        <Modal
          isOpen={true}
          onClose={() => setSelectedDigestLog(null)}
          title={`SHA-256 Digest: ${selectedDigestLog.id}`}
          subtitle={`${selectedDigestLog.action} · ${selectedDigestLog.operator} (${selectedDigestLog.timestamp})`}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            <div
              style={{
                padding: '0.85rem',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-color)',
                fontFamily: 'var(--font-mono)',
                fontSize: '0.78rem',
                wordBreak: 'break-all',
                color: 'var(--text-main)',
              }}
            >
              {selectedDigestLog.verificationHash || 'N/A'}
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
              Target: <strong>{selectedDigestLog.target}</strong> · Stored in SQLite backend database.
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              {selectedDigestLog.verificationHash && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => void handleCopyDigest(selectedDigestLog.verificationHash)}
                >
                  {copiedDigest ? <Check size={14} color="var(--color-success)" /> : <Copy size={14} />}
                  <span>{copiedDigest ? 'Copied' : 'Copy Digest'}</span>
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setSelectedDigestLog(null)}
              >
                Close
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

import React, { useCallback, useEffect, useState } from 'react';
import {
  FileText,
  Download,
  CheckCircle,
  TrendingDown,
  RefreshCw,
  Plus,
  AlertCircle,
  Clock,
  Info,
  Server,
  UserCheck,
  FileSpreadsheet,
  FileCode,
  FileCheck,
} from 'lucide-react';
import { api } from '../api/client';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { Modal } from '../components/common/Modal';
import type {
  SOCMetricsApiResponse,
  GeneratedReportApiResponse,
  ReportGeneratePayload,
  IncidentApiResponse,
} from '../types/api';

interface ReportsPageProps {
  defaultReportFormat?: ReportGeneratePayload['format'];
}

export const ReportsPage: React.FC<ReportsPageProps> = ({ defaultReportFormat = 'html' }) => {
  // Live State
  const [metrics, setMetrics] = useState<SOCMetricsApiResponse | null>(null);
  const [reports, setReports] = useState<GeneratedReportApiResponse[]>([]);
  const [incidents, setIncidents] = useState<IncidentApiResponse[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [formatFilter, setFormatFilter] = useState<string>('all');

  // Generation Modal State
  const [isGenerateModalOpen, setIsGenerateModalOpen] = useState<boolean>(false);
  const [generateType, setGenerateType] = useState<ReportGeneratePayload['report_type']>('executive_ops');
  const [generateFormat, setGenerateFormat] = useState<ReportGeneratePayload['format']>(defaultReportFormat);

  useEffect(() => {
    setGenerateFormat(defaultReportFormat);
  }, [defaultReportFormat]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [isGenerating, setIsGenerating] = useState<boolean>(false);
  const [generateError, setGenerateError] = useState<string | null>(null);

  // Download status tracking
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [downloadSuccessMessage, setDownloadSuccessMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [metricsRes, reportsRes, incidentsRes] = await Promise.all([
        api.getSOCMetrics(),
        api.listReports({
          page: 1,
          page_size: 50,
          report_type: typeFilter !== 'all' ? typeFilter : undefined,
          format: formatFilter !== 'all' ? formatFilter : undefined,
        }),
        api.getPaginatedIncidents({ page: 1, pageSize: 50 }).catch(() => ({
          items: [],
          total: 0,
          page: 1,
          page_size: 50,
          total_pages: 0,
        })),
      ]);
      setMetrics(metricsRes);
      setReports(reportsRes.items);
      setIncidents(incidentsRes.items || []);
      if (incidentsRes.items && incidentsRes.items.length > 0 && !selectedIncidentId) {
        setSelectedIncidentId(incidentsRes.items[0].id);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to retrieve live reports and SOC metrics.';
      setError(msg);
    } finally {
      setIsLoading(false);
    }
  }, [typeFilter, formatFilter, selectedIncidentId]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  const handleDownload = async (report: GeneratedReportApiResponse) => {
    setDownloadingId(report.id);
    setActionError(null);
    try {
      await api.downloadReport(report.id);
      setDownloadSuccessMessage(`Downloaded "${report.title}" successfully.`);
      setTimeout(() => setDownloadSuccessMessage(null), 4000);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Download failed.';
      setActionError(msg);
    } finally {
      setDownloadingId(null);
    }
  };

  const handleGenerateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsGenerating(true);
    setGenerateError(null);

    const payload: ReportGeneratePayload = {
      report_type: generateType,
      format: generateFormat,
      incident_id: generateType === 'incident_postmortem' ? selectedIncidentId || undefined : undefined,
    };

    if (generateType === 'incident_postmortem' && !payload.incident_id) {
      setGenerateError('Please select or specify an Incident ID for the post-mortem report.');
      setIsGenerating(false);
      return;
    }

    try {
      const created = await api.generateReport(payload);
      setReports((prev) => [created, ...prev]);
      setIsGenerateModalOpen(false);
      setDownloadSuccessMessage(`Generated report "${created.title}" successfully.`);
      setTimeout(() => setDownloadSuccessMessage(null), 4000);
      // Trigger download immediately
      api.downloadReport(created.id).catch(() => {});
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to generate report.';
      setGenerateError(msg);
    } finally {
      setIsGenerating(false);
    }
  };

  const formatFileSize = (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  };

  const formatMinutes = (minutes: number | null, sampleCount: number) => {
    if (minutes === null || sampleCount === 0) {
      return (
        <span style={{ fontSize: '1.25rem', color: 'var(--text-muted)', fontWeight: 600 }}>
          Unavailable
        </span>
      );
    }
    return `${minutes.toFixed(1)} min`;
  };

  const getFormatIcon = (format: string) => {
    switch (format.toLowerCase()) {
      case 'json':
        return <FileCode size={15} color="var(--color-primary)" />;
      case 'csv':
        return <FileSpreadsheet size={15} color="var(--color-success)" />;
      case 'html':
      default:
        return <FileCheck size={15} color="var(--color-warning)" />;
    }
  };

  const getTypeBadge = (type: string) => {
    switch (type) {
      case 'executive_ops':
        return <Badge variant="primary">Executive Ops</Badge>;
      case 'compliance_audit':
        return <Badge variant="active">SOC 2 / ISO 27001 Evidence</Badge>;
      case 'mitre_posture':
        return <Badge variant="medium">MITRE ATT&CK Posture</Badge>;
      case 'incident_postmortem':
        return <Badge variant="critical">Incident Post-Mortem</Badge>;
      default:
        return <Badge variant="neutral">{type}</Badge>;
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Database-derived SOC metrics (MTTD/MTTC/MTTR) and downloadable reports (Executive Ops, Compliance Audit, MITRE Posture, Incident Post-Mortem in JSON, CSV, and printable HTML)." />

      {/* Header Actions */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '1.35rem', fontWeight: 800 }}>SOC Reports & Operational Benchmarks</h2>
          <p style={{ margin: '0.2rem 0 0', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
            Empirical metrics calculated from verified event and incident timelines.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          <button
            onClick={fetchData}
            disabled={isLoading}
            className="btn btn-secondary btn-sm"
            title="Refresh metrics and reports"
          >
            <RefreshCw size={14} className={isLoading ? 'animate-spin' : ''} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => {
              setGenerateError(null);
              setIsGenerateModalOpen(true);
            }}
            className="btn btn-primary btn-sm"
          >
            <Plus size={14} />
            <span>Generate Report</span>
          </button>
        </div>
      </div>

      {downloadSuccessMessage && (
        <div
          role="status"
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: 'var(--color-success-bg)',
            color: 'var(--color-success-text)',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--color-success-border)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
            fontSize: '0.875rem',
          }}
        >
          <CheckCircle size={16} color="var(--color-success)" />
          <span>{downloadSuccessMessage}</span>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: 'var(--color-danger-bg)',
            color: 'var(--color-danger-text)',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--color-danger-border)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.5rem',
            fontSize: '0.875rem',
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem' }}>
            <AlertCircle size={16} />
            <span>{actionError}</span>
          </span>
          <button
            type="button"
            aria-label="Dismiss report error"
            onClick={() => setActionError(null)}
            style={{ background: 'none', border: 'none', color: 'var(--color-danger-text)', cursor: 'pointer' }}
          >
            ✕
          </button>
        </div>
      )}

      {error && (
        <ErrorMessage
          message={error}
          onRetry={fetchData}
        />
      )}

      {/* Benchmark KPI Banner */}
      <div className="grid-3">
        <div className="card" style={{ position: 'relative' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
              Mean Time to Detect (MTTD)
            </span>
            <span
              title={metrics?.definitions?.mttd?.definition || 'Average elapsed time from initial event to incident detection'}
              style={{ cursor: 'help', color: 'var(--text-muted)' }}
            >
              <Info size={14} />
            </span>
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, fontFamily: 'var(--font-display)', color: 'var(--color-primary)', marginTop: '0.25rem' }}>
            {formatMinutes(metrics?.mttd_minutes ?? null, metrics?.mttd_sample_count ?? 0)}
          </div>
          <div style={{ fontSize: '0.75rem', color: metrics?.mttd_status === 'available' ? 'var(--severity-low)' : 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.25rem', marginTop: '0.25rem' }}>
            {metrics?.mttd_status === 'available' ? (
              <>
                <TrendingDown size={14} /> Empirical sample ({metrics.mttd_sample_count} verified {metrics.mttd_sample_count === 1 ? 'incident' : 'incidents'})
              </>
            ) : (
              <>
                <Clock size={14} /> 0 valid transition samples recorded
              </>
            )}
          </div>
        </div>

        <div className="card" style={{ position: 'relative' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
              Mean Time to Contain (MTTC)
            </span>
            <span
              title={metrics?.definitions?.mttc?.definition || 'Average elapsed time from incident creation to first containment transition'}
              style={{ cursor: 'help', color: 'var(--text-muted)' }}
            >
              <Info size={14} />
            </span>
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, fontFamily: 'var(--font-display)', color: 'var(--color-primary)', marginTop: '0.25rem' }}>
            {formatMinutes(metrics?.mttc_minutes ?? null, metrics?.mttc_sample_count ?? 0)}
          </div>
          <div style={{ fontSize: '0.75rem', color: metrics?.mttc_status === 'available' ? 'var(--severity-low)' : 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.25rem', marginTop: '0.25rem' }}>
            {metrics?.mttc_status === 'available' ? (
              <>
                <TrendingDown size={14} /> Empirical sample ({metrics.mttc_sample_count} verified containment {metrics.mttc_sample_count === 1 ? 'event' : 'events'})
              </>
            ) : (
              <>
                <Clock size={14} /> 0 containment transition samples
              </>
            )}
          </div>
        </div>

        <div className="card" style={{ position: 'relative' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
              Mean Time to Resolve (MTTR)
            </span>
            <span
              title={metrics?.definitions?.mttr?.definition || 'Average elapsed time from incident creation to formal resolution'}
              style={{ cursor: 'help', color: 'var(--text-muted)' }}
            >
              <Info size={14} />
            </span>
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, fontFamily: 'var(--font-display)', color: 'var(--color-primary)', marginTop: '0.25rem' }}>
            {formatMinutes(metrics?.mttr_minutes ?? null, metrics?.mttr_sample_count ?? 0)}
          </div>
          <div style={{ fontSize: '0.75rem', color: metrics?.mttr_status === 'available' ? 'var(--severity-low)' : 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '0.25rem', marginTop: '0.25rem' }}>
            {metrics?.mttr_status === 'available' ? (
              <>
                <TrendingDown size={14} /> Empirical sample ({metrics.mttr_sample_count} resolved {metrics.mttr_sample_count === 1 ? 'incident' : 'incidents'})
              </>
            ) : (
              <>
                <Clock size={14} /> 0 resolution transition samples
              </>
            )}
          </div>
        </div>
      </div>

      {/* Operational Breakdown Bar */}
      {metrics && (
        <div className="grid-2">
          {/* Top Targeted Assets */}
          <div className="card">
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.75rem' }}>
              <Server size={16} color="var(--color-primary)" />
              <h4 style={{ margin: 0, fontSize: '0.9rem', fontWeight: 700 }}>Top Targeted Assets</h4>
            </div>
            {metrics.top_targeted_assets && metrics.top_targeted_assets.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                {metrics.top_targeted_assets.map((assetItem, idx) => (
                  <div
                    key={idx}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      padding: '0.45rem 0.65rem',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'var(--bg-secondary)',
                      fontSize: '0.8rem',
                    }}
                  >
                    <code style={{ fontWeight: 600 }}>{assetItem.asset}</code>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <span style={{ color: 'var(--text-secondary)' }}>{assetItem.count} incidents</span>
                      <Badge variant={assetItem.highest_severity}>
                        {assetItem.highest_severity}
                      </Badge>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                No targeted assets recorded yet.
              </div>
            )}
          </div>

          {/* Analyst Resolution Activity */}
          <div className="card">
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.75rem' }}>
              <UserCheck size={16} color="var(--color-primary)" />
              <h4 style={{ margin: 0, fontSize: '0.9rem', fontWeight: 700 }}>Analyst Resolution Activity</h4>
            </div>
            {metrics.analyst_resolution_stats && metrics.analyst_resolution_stats.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                {metrics.analyst_resolution_stats.map((stat, idx) => (
                  <div
                    key={idx}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      padding: '0.45rem 0.65rem',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'var(--bg-secondary)',
                      fontSize: '0.8rem',
                    }}
                  >
                    <span style={{ fontWeight: 600 }}>@{stat.analyst}</span>
                    <span style={{ color: 'var(--color-primary)', fontWeight: 700 }}>
                      {stat.resolved_count} resolved
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                No analyst resolutions recorded yet.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Reports Directory */}
      <div className="card">
        <div className="card-header" style={{ flexWrap: 'wrap', gap: '0.75rem' }}>
          <div className="card-title">
            <FileText size={18} color="var(--color-primary)" />
            <span>Available Security & Compliance Reports ({reports.length})</span>
          </div>

          {/* Filters */}
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="select"
              aria-label="Filter reports by type"
              style={{ width: '210px', fontSize: '0.8rem', padding: '0.4rem 0.65rem' }}
            >
              <option value="all">All Report Types</option>
              <option value="executive_ops">Executive Operations</option>
              <option value="compliance_audit">Compliance Audit Evidence</option>
              <option value="mitre_posture">MITRE ATT&CK Posture</option>
              <option value="incident_postmortem">Incident Post-Mortem</option>
            </select>

            <select
              value={formatFilter}
              onChange={(e) => setFormatFilter(e.target.value)}
              className="select"
              aria-label="Filter reports by format"
              style={{ width: '165px', fontSize: '0.8rem', padding: '0.4rem 0.65rem' }}
            >
              <option value="all">All Formats</option>
              <option value="html">HTML (Print to PDF)</option>
              <option value="json">JSON Structured</option>
              <option value="csv">CSV Spreadsheet</option>
            </select>
          </div>
        </div>

        {isLoading ? (
          <LoadingSpinner message="Loading reports and audit artifacts..." />
        ) : reports.length === 0 ? (
          <EmptyState
            title="No Reports Found"
            description="No reports match your selected filters. Generate a new report using the button above."
            onReset={() => {
              setTypeFilter('all');
              setFormatFilter('all');
            }}
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            {reports.map((report) => (
              <div
                key={report.id}
                style={{
                  padding: '1.25rem',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--border-color)',
                  backgroundColor: 'var(--bg-secondary)',
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '1rem',
                }}
              >
                <div style={{ flex: 1, minWidth: '280px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.35rem', flexWrap: 'wrap' }}>
                    <code style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                      {report.id}
                    </code>
                    {getTypeBadge(report.report_type)}
                    <span
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '0.25rem',
                        fontSize: '0.725rem',
                        fontWeight: 600,
                        padding: '0.15rem 0.45rem',
                        borderRadius: 'var(--radius-sm)',
                        backgroundColor: 'var(--bg-main)',
                        border: '1px solid var(--border-color)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      {getFormatIcon(report.format)}
                      <span style={{ textTransform: 'uppercase' }}>{report.format}</span>
                    </span>
                    <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                      {report.period}
                    </span>
                  </div>

                  <h4 style={{ margin: '0.25rem 0 0.35rem 0', fontSize: '0.975rem', fontWeight: 700 }}>
                    {report.title}
                  </h4>

                  <p style={{ fontSize: '0.825rem', color: 'var(--text-secondary)', margin: 0 }}>
                    {report.summary}
                  </p>

                  <div style={{ display: 'flex', gap: '1rem', marginTop: '0.4rem', fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                    <span>Generated by: <strong>@{report.created_by}</strong> ({report.created_role})</span>
                    <span>Created: {new Date(report.created_at).toLocaleString()}</span>
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    {formatFileSize(report.file_size_bytes)}
                  </span>
                  <button
                    onClick={() => handleDownload(report)}
                    disabled={downloadingId === report.id}
                    className="btn btn-primary btn-sm"
                  >
                    <Download size={14} className={downloadingId === report.id ? 'animate-spin' : ''} />
                    <span>{downloadingId === report.id ? 'Downloading...' : 'Download Report'}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* On-Demand Report Generation Modal */}
      {isGenerateModalOpen && (
        <Modal
          isOpen={true}
          onClose={() => !isGenerating && setIsGenerateModalOpen(false)}
          title="Generate SOC Security Report"
          subtitle="Generate verifiable audit artifacts, executive benchmarks, or incident post-mortems."
        >
          <form onSubmit={handleGenerateSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {generateError && (
              <div
                style={{
                  padding: '0.75rem',
                  backgroundColor: 'var(--color-danger-bg)',
                  border: '1px solid var(--color-danger-border)',
                  borderRadius: 'var(--radius-sm)',
                  color: 'var(--color-danger-text)',
                  fontSize: '0.85rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                }}
              >
                <AlertCircle size={16} />
                <span>{generateError}</span>
              </div>
            )}

            <div>
              <label htmlFor="report-type-select" style={{ display: 'block', fontSize: '0.8rem', fontWeight: 700, marginBottom: '0.35rem', color: 'var(--text-main)' }}>
                Report Type
              </label>
              <select
                id="report-type-select"
                value={generateType}
                onChange={(e) => setGenerateType(e.target.value as ReportGeneratePayload['report_type'])}
                className="select"
                style={{ width: '100%' }}
                disabled={isGenerating}
              >
                <option value="executive_ops">Executive Operations & Benchmarks</option>
                <option value="compliance_audit">SOC 2 / ISO 27001 Internal Evidence Summary</option>
                <option value="mitre_posture">MITRE ATT&CK Defensive Posture Report</option>
                <option value="incident_postmortem">Incident Post-Mortem & Timeline</option>
              </select>
            </div>

            {generateType === 'incident_postmortem' && (
              <div>
                <label htmlFor="report-incident-input" style={{ display: 'block', fontSize: '0.8rem', fontWeight: 700, marginBottom: '0.35rem', color: 'var(--text-main)' }}>
                  Target Incident
                </label>
                {incidents.length > 0 ? (
                  <select
                    id="report-incident-input"
                    value={selectedIncidentId}
                    onChange={(e) => setSelectedIncidentId(e.target.value)}
                    className="select"
                    style={{ width: '100%' }}
                    disabled={isGenerating}
                  >
                    {incidents.map((inc) => (
                      <option key={inc.id} value={inc.id}>
                        {inc.id} — {inc.title} ({inc.severity})
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    id="report-incident-input"
                    type="text"
                    value={selectedIncidentId}
                    onChange={(e) => setSelectedIncidentId(e.target.value)}
                    placeholder="e.g. INC-2026-001"
                    className="input"
                    style={{ width: '100%' }}
                    disabled={isGenerating}
                  />
                )}
              </div>
            )}

            <div>
              <span style={{ display: 'block', fontSize: '0.8rem', fontWeight: 700, marginBottom: '0.35rem', color: 'var(--text-main)' }}>
                Export Format
              </span>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.5rem' }}>
                {(['html', 'json', 'csv'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    aria-pressed={generateFormat === fmt}
                    onClick={() => setGenerateFormat(fmt)}
                    style={{
                      padding: '0.6rem',
                      borderRadius: 'var(--radius-sm)',
                      border: generateFormat === fmt ? '2px solid var(--color-primary)' : '1px solid var(--border-color)',
                      backgroundColor: generateFormat === fmt ? 'var(--color-primary-light)' : 'var(--bg-secondary)',
                      color: 'var(--text-main)',
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'center',
                      gap: '0.25rem',
                      cursor: 'pointer',
                    }}
                  >
                    {getFormatIcon(fmt)}
                    <span style={{ fontSize: '0.8rem', fontWeight: 700, textTransform: 'uppercase' }}>{fmt}</span>
                    <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                      {fmt === 'html' ? 'Printable PDF' : fmt === 'json' ? 'Raw Payload' : 'Spreadsheet'}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            {generateType === 'compliance_audit' && (
              <div
                style={{
                  padding: '0.75rem',
                  backgroundColor: 'var(--bg-secondary)',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-color)',
                  fontSize: '0.75rem',
                  color: 'var(--text-secondary)',
                }}
              >
                <strong>Audit Notice:</strong> This document compiles internal SOC telemetry and immutable hash-chained audit evidence. It does not constitute an independent certification or formal CPA audit opinion.
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button
                type="button"
                onClick={() => setIsGenerateModalOpen(false)}
                disabled={isGenerating}
                className="btn btn-secondary"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isGenerating}
                className="btn btn-primary"
              >
                {isGenerating ? (
                  <>
                    <RefreshCw size={14} className="animate-spin" />
                    <span>Compiling...</span>
                  </>
                ) : (
                  <>
                    <Download size={14} />
                    <span>Generate & Download</span>
                  </>
                )}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
};

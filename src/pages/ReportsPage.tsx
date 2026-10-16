import React, { useState } from 'react';
import {
  FileText,
  Download,
  CheckCircle,
  TrendingDown,
} from 'lucide-react';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';

interface ReportTemplate {
  id: string;
  title: string;
  type: 'Executive' | 'Compliance' | 'Technical' | 'Post-Mortem';
  period: string;
  size: string;
  description: string;
  framework: string;
}

export const ReportsPage: React.FC = () => {
  const [downloadModalReport, setDownloadModalReport] = useState<ReportTemplate | null>(null);

  const reports: ReportTemplate[] = [
    {
      id: 'REP-2026-M10',
      title: 'Executive SOC Operations & MTTD/MTTR Monthly Benchmark',
      type: 'Executive',
      period: 'October 2026 (Rolling 30 Days)',
      size: '2.4 MB (PDF)',
      description: 'Comprehensive C-Suite briefing detailing overall threat landscape, detection metrics, Mean Time to Detect (3.2 min), and Mean Time to Respond (18.4 min).',
      framework: 'NIST CSF v2.0',
    },
    {
      id: 'REP-SOC2-Q3',
      title: 'SOC 2 Type II Security & Audit Log Immutability Evidence Packet',
      type: 'Compliance',
      period: 'Q3 2026 Compliance Audit',
      size: '5.1 MB (PDF & CSV Bundle)',
      description: 'Continuous audit evidence validating access controls, cryptographically signed audit logs, and zero unauthorized administrator privilege grants.',
      framework: 'AICPA SOC 2 (Trust Services Criteria)',
    },
    {
      id: 'REP-ISO-27001',
      title: 'ISO/IEC 27001:2022 Annex A Control Verification Report',
      type: 'Compliance',
      period: 'Annual Readiness Cycle',
      size: '3.8 MB (PDF)',
      description: 'Mapping of CyberShield detection rules and access control safeguards against ISO 27001 Information Security Management System controls.',
      framework: 'ISO 27001:2022',
    },
    {
      id: 'REP-INC-0842',
      title: 'Forensic Post-Mortem: Distributed SSH Brute Force Incident (INC-2026-0842)',
      type: 'Post-Mortem',
      period: 'Incident Date: Oct 16, 2026',
      size: '1.2 MB (PDF)',
      description: 'Technical post-incident analysis with full attack timeline, firewall drop verification, and preventative perimeter hardening recommendations.',
      framework: 'SANS Incident Handler Guide',
    },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Exportable enterprise reporting module generating audit-ready PDF/CSV compliance artifacts." />

      {/* Benchmark KPI Banner */}
      <div className="grid-3">
        <div className="card">
          <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
            Mean Time to Detect (MTTD)
          </span>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, fontFamily: 'var(--font-display)', color: 'var(--color-primary)' }}>
            3.2 minutes
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--severity-low)', display: 'flex', alignItems: 'center', gap: '0.25rem', marginTop: '0.25rem' }}>
            <TrendingDown size={14} /> 42% faster than industry median (5.5m)
          </div>
        </div>

        <div className="card">
          <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
            Mean Time to Respond (MTTR)
          </span>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, fontFamily: 'var(--font-display)', color: 'var(--color-primary)' }}>
            18.4 minutes
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--severity-low)', display: 'flex', alignItems: 'center', gap: '0.25rem', marginTop: '0.25rem' }}>
            <TrendingDown size={14} /> Automated containment applied in 94% of cases
          </div>
        </div>

        <div className="card">
          <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
            Audit Evidence Pass Rate
          </span>
          <div style={{ fontSize: '1.75rem', fontWeight: 800, fontFamily: 'var(--font-display)', color: '#16A34A' }}>
            99.8%
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
            Continuous compliance controls verified across 12 frameworks
          </div>
        </div>
      </div>

      {/* Reports Directory */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <FileText size={18} color="var(--color-primary)" />
            <span>Available Security & Compliance Reports</span>
          </div>
        </div>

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
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.35rem' }}>
                  <code style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                    {report.id}
                  </code>
                  <span
                    style={{
                      fontSize: '0.725rem',
                      fontWeight: 600,
                      padding: '0.15rem 0.45rem',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: '#FFFFFF',
                      border: '1px solid var(--border-color)',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    {report.framework}
                  </span>
                  <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                    {report.period}
                  </span>
                </div>

                <h4 style={{ margin: '0.25rem 0 0.35rem 0', fontSize: '0.975rem', fontWeight: 700 }}>
                  {report.title}
                </h4>

                <p style={{ fontSize: '0.825rem', color: 'var(--text-secondary)', margin: 0 }}>
                  {report.description}
                </p>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  {report.size}
                </span>
                <button
                  onClick={() => setDownloadModalReport(report)}
                  className="btn btn-primary btn-sm"
                >
                  <Download size={14} />
                  <span>Download Report</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Simulated Download Modal */}
      {downloadModalReport && (
        <Modal
          isOpen={true}
          onClose={() => setDownloadModalReport(null)}
          title="Generated Report Artifact"
          subtitle={`Verified Security Document: ${downloadModalReport.id}`}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', padding: '1rem', backgroundColor: '#F0FDF4', borderRadius: 'var(--radius-md)', border: '1px solid #DCFCE7' }}>
              <CheckCircle size={24} color="#16A34A" />
              <div>
                <div style={{ fontWeight: 700, fontSize: '0.9rem', color: '#16A34A' }}>
                  Report Generated Successfully
                </div>
                <div style={{ fontSize: '0.775rem', color: 'var(--text-secondary)' }}>
                  Cryptographically signed SHA-256 manifest ready for compliance presentation.
                </div>
              </div>
            </div>

            <div>
              <div style={{ fontSize: '0.8rem', fontWeight: 700, marginBottom: '0.25rem' }}>
                Document Details:
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                Title: <strong>{downloadModalReport.title}</strong>
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                Compliance Framework: <strong>{downloadModalReport.framework}</strong>
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                Classification: <strong>Confidential / Enterprise SOC Operations</strong>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button
                onClick={() => setDownloadModalReport(null)}
                className="btn btn-primary"
              >
                Done
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

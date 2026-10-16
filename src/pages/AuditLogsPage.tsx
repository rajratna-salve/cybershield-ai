import React, { useState } from 'react';
import {
  ScrollText,
  Search,
  CheckCircle2,
  ShieldCheck,
  Hash,
  Download,
} from 'lucide-react';
import { MOCK_AUDIT_LOGS } from '../data/mockData';
import { DemoNotice } from '../components/common/DemoNotice';
import type { AuditLogEntry } from '../types';

export const AuditLogsPage: React.FC = () => {
  const [searchTerm, setSearchTerm] = useState('');
  const logs: AuditLogEntry[] = MOCK_AUDIT_LOGS;

  const filteredLogs = logs.filter(
    (l) =>
      l.operator.toLowerCase().includes(searchTerm.toLowerCase()) ||
      l.action.toLowerCase().includes(searchTerm.toLowerCase()) ||
      l.target.toLowerCase().includes(searchTerm.toLowerCase()) ||
      l.verificationHash.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Immutable audit trail cryptographically validates all operator containment actions and privilege escalations." />

      {/* Merkle Hash Verification Banner */}
      <div
        className="card"
        style={{
          backgroundColor: '#F0FDF4',
          borderColor: '#DCFCE7',
          padding: '1rem 1.25rem',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '1rem',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <ShieldCheck size={22} color="#16A34A" />
          <div>
            <div style={{ fontWeight: 700, fontSize: '0.9rem', color: '#166534' }}>
              Cryptographic Audit Chain Integrity: 100% Verified
            </div>
            <div style={{ fontSize: '0.75rem', color: '#15803D' }}>
              Zero tamper events detected across 8,891 historical SOC actions. SHA-256 block ledger locked.
            </div>
          </div>
        </div>

        <button
          onClick={() => alert('Simulated Cryptographic Re-Verification: All block hashes match immutable root.')}
          className="btn btn-secondary btn-sm"
          style={{ backgroundColor: '#FFFFFF', borderColor: '#BBF7D0', color: '#166534' }}
        >
          Verify Hash Ledger
        </button>
      </div>

      {/* Audit Log Table Card */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <ScrollText size={18} color="var(--color-primary)" />
            <span>SOC Analyst Activity & Enforcement Trail</span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div className="input-with-icon" style={{ width: '260px' }}>
              <span className="input-icon">
                <Search size={15} />
              </span>
              <input
                type="text"
                className="input"
                placeholder="Search action, operator, hash..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>

            <button
              onClick={() => alert('Simulated Audit Export: JSON bundle exported.')}
              className="btn btn-secondary btn-sm"
            >
              <Download size={14} />
              <span>Export Audit</span>
            </button>
          </div>
        </div>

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
                <th>SHA-256 Block Hash</th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.map((log) => (
                <tr key={log.id}>
                  <td>
                    <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>{log.id}</div>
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
                        color: log.action.includes('ISOLATE') ? 'var(--severity-critical)' : 'var(--color-primary)',
                      }}
                    >
                      {log.action}
                    </code>
                  </td>
                  <td style={{ fontSize: '0.8rem', fontWeight: 500 }}>
                    {log.target}
                  </td>
                  <td>
                    <code style={{ fontSize: '0.75rem' }}>{log.ipAddress}</code>
                  </td>
                  <td>
                    <span
                      style={{
                        fontSize: '0.725rem',
                        fontWeight: 700,
                        color: log.status === 'SUCCESS' ? '#16A34A' : '#DC2626',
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
                      onClick={() =>
                        alert(
                          `Cryptographic Verification Hash for ${log.id}:\n${log.verificationHash}\n\nStatus: SHA-256 Digest Confirmed Valid.`
                        )
                      }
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
                      {log.verificationHash.slice(0, 14)}...
                    </button>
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

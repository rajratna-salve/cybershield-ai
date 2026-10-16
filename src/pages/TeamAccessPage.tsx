import React, { useState } from 'react';
import {
  Users,
  ShieldCheck,
  Key,
  UserPlus,
  Lock,
  Check,
  X,
} from 'lucide-react';
import { MOCK_TEAM_MEMBERS } from '../data/mockData';
import { DemoNotice } from '../components/common/DemoNotice';
import type { TeamMember } from '../types';

export const TeamAccessPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'members' | 'matrix' | 'tokens'>('members');
  const teamMembers: TeamMember[] = MOCK_TEAM_MEMBERS;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Role-Based Access Control (RBAC) managing SOC analyst permission tiers and session policies." />

      {/* Tabs */}
      <div className="card" style={{ padding: '0.5rem 1.25rem' }}>
        <div className="tabs" style={{ margin: 0, border: 'none' }}>
          <button
            onClick={() => setActiveTab('members')}
            className={`tab-btn ${activeTab === 'members' ? 'active' : ''}`}
          >
            <Users size={16} />
            <span>SOC Roster ({teamMembers.length})</span>
          </button>
          <button
            onClick={() => setActiveTab('matrix')}
            className={`tab-btn ${activeTab === 'matrix' ? 'active' : ''}`}
          >
            <Lock size={16} />
            <span>Permission Matrix (RBAC)</span>
          </button>
          <button
            onClick={() => setActiveTab('tokens')}
            className={`tab-btn ${activeTab === 'tokens' ? 'active' : ''}`}
          >
            <Key size={16} />
            <span>API Service Tokens</span>
          </button>
        </div>
      </div>

      {/* Tab 1: SOC Team Members */}
      {activeTab === 'members' && (
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Users size={18} color="var(--color-primary)" />
                <span>Security Operations Center Personnel</span>
              </div>
              <div className="card-subtitle">
                Authorized analysts, investigators, and incident responders
              </div>
            </div>

            <button
              onClick={() => alert('Add Member Dialog: Modal to invite new SOC analyst.')}
              className="btn btn-primary btn-sm"
            >
              <UserPlus size={14} />
              <span>Invite Analyst</span>
            </button>
          </div>

          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Analyst</th>
                  <th>SOC Operational Role</th>
                  <th>Hardware MFA</th>
                  <th>Status</th>
                  <th>Last Activity</th>
                  <th>Session Actions</th>
                </tr>
              </thead>
              <tbody>
                {teamMembers.map((member) => (
                  <tr key={member.id}>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                        <div
                          style={{
                            width: '32px',
                            height: '32px',
                            borderRadius: '50%',
                            backgroundColor: '#EFF6FF',
                            color: 'var(--color-primary)',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            fontWeight: 700,
                            fontSize: '0.75rem',
                            border: '1px solid #BFDBFE',
                          }}
                        >
                          {member.avatar}
                        </div>
                        <div>
                          <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>{member.name}</div>
                          <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                            {member.email}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <span
                        style={{
                          fontSize: '0.75rem',
                          fontWeight: 600,
                          padding: '0.2rem 0.5rem',
                          borderRadius: 'var(--radius-sm)',
                          backgroundColor:
                            member.role === 'SOC Lead' ? '#EFF6FF' : 'var(--bg-secondary)',
                          color:
                            member.role === 'SOC Lead' ? 'var(--color-primary)' : 'var(--text-main)',
                          border: '1px solid var(--border-color)',
                        }}
                      >
                        {member.role}
                      </span>
                    </td>
                    <td>
                      <span
                        style={{
                          fontSize: '0.75rem',
                          color: '#16A34A',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.25rem',
                          fontWeight: 600,
                        }}
                      >
                        <ShieldCheck size={14} /> FIDO2 Enforced
                      </span>
                    </td>
                    <td>
                      <span
                        style={{
                          fontSize: '0.75rem',
                          fontWeight: 600,
                          color:
                            member.status === 'online'
                              ? '#16A34A'
                              : member.status === 'on-call'
                              ? '#D97706'
                              : '#64748B',
                        }}
                      >
                        ● {member.status.toUpperCase()}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.775rem', color: 'var(--text-secondary)' }}>
                      {member.lastActive}
                    </td>
                    <td>
                      <button
                        onClick={() => alert(`Simulated Session Revocation for ${member.name}`)}
                        className="btn btn-ghost btn-sm"
                        style={{ fontSize: '0.75rem', color: 'var(--severity-high)' }}
                      >
                        Revoke Session
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 2: Permission Matrix */}
      {activeTab === 'matrix' && (
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Lock size={18} color="var(--color-primary)" />
                <span>RBAC Privilege Tier Matrix</span>
              </div>
              <div className="card-subtitle">
                Explicit role boundaries enforced across platform endpoints
              </div>
            </div>
          </div>

          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Platform Capability</th>
                  <th>Tier 1 Analyst</th>
                  <th>Tier 2 Analyst</th>
                  <th>SOC Lead</th>
                  <th>DevSecOps</th>
                </tr>
              </thead>
              <tbody>
                {[
                  { name: 'View Security Events & Metrics', t1: true, t2: true, lead: true, devops: true },
                  { name: 'Triage & Comment on Incidents', t1: true, t2: true, lead: true, devops: false },
                  { name: 'Trigger EDR Host Isolation', t1: false, t2: true, lead: true, devops: false },
                  { name: 'Deploy / Disable Detection Rules', t1: false, t2: false, lead: true, devops: true },
                  { name: 'Revoke User Authentication Sessions', t1: false, t2: true, lead: true, devops: false },
                  { name: 'Manage Integrations & API Keys', t1: false, t2: false, lead: true, devops: true },
                  { name: 'Export Cryptographic Audit Logs', t1: false, t2: true, lead: true, devops: true },
                ].map((row, idx) => (
                  <tr key={idx}>
                    <td style={{ fontWeight: 600 }}>{row.name}</td>
                    <td>
                      {row.t1 ? <Check size={16} color="#16A34A" /> : <X size={16} color="#94A3B8" />}
                    </td>
                    <td>
                      {row.t2 ? <Check size={16} color="#16A34A" /> : <X size={16} color="#94A3B8" />}
                    </td>
                    <td>
                      {row.lead ? <Check size={16} color="#16A34A" /> : <X size={16} color="#94A3B8" />}
                    </td>
                    <td>
                      {row.devops ? <Check size={16} color="#16A34A" /> : <X size={16} color="#94A3B8" />}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 3: API Service Tokens */}
      {activeTab === 'tokens' && (
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Key size={18} color="var(--color-primary)" />
                <span>Programmatic Ingestion & Query Tokens</span>
              </div>
              <div className="card-subtitle">
                Scoped API credentials for CI/CD runners and external SIEM collectors
              </div>
            </div>

            <button
              onClick={() => alert('Generate API Token Dialog')}
              className="btn btn-primary btn-sm"
            >
              Generate New Token
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {[
              { name: 'Suricata EVE-JSON Ingestion Daemon', scope: 'events:ingest', created: '3 days ago', token: 'cs_live_ingest_88410294******************' },
              { name: 'Splunk HEC Bi-Directional Forwarder', scope: 'events:read, incidents:write', created: '2 weeks ago', token: 'cs_live_splunk_11928491******************' },
              { name: 'GitHub Actions SAST Security Scanner', scope: 'reports:read', created: '1 month ago', token: 'cs_live_github_77201948******************' },
            ].map((tok, idx) => (
              <div
                key={idx}
                style={{
                  padding: '1rem',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--border-color)',
                  backgroundColor: 'var(--bg-secondary)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '1rem',
                }}
              >
                <div>
                  <div style={{ fontWeight: 600, fontSize: '0.875rem' }}>{tok.name}</div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginTop: '0.25rem' }}>
                    <code style={{ fontSize: '0.75rem' }}>{tok.token}</code>
                    <span className="badge badge-primary" style={{ fontSize: '0.675rem' }}>{tok.scope}</span>
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <span style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>Created {tok.created}</span>
                  <button
                    onClick={() => alert('Simulated token revocation')}
                    className="btn btn-secondary btn-sm"
                    style={{ color: 'var(--severity-critical)' }}
                  >
                    Revoke
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

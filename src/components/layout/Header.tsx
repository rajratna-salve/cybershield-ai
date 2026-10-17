import React, { useState, useEffect } from 'react';
import {
  Menu,
  Search,
  Bell,
  CheckCircle2,
  ShieldCheck,
  ChevronDown,
  LogOut,
} from 'lucide-react';
import type { PageId } from '../../types';
import { MOCK_ALERTS } from '../../data/mockData';
import { api } from '../../api/client';
import { useAuth } from '../../context/AuthContext';

interface HeaderProps {
  activePage: PageId;
  onToggleSidebar: () => void;
  onOpenNotifications: () => void;
  searchQuery: string;
  onSearchChange: (query: string) => void;
}

const PAGE_METADATA: Record<PageId, { title: string; category: string; description: string }> = {
  overview: {
    title: 'Overview Dashboard',
    category: 'Security Operations',
    description: 'Enterprise SIEM telemetry, active detections, and real-time response posture.',
  },
  events: {
    title: 'Security Events Ingestion',
    category: 'Security Operations',
    description: 'Raw & normalized security event log streams across all enterprise endpoints and network sensors.',
  },
  detection: {
    title: 'Threat Detection Engine',
    category: 'Detection & Analysis',
    description: 'Deterministic security rules, velocity thresholds, and MITRE ATT&CK technique mapping.',
  },
  intelligence: {
    title: 'Threat Intelligence (CTI)',
    category: 'Detection & Analysis',
    description: 'Global indicator feeds, adversary tracking, reputation lookups, and CVE vulnerability radar.',
  },
  incidents: {
    title: 'Incident Management & Triage',
    category: 'Response & Remediation',
    description: 'Active cybersecurity cases, forensic timelines, containment states, and analyst workflows.',
  },
  assistant: {
    title: 'AI Investigation Assistant',
    category: 'AI Security Copilot',
    description: 'Context-aware LLM analysis, MITRE correlation synthesis, and automated playbook drafting.',
  },
  alerts: {
    title: 'Real-Time Alert Dispatch',
    category: 'Response & Remediation',
    description: 'Critical notifications, escalation matrices, and external webhook integrations.',
  },
  reports: {
    title: 'Security & Compliance Reports',
    category: 'Governance & Audit',
    description: 'Executive SOC performance summaries, audit-ready ISO 27001 / SOC 2 posture reports.',
  },
  audit: {
    title: 'Immutable Audit Trail',
    category: 'Governance & Audit',
    description: 'Cryptographically hashed records of analyst decisions, API queries, and containment actions.',
  },
  team: {
    title: 'Team & Role-Based Access (RBAC)',
    category: 'Platform Administration',
    description: 'SOC roster, analyst permission tiers, multi-factor authentication, and API credentials.',
  },
  integrations: {
    title: 'Security Integrations Hub',
    category: 'Platform Administration',
    description: 'Connected telemetry connectors across AWS, CrowdStrike, Suricata, Okta, and Splunk.',
  },
  settings: {
    title: 'Platform Settings & Policies',
    category: 'Platform Administration',
    description: 'Retention windows, detection sensitivity parameters, and notification preferences.',
  },
};

export const Header: React.FC<HeaderProps> = ({
  activePage,
  onToggleSidebar,
  onOpenNotifications,
  searchQuery,
  onSearchChange,
}) => {
  const { user, logout } = useAuth();
  const [profileDropdownOpen, setProfileDropdownOpen] = useState(false);
  const [isBackendHealthy, setIsBackendHealthy] = useState<boolean | null>(null);
  const meta = PAGE_METADATA[activePage];
  const unreadAlertsCount = MOCK_ALERTS.filter((a) => a.status === 'dispatched').length;

  useEffect(() => {
    let isMounted = true;
    api
      .getHealth()
      .then((res) => {
        if (isMounted) setIsBackendHealthy(res.status === 'ok');
      })
      .catch(() => {
        if (isMounted) setIsBackendHealthy(false);
      });
    return () => {
      isMounted = false;
    };
  }, []);

  return (
    <header
      style={{
        height: 'var(--header-height)',
        backgroundColor: '#FFFFFF',
        borderBottom: '1px solid var(--border-color)',
        padding: '0 1.5rem',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        position: 'sticky',
        top: 0,
        zIndex: 30,
      }}
    >
      {/* Left: Mobile Toggle & Breadcrumbs */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
        <button
          onClick={onToggleSidebar}
          className="btn-icon mobile-menu-btn"
          aria-label="Toggle navigation menu"
          style={{ display: 'none' }}
        >
          <Menu size={18} />
        </button>

        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.725rem', color: 'var(--text-muted)' }}>
            <span>CyberShield</span>
            <span>/</span>
            <span>{meta.category}</span>
            <span>/</span>
            <span style={{ color: 'var(--color-primary)', fontWeight: 600 }}>{meta.title}</span>
          </div>
          <h2
            style={{
              fontSize: '1.05rem',
              fontWeight: 700,
              color: 'var(--text-main)',
              margin: '0.1rem 0 0 0',
              fontFamily: 'var(--font-display)',
            }}
          >
            {meta.title}
          </h2>
        </div>
      </div>

      {/* Right Controls: Search, Threat Status, Alerts, Profile */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
        {/* Global Search Bar */}
        <div style={{ width: '260px' }} className="header-search">
          <div className="input-with-icon">
            <span className="input-icon">
              <Search size={15} />
            </span>
            <input
              type="text"
              className="input"
              placeholder="Search IP, Hash, CVE, Rule..."
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              style={{
                height: '36px',
                fontSize: '0.8rem',
                backgroundColor: 'var(--bg-secondary)',
                borderRadius: 'var(--radius-full)',
              }}
            />
            <span
              style={{
                position: 'absolute',
                right: '0.65rem',
                fontSize: '0.65rem',
                fontWeight: 600,
                color: 'var(--text-muted)',
                backgroundColor: '#FFFFFF',
                border: '1px solid var(--border-color)',
                padding: '0.1rem 0.35rem',
                borderRadius: '4px',
              }}
            >
              Ctrl+K
            </span>
          </div>
        </div>

        {/* Operational Status Pill */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            padding: '0.35rem 0.75rem',
            borderRadius: 'var(--radius-full)',
            backgroundColor: isBackendHealthy === false ? '#FFFBEB' : '#F0FDF4',
            border: isBackendHealthy === false ? '1px solid #FEF3C7' : '1px solid #DCFCE7',
            fontSize: '0.725rem',
            fontWeight: 600,
            color: isBackendHealthy === false ? '#D97706' : '#16A34A',
          }}
          className="header-status-pill"
          title={isBackendHealthy === false ? 'FastAPI backend unreachable' : 'FastAPI + SQLite operational'}
        >
          <span
            style={{
              width: '6px',
              height: '6px',
              borderRadius: '50%',
              backgroundColor: isBackendHealthy === false ? '#D97706' : '#16A34A',
              boxShadow:
                isBackendHealthy === false
                  ? '0 0 0 2px rgba(217, 119, 6, 0.2)'
                  : '0 0 0 2px rgba(22, 163, 74, 0.2)',
            }}
          />
          <span>{isBackendHealthy === false ? 'API Offline' : 'SOC Operational'}</span>
        </div>

        {/* Notification Bell */}
        <button
          onClick={onOpenNotifications}
          className="btn-icon"
          style={{ position: 'relative' }}
          title="Security Alerts Dispatch"
        >
          <Bell size={17} />
          {unreadAlertsCount > 0 && (
            <span
              style={{
                position: 'absolute',
                top: '-2px',
                right: '-2px',
                width: '18px',
                height: '18px',
                backgroundColor: 'var(--severity-critical)',
                color: '#FFFFFF',
                fontSize: '0.65rem',
                fontWeight: 700,
                borderRadius: '50%',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                border: '2px solid #FFFFFF',
              }}
            >
              {unreadAlertsCount}
            </span>
          )}
        </button>

        {/* User Identity Preview Dropdown Area */}
        <div style={{ position: 'relative' }}>
          <button
            onClick={() => setProfileDropdownOpen(!profileDropdownOpen)}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.65rem',
              padding: '0.3rem 0.65rem',
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--border-color)',
              background: '#FFFFFF',
              cursor: 'pointer',
              transition: 'background var(--transition-fast)',
            }}
            onMouseEnter={(e) => (e.currentTarget.style.backgroundColor = 'var(--bg-hover)')}
            onMouseLeave={(e) => (e.currentTarget.style.backgroundColor = '#FFFFFF')}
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
              {(user?.fullName || user?.username || 'R').charAt(0).toUpperCase()}
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', textAlign: 'left' }} className="header-user-text">
              <span style={{ fontSize: '0.775rem', fontWeight: 600, color: 'var(--text-main)', lineHeight: 1.2 }}>
                {user?.fullName || user?.username || 'Rajratna'}
              </span>
              <span style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                {user?.role || 'Project Owner'}
              </span>
            </div>
            <ChevronDown size={14} color="var(--text-secondary)" />
          </button>

          {/* Profile Dropdown Menu */}
          {profileDropdownOpen && (
            <div
              className="card"
              style={{
                position: 'absolute',
                right: 0,
                top: 'calc(100% + 6px)',
                width: '240px',
                padding: '0.5rem',
                boxShadow: 'var(--shadow-lg)',
                zIndex: 60,
              }}
              onClick={() => setProfileDropdownOpen(false)}
            >
              <div style={{ padding: '0.5rem', borderBottom: '1px solid var(--border-color)', marginBottom: '0.35rem' }}>
                <div style={{ fontSize: '0.8rem', fontWeight: 700 }}>
                  {user?.fullName || user?.username || 'Rajratna'}
                </div>
                <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                  {user?.email || 'rajratna@corp.local'}
                </div>
                <div style={{ fontSize: '0.725rem', color: 'var(--color-primary)', fontWeight: 600, marginTop: '0.15rem' }}>
                  Role: {user?.role || 'Project Owner'}
                </div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.4rem 0.5rem', fontSize: '0.775rem', color: 'var(--text-secondary)' }}>
                  <ShieldCheck size={14} color="var(--color-primary)" />
                  <span>Hardware MFA Enforced</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.4rem 0.5rem', fontSize: '0.775rem', color: 'var(--text-secondary)' }}>
                  <CheckCircle2 size={14} color="#16A34A" />
                  <span>Session Key: Valid (JWT)</span>
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setProfileDropdownOpen(false);
                    logout();
                  }}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                    width: '100%',
                    padding: '0.45rem 0.5rem',
                    borderRadius: 'var(--radius-sm)',
                    border: 'none',
                    background: 'none',
                    cursor: 'pointer',
                    color: '#DC2626',
                    fontSize: '0.775rem',
                    fontWeight: 600,
                    marginTop: '0.35rem',
                    borderTop: '1px solid var(--border-color)',
                    textAlign: 'left',
                  }}
                  onMouseEnter={(e) => (e.currentTarget.style.backgroundColor = '#FEF2F2')}
                  onMouseLeave={(e) => (e.currentTarget.style.backgroundColor = 'transparent')}
                >
                  <LogOut size={14} />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};

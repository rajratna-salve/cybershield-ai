import React, { useState, useEffect } from 'react';
import {
  Menu,
  Search,
  Bell,
  CheckCircle2,
  ShieldCheck,
  ChevronDown,
  LogOut,
  Sun,
  Moon,
} from 'lucide-react';
import type { PageId } from '../../types';
import { normalizeUserRole } from '../../types';
import { api } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { useNotifications } from '../../context/useNotifications';
import { useTheme } from '../../context/useTheme';
import { getSearchShortcutLabel } from '../common/globalSearchStore';

interface HeaderProps {
  activePage: PageId;
  onToggleSidebar: () => void;
  onOpenNotifications: () => void;
  onOpenSearch: () => void;
}

const PAGE_METADATA: Record<PageId, { title: string; category: string; description: string }> = {
  overview: {
    title: 'Overview Dashboard',
    category: 'Monitor',
    description: 'Enterprise SIEM telemetry, active detections, and real-time response posture.',
  },
  events: {
    title: 'Security Events',
    category: 'Monitor',
    description: 'Raw and normalized security event log streams across endpoints and network sensors.',
  },
  alerts: {
    title: 'Alert Dispatch',
    category: 'Monitor',
    description: 'Critical notifications, escalation queues, and alert acknowledgment status.',
  },
  incidents: {
    title: 'Incident Management',
    category: 'Investigate',
    description: 'Active cybersecurity cases, forensic timelines, containment states, and analyst workflows.',
  },
  detection: {
    title: 'Threat Detection',
    category: 'Investigate',
    description: 'Deterministic security rules, velocity thresholds, and MITRE ATT&CK technique mapping.',
  },
  intelligence: {
    title: 'Threat Intelligence',
    category: 'Investigate',
    description: 'Global indicator feeds, adversary context, reputation lookups, and IOC blocking.',
  },
  assistant: {
    title: 'AI Investigation Assistant',
    category: 'Investigate',
    description: 'Rule-based SOC triage analysis, MITRE correlation, and playbook recommendations from backend records.',
  },
  reports: {
    title: 'Security Reports',
    category: 'Govern',
    description: 'Executive SOC performance summaries and audit-ready compliance posture reports.',
  },
  audit: {
    title: 'Audit Logs',
    category: 'Govern',
    description: 'Cryptographically hashed records of analyst decisions, API queries, and containment actions.',
  },
  team: {
    title: 'Team & Access',
    category: 'Admin',
    description: 'SOC roster, analyst permission tiers, role-based access control, and JWT session credentials.',
  },
  integrations: {
    title: 'Integrations',
    category: 'Admin',
    description: 'Configured telemetry connectors across cloud, endpoint, network, and identity sources.',
  },
  settings: {
    title: 'Settings',
    category: 'Admin',
    description: 'Theme preferences, persisted workspace defaults, and platform policy transparency.',
  },
};

export const Header: React.FC<HeaderProps> = ({
  activePage,
  onToggleSidebar,
  onOpenNotifications,
  onOpenSearch,
}) => {
  const { user, logout } = useAuth();
  const { unreadCount, hasLoaded: notificationsLoaded, error: notificationsError } = useNotifications();
  const { resolvedTheme, setPreference } = useTheme();
  const [profileDropdownOpen, setProfileDropdownOpen] = useState(false);
  const [isBackendHealthy, setIsBackendHealthy] = useState<boolean | null>(null);
  const meta = PAGE_METADATA[activePage];
  const unreadAlertsCount = notificationsLoaded && !notificationsError ? unreadCount : 0;
  const shortcutLabel = getSearchShortcutLabel();
  const normalizedRoleLabel = normalizeUserRole(user?.role).replace('_', ' ').toUpperCase();
  const isDark = resolvedTheme === 'dark';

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
        backgroundColor: 'var(--bg-main)',
        borderBottom: '1px solid var(--border-color)',
        padding: '0 1.5rem',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        position: 'sticky',
        top: 0,
        zIndex: 30,
        transition: 'background-color 200ms ease, border-color 200ms ease',
      }}
    >
      {/* Left: Mobile Toggle & Breadcrumbs */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', minWidth: 0 }}>
        <button
          type="button"
          onClick={onToggleSidebar}
          className="btn-icon mobile-menu-btn"
          aria-label="Toggle navigation menu"
          style={{ display: 'none' }}
        >
          <Menu size={18} />
        </button>

        <div style={{ minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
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
              margin: '0.05rem 0 0 0',
              fontFamily: 'var(--font-display)',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
            }}
          >
            {meta.title}
          </h2>
        </div>
      </div>

      {/* Right Controls: Search, Status, Theme Switch, Alerts, Profile */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexShrink: 0 }}>
        {/* Global Search Trigger */}
        <div style={{ width: '248px' }} className="header-search">
          <button
            type="button"
            onClick={onOpenSearch}
            aria-label={`Open global search (${shortcutLabel})`}
            style={{
              width: '100%',
              height: '36px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.5rem',
              padding: '0 0.65rem 0 0.85rem',
              backgroundColor: 'var(--bg-secondary)',
              border: '1px solid var(--border-color)',
              borderRadius: 'var(--radius-full)',
              color: 'var(--text-secondary)',
              fontSize: '0.8rem',
              cursor: 'pointer',
              fontFamily: 'var(--font-sans)',
              transition: 'border-color var(--transition-fast), background-color var(--transition-fast)',
            }}
            onMouseEnter={(e) => {
              e.currentTarget.style.borderColor = 'var(--color-primary-border)';
              e.currentTarget.style.backgroundColor = 'var(--bg-hover)';
            }}
            onMouseLeave={(e) => {
              e.currentTarget.style.borderColor = 'var(--border-color)';
              e.currentTarget.style.backgroundColor = 'var(--bg-secondary)';
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem', minWidth: 0 }}>
              <Search size={15} color="var(--text-muted)" />
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                Search incidents, events...
              </span>
            </span>
            <kbd
              style={{
                fontSize: '0.65rem',
                fontWeight: 600,
                color: 'var(--text-muted)',
                backgroundColor: 'var(--bg-main)',
                border: '1px solid var(--border-color)',
                padding: '0.1rem 0.35rem',
                borderRadius: '4px',
                flexShrink: 0,
              }}
            >
              {shortcutLabel}
            </kbd>
          </button>
        </div>

        {/* Mobile Global Search Button */}
        <button
          type="button"
          onClick={onOpenSearch}
          className="btn-icon mobile-search-btn"
          aria-label="Open global search"
          title={`Global Search (${shortcutLabel})`}
          style={{ display: 'none' }}
        >
          <Search size={17} />
        </button>

        {/* Operational Status Pill */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            padding: '0.35rem 0.72rem',
            borderRadius: 'var(--radius-full)',
            backgroundColor: isBackendHealthy === false ? 'var(--color-warning-bg)' : 'var(--color-success-bg)',
            border: isBackendHealthy === false ? '1px solid var(--color-warning-border)' : '1px solid var(--color-success-border)',
            fontSize: '0.72rem',
            fontWeight: 600,
            color: isBackendHealthy === false ? 'var(--color-warning)' : 'var(--color-success)',
          }}
          className="header-status-pill"
          title={isBackendHealthy === false ? 'FastAPI backend unreachable' : 'FastAPI + SQLite operational'}
        >
          <span
            style={{
              width: '6px',
              height: '6px',
              borderRadius: '50%',
              backgroundColor: isBackendHealthy === false ? 'var(--color-warning)' : 'var(--color-success)',
              boxShadow:
                isBackendHealthy === false
                  ? '0 0 0 2px var(--color-warning-bg)'
                  : '0 0 0 2px var(--color-success-bg)',
            }}
          />
          <span>{isBackendHealthy === false ? 'API Offline' : 'SOC Operational'}</span>
        </div>

        {/* Light / Dark Theme Toggle */}
        <button
          type="button"
          onClick={() => setPreference(isDark ? 'light' : 'dark')}
          className="btn-icon"
          aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
          aria-pressed={isDark}
          title={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
        >
          {isDark ? <Sun size={17} /> : <Moon size={17} />}
        </button>

        {/* Notification Bell */}
        <button
          type="button"
          onClick={onOpenNotifications}
          className="btn-icon"
          style={{ position: 'relative' }}
          aria-label="Open security alerts drawer"
          title="Security Alerts Dispatch"
        >
          <Bell size={17} />
          {unreadAlertsCount > 0 && (
            <span
              style={{
                position: 'absolute',
                top: '-3px',
                right: '-3px',
                minWidth: '18px',
                height: '18px',
                padding: '0 4px',
                backgroundColor: 'var(--severity-critical)',
                color: '#FFFFFF',
                fontSize: '0.65rem',
                fontWeight: 700,
                borderRadius: 'var(--radius-full)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                border: '2px solid var(--bg-main)',
              }}
            >
              {unreadAlertsCount}
            </span>
          )}
        </button>

        {/* User Identity Preview Dropdown Area */}
        <div style={{ position: 'relative' }}>
          <button
            type="button"
            onClick={() => setProfileDropdownOpen(!profileDropdownOpen)}
            aria-expanded={profileDropdownOpen}
            aria-haspopup="menu"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.55rem',
              padding: '0.28rem 0.6rem',
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--border-color)',
              background: 'var(--bg-main)',
              cursor: 'pointer',
              transition: 'background var(--transition-fast)',
            }}
            onMouseEnter={(e) => (e.currentTarget.style.backgroundColor = 'var(--bg-hover)')}
            onMouseLeave={(e) => (e.currentTarget.style.backgroundColor = 'var(--bg-main)')}
          >
            <div
              style={{
                width: '28px',
                height: '28px',
                borderRadius: '50%',
                backgroundColor: 'var(--color-primary-light)',
                color: 'var(--color-primary)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontWeight: 700,
                fontSize: '0.725rem',
                border: '1px solid var(--color-primary-border)',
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
              role="menu"
              style={{
                position: 'absolute',
                right: 0,
                top: 'calc(100% + 6px)',
                width: '240px',
                padding: '0.5rem',
                boxShadow: 'var(--shadow-lg)',
                zIndex: 60,
                backgroundColor: 'var(--bg-elevated)',
              }}
              onClick={() => setProfileDropdownOpen(false)}
            >
              <div style={{ padding: '0.5rem', borderBottom: '1px solid var(--border-color)', marginBottom: '0.35rem' }}>
                <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-main)' }}>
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
                  <span>RBAC Enforced ({normalizedRoleLabel})</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.4rem 0.5rem', fontSize: '0.775rem', color: 'var(--text-secondary)' }}>
                  <CheckCircle2 size={14} color="var(--color-success)" />
                  <span>Session Key: Valid (JWT + bcrypt)</span>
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
                    color: 'var(--color-danger)',
                    fontSize: '0.775rem',
                    fontWeight: 600,
                    marginTop: '0.35rem',
                    borderTop: '1px solid var(--border-color)',
                    textAlign: 'left',
                  }}
                  onMouseEnter={(e) => (e.currentTarget.style.backgroundColor = 'var(--color-danger-bg)')}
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

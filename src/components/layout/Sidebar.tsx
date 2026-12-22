import React from 'react';
import {
  LayoutDashboard,
  Activity,
  Crosshair,
  Globe2,
  AlertTriangle,
  Sparkles,
  Bell,
  FileText,
  ScrollText,
  Users,
  Layers,
  Settings,
  Shield,
  ChevronRight,
} from 'lucide-react';
import type { PageId } from '../../types';
import { useAuth } from '../../context/AuthContext';
import { useNotifications } from '../../context/useNotifications';


interface SidebarProps {
  activePage: PageId;
  onSelectPage: (page: PageId) => void;
  isOpen: boolean;
  onCloseMobile: () => void;
}

interface NavItem {
  id: PageId;
  label: string;
  icon: React.ElementType;
  badge?: string;
  badgeVariant?: 'critical' | 'high' | 'primary';
}

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onSelectPage,
  isOpen,
  onCloseMobile,
}) => {
  const { user, role } = useAuth();
  const { unreadCount, hasLoaded: notificationsLoaded, error: notificationsError } = useNotifications();
  const alertsBadge =
    notificationsLoaded && !notificationsError && unreadCount > 0
      ? String(unreadCount)
      : undefined;
  const mainNavItems: NavItem[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'events', label: 'Security Events', icon: Activity, badge: 'Live' },
    { id: 'detection', label: 'Threat Detection', icon: Crosshair },
    { id: 'intelligence', label: 'Threat Intelligence', icon: Globe2 },
    { id: 'incidents', label: 'Incidents', icon: AlertTriangle, badge: '7', badgeVariant: 'critical' },
    { id: 'assistant', label: 'AI Assistant', icon: Sparkles, badge: 'Copilot', badgeVariant: 'primary' },
    { id: 'alerts', label: 'Alerts', icon: Bell, badge: alertsBadge, badgeVariant: 'high' },
    { id: 'reports', label: 'Reports', icon: FileText },
    { id: 'audit', label: 'Audit Logs', icon: ScrollText },
  ];

  const manageNavItems: NavItem[] = [
    { id: 'team', label: 'Team & Access', icon: Users },
    { id: 'integrations', label: 'Integrations', icon: Layers },
    { id: 'settings', label: 'Settings', icon: Settings },
  ];

  const handleNavClick = (id: PageId) => {
    onSelectPage(id);
    onCloseMobile();
  };

  return (
    <>
      {/* Mobile Backdrop */}
      {isOpen && (
        <div
          onClick={onCloseMobile}
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(15, 23, 42, 0.4)',
            zIndex: 40,
            display: 'block',
          }}
          className="sidebar-backdrop"
        />
      )}

      <aside
        style={{
          width: 'var(--sidebar-width)',
          backgroundColor: '#FFFFFF',
          borderRight: '1px solid var(--border-color)',
          display: 'flex',
          flexDirection: 'column',
          position: 'fixed',
          top: 0,
          bottom: 0,
          left: 0,
          zIndex: 50,
          transform: isOpen ? 'translateX(0)' : undefined,
          transition: 'transform 200ms ease, width 200ms ease',
        }}
        className={`sidebar ${isOpen ? 'sidebar-open' : ''}`}
      >
        {/* Brand Header */}
        <div
          style={{
            height: 'var(--header-height)',
            padding: '0 1.25rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.75rem',
            borderBottom: '1px solid var(--border-color)',
          }}
        >
          <div
            style={{
              width: '36px',
              height: '36px',
              borderRadius: 'var(--radius-md)',
              background: 'linear-gradient(135deg, #2563EB 0%, #1D4ED8 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#FFFFFF',
              boxShadow: '0 2px 4px rgba(37, 99, 235, 0.3)',
              flexShrink: 0,
            }}
          >
            <Shield size={20} strokeWidth={2.4} />
          </div>

          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <span
                style={{
                  fontFamily: 'var(--font-display)',
                  fontWeight: 800,
                  fontSize: '1rem',
                  letterSpacing: '-0.02em',
                  color: 'var(--text-main)',
                }}
              >
                CyberShield
              </span>
              <span
                style={{
                  color: 'var(--color-primary)',
                  fontWeight: 800,
                  fontSize: '0.9rem',
                }}
              >
                AI
              </span>
            </div>
            <span
              style={{
                fontSize: '0.675rem',
                fontWeight: 600,
                color: 'var(--text-muted)',
                letterSpacing: '0.04em',
                textTransform: 'uppercase',
              }}
            >
              Detect · Analyze · Respond
            </span>
          </div>
        </div>

        {/* Navigation List */}
        <div
          style={{
            flex: 1,
            overflowY: 'auto',
            padding: '1rem 0.75rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '1.25rem',
          }}
        >
          {/* Main Section */}
          <div>
            <div
              style={{
                fontSize: '0.68rem',
                fontWeight: 700,
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                letterSpacing: '0.08em',
                padding: '0 0.5rem 0.5rem 0.5rem',
              }}
            >
              Security Operations
            </div>
            <nav style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
              {mainNavItems.map((item) => {
                const Icon = item.icon;
                const isActive = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleNavClick(item.id)}
                    style={{
                      width: '100%',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '0.55rem 0.75rem',
                      borderRadius: 'var(--radius-md)',
                      border: 'none',
                      background: isActive ? 'var(--color-primary-light)' : 'transparent',
                      color: isActive ? 'var(--color-primary)' : 'var(--text-secondary)',
                      fontFamily: 'var(--font-sans)',
                      fontSize: '0.84rem',
                      fontWeight: isActive ? 600 : 500,
                      cursor: 'pointer',
                      textAlign: 'left',
                      transition: 'all var(--transition-fast)',
                    }}
                    onMouseEnter={(e) => {
                      if (!isActive) {
                        e.currentTarget.style.backgroundColor = 'var(--bg-hover)';
                        e.currentTarget.style.color = 'var(--text-main)';
                      }
                    }}
                    onMouseLeave={(e) => {
                      if (!isActive) {
                        e.currentTarget.style.backgroundColor = 'transparent';
                        e.currentTarget.style.color = 'var(--text-secondary)';
                      }
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                      <Icon
                        size={17}
                        strokeWidth={isActive ? 2.3 : 1.9}
                        color={isActive ? 'var(--color-primary)' : 'currentColor'}
                      />
                      <span>{item.label}</span>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                      {item.badge && (
                        <span
                          style={{
                            fontSize: '0.65rem',
                            fontWeight: 700,
                            padding: '0.1rem 0.4rem',
                            borderRadius: 'var(--radius-full)',
                            backgroundColor:
                              item.badgeVariant === 'critical'
                                ? 'var(--severity-critical-bg)'
                                : item.badgeVariant === 'high'
                                ? 'var(--severity-high-bg)'
                                : item.badgeVariant === 'primary'
                                ? '#DBEAFE'
                                : 'var(--bg-secondary)',
                            color:
                              item.badgeVariant === 'critical'
                                ? 'var(--severity-critical)'
                                : item.badgeVariant === 'high'
                                ? 'var(--severity-high)'
                                : item.badgeVariant === 'primary'
                                ? 'var(--color-primary)'
                                : 'var(--text-secondary)',
                            border:
                              item.badgeVariant === 'critical'
                                ? '1px solid var(--severity-critical-border)'
                                : '1px solid var(--border-color)',
                          }}
                        >
                          {item.badge}
                        </span>
                      )}
                      {isActive && <ChevronRight size={14} color="var(--color-primary)" />}
                    </div>
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Platform / Administration Section */}
          <div>
            <div
              style={{
                fontSize: '0.68rem',
                fontWeight: 700,
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                letterSpacing: '0.08em',
                padding: '0 0.5rem 0.5rem 0.5rem',
              }}
            >
              Management
            </div>
            <nav style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
              {manageNavItems.map((item) => {
                const Icon = item.icon;
                const isActive = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleNavClick(item.id)}
                    style={{
                      width: '100%',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '0.55rem 0.75rem',
                      borderRadius: 'var(--radius-md)',
                      border: 'none',
                      background: isActive ? 'var(--color-primary-light)' : 'transparent',
                      color: isActive ? 'var(--color-primary)' : 'var(--text-secondary)',
                      fontFamily: 'var(--font-sans)',
                      fontSize: '0.84rem',
                      fontWeight: isActive ? 600 : 500,
                      cursor: 'pointer',
                      textAlign: 'left',
                      transition: 'all var(--transition-fast)',
                    }}
                    onMouseEnter={(e) => {
                      if (!isActive) {
                        e.currentTarget.style.backgroundColor = 'var(--bg-hover)';
                        e.currentTarget.style.color = 'var(--text-main)';
                      }
                    }}
                    onMouseLeave={(e) => {
                      if (!isActive) {
                        e.currentTarget.style.backgroundColor = 'transparent';
                        e.currentTarget.style.color = 'var(--text-secondary)';
                      }
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                      <Icon
                        size={17}
                        strokeWidth={isActive ? 2.3 : 1.9}
                        color={isActive ? 'var(--color-primary)' : 'currentColor'}
                      />
                      <span>{item.label}</span>
                    </div>
                    {isActive && <ChevronRight size={14} color="var(--color-primary)" />}
                  </button>
                );
              })}
            </nav>
          </div>
        </div>

        {/* Footer Identity Preview */}
        <div
          style={{
            padding: '0.85rem 1rem',
            borderTop: '1px solid var(--border-color)',
            backgroundColor: 'var(--bg-secondary)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.65rem',
          }}
        >
          <div
            style={{
              width: '32px',
              height: '32px',
              borderRadius: '50%',
              backgroundColor: role === 'admin' ? '#EEF2FF' : role === 'security_analyst' ? '#DBEAFE' : '#F1F5F9',
              color: role === 'admin' ? '#4F46E5' : role === 'security_analyst' ? 'var(--color-primary)' : '#475569',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontWeight: 700,
              fontSize: '0.75rem',
              border: role === 'admin' ? '1px solid #C7D2FE' : role === 'security_analyst' ? '1px solid var(--color-primary-border)' : '1px solid var(--border-color)',
            }}
          >
            {(user?.fullName || user?.username || 'R').charAt(0).toUpperCase()}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
            <span
              style={{
                fontSize: '0.785rem',
                fontWeight: 600,
                color: 'var(--text-main)',
                whiteSpace: 'nowrap',
                textOverflow: 'ellipsis',
                overflow: 'hidden',
              }}
            >
              {user?.fullName || user?.username || 'Rajratna'}
            </span>
            <span
              style={{
                fontSize: '0.685rem',
                color: role === 'admin' ? '#4F46E5' : 'var(--text-secondary)',
                fontWeight: role === 'admin' ? 600 : 500,
                whiteSpace: 'nowrap',
              }}
            >
              {role === 'admin' ? 'Administrator' : role === 'security_analyst' ? 'Security Analyst' : 'Viewer (Read-Only)'}
            </span>
          </div>
        </div>

      </aside>
    </>
  );
};

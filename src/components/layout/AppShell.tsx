import React, { useState, useEffect, lazy, Suspense } from 'react';
import { Sidebar } from './Sidebar';
import { Header } from './Header';
import { NotificationDrawer } from '../common/NotificationDrawer';
import { LoadingSpinner } from '../common/LoadingSpinner';
import { useAuth } from '../../context/AuthContext';
import { LoginPage } from '../../pages/LoginPage';
import type { PageId } from '../../types';

// Route-level lazy-loaded page modules for bundle splitting
const OverviewPage = lazy(() => import('../../pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const SecurityEventsPage = lazy(() => import('../../pages/SecurityEventsPage').then((m) => ({ default: m.SecurityEventsPage })));
const ThreatDetectionPage = lazy(() => import('../../pages/ThreatDetectionPage').then((m) => ({ default: m.ThreatDetectionPage })));
const ThreatIntelligencePage = lazy(() => import('../../pages/ThreatIntelligencePage').then((m) => ({ default: m.ThreatIntelligencePage })));
const IncidentsPage = lazy(() => import('../../pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage })));
const AIAssistantPage = lazy(() => import('../../pages/AIAssistantPage').then((m) => ({ default: m.AIAssistantPage })));
const AlertsPage = lazy(() => import('../../pages/AlertsPage').then((m) => ({ default: m.AlertsPage })));
const ReportsPage = lazy(() => import('../../pages/ReportsPage').then((m) => ({ default: m.ReportsPage })));
const AuditLogsPage = lazy(() => import('../../pages/AuditLogsPage').then((m) => ({ default: m.AuditLogsPage })));
const TeamAccessPage = lazy(() => import('../../pages/TeamAccessPage').then((m) => ({ default: m.TeamAccessPage })));
const IntegrationsPage = lazy(() => import('../../pages/IntegrationsPage').then((m) => ({ default: m.IntegrationsPage })));
const SettingsPage = lazy(() => import('../../pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));


export const AppShell: React.FC = () => {
  const { user, isLoading } = useAuth();
  const [activePage, setActivePage] = useState<PageId>('overview');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  // Global keyboard shortcut: Ctrl+K or Cmd+K
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        const searchInput = document.querySelector('.header-search input') as HTMLInputElement;
        if (searchInput) searchInput.focus();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  if (isLoading) {
    return (
      <div
        style={{
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          backgroundColor: 'var(--bg-secondary)',
        }}
      >
        <LoadingSpinner minHeight="100vh" message="Verifying CyberShield SOC security session..." />
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  const [incidentNavParams, setIncidentNavParams] = useState<{
    statusFilter?: string;
    incidentId?: string;
  } | null>(null);

  const handleNavigate = (page: PageId, options?: { statusFilter?: string; incidentId?: string }) => {
    if (page === 'incidents' && options) {
      setIncidentNavParams(options);
    } else {
      setIncidentNavParams(null);
    }
    setActivePage(page);
  };

  const renderActivePage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage onNavigate={handleNavigate} />;
      case 'events':
        return <SecurityEventsPage />;
      case 'detection':
        return <ThreatDetectionPage />;
      case 'intelligence':
        return <ThreatIntelligencePage />;
      case 'incidents':
        return (
          <IncidentsPage
            initialStatusFilter={incidentNavParams?.statusFilter}
            initialSelectedIncidentId={incidentNavParams?.incidentId}
            onClearNavParams={() => setIncidentNavParams(null)}
          />
        );
      case 'assistant':
        return <AIAssistantPage />;
      case 'alerts':
        return <AlertsPage />;
      case 'reports':
        return <ReportsPage />;
      case 'audit':
        return <AuditLogsPage />;
      case 'team':
        return <TeamAccessPage />;
      case 'integrations':
        return <IntegrationsPage />;
      case 'settings':
        return <SettingsPage />;
      default:
        return <OverviewPage onNavigate={handleNavigate} />;
    }
  };

  return (
    <div style={{ display: 'flex', minHeight: '100vh', backgroundColor: 'var(--bg-secondary)' }}>
      {/* Sidebar Navigation */}
      <Sidebar
        activePage={activePage}
        onSelectPage={(p) => handleNavigate(p)}
        isOpen={sidebarOpen}
        onCloseMobile={() => setSidebarOpen(false)}
      />

      {/* Main Content Area */}
      <div
        style={{
          flex: 1,
          marginLeft: 'var(--sidebar-width)',
          display: 'flex',
          flexDirection: 'column',
          minWidth: 0,
          transition: 'margin-left 200ms ease',
        }}
        className="app-main-wrapper"
      >
        {/* Sticky Header */}
        <Header
          activePage={activePage}
          onToggleSidebar={() => setSidebarOpen(!sidebarOpen)}
          onOpenNotifications={() => setNotificationsOpen(true)}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
        />

        {/* Content Body */}
        <main
          style={{
            flex: 1,
            padding: '1.5rem',
            maxWidth: '1600px',
            width: '100%',
            margin: '0 auto',
          }}
        >
          <Suspense fallback={<LoadingSpinner minHeight="50vh" message="Loading CyberShield SOC module..." />}>
            {renderActivePage()}
          </Suspense>
        </main>

      </div>

      {/* Slide-over Notifications Drawer */}
      <NotificationDrawer
        isOpen={notificationsOpen}
        onClose={() => setNotificationsOpen(false)}
        onNavigate={setActivePage}
      />
    </div>
  );
};

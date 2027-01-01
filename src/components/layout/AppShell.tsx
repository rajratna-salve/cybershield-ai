import React, { useState, useEffect, useMemo, useRef, useCallback, lazy, Suspense } from 'react';
import { Sidebar } from './Sidebar';
import { Header } from './Header';
import { NotificationDrawer } from '../common/NotificationDrawer';
import { CopilotDrawer } from '../common/CopilotDrawer';
import { GlobalSearchModal } from '../common/GlobalSearchModal';
import {
  createGlobalSearchController,
  createInitialGlobalSearchState,
  isGlobalSearchShortcut,
  type GlobalSearchState,
} from '../common/globalSearchStore';
import { LoadingSpinner } from '../common/LoadingSpinner';
import { api } from '../../api/client';
import { useAuth } from '../../context/AuthContext';
import { NotificationProvider } from '../../context/NotificationContext';
import { PreferencesProvider } from '../../context/PreferencesContext';
import { usePreferences } from '../../context/usePreferences';
import { LoginPage } from '../../pages/LoginPage';
import type { PageId } from '../../types';
import type { GlobalSearchItemApiResponse } from '../../types/api';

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

interface NavOptions {
  statusFilter?: string;
  incidentId?: string;
  searchTerm?: string;
}

const VALID_PAGE_IDS = new Set<PageId>([
  'overview',
  'events',
  'detection',
  'intelligence',
  'incidents',
  'assistant',
  'alerts',
  'reports',
  'audit',
  'team',
  'integrations',
  'settings',
]);

const AuthenticatedShell: React.FC = () => {
  const { preferences, hasLoaded: prefsLoaded } = usePreferences();
  const [activePage, setActivePage] = useState<PageId>('overview');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [incidentNavParams, setIncidentNavParams] = useState<{
    statusFilter?: string;
    incidentId?: string;
  } | null>(null);
  const [eventsSearchParam, setEventsSearchParam] = useState<string | undefined>(undefined);
  const [detectionSearchParam, setDetectionSearchParam] = useState<string | undefined>(undefined);
  const [alertsSearchParam, setAlertsSearchParam] = useState<string | undefined>(undefined);

  const hasManualNavRef = useRef(false);
  const appliedLandingPrefRef = useRef(false);

  // Apply persisted default landing page once on initial session load
  useEffect(() => {
    if (
      prefsLoaded &&
      preferences &&
      !appliedLandingPrefRef.current &&
      !hasManualNavRef.current
    ) {
      appliedLandingPrefRef.current = true;
      const target = preferences.default_landing_page as PageId;
      if (VALID_PAGE_IDS.has(target)) {
        setActivePage(target);
      }
    }
  }, [prefsLoaded, preferences]);

  // Global search state & controller
  const [searchState, setSearchState] = useState<GlobalSearchState>(() =>
    createInitialGlobalSearchState()
  );
  const searchStateRef = useRef(searchState);
  useEffect(() => {
    searchStateRef.current = searchState;
  }, [searchState]);

  const searchController = useMemo(
    () =>
      createGlobalSearchController({
        apiPort: api,
        getState: () => searchStateRef.current,
        setState: setSearchState,
      }),
    []
  );

  useEffect(() => {
    return () => {
      searchController.dispose();
    };
  }, [searchController]);

  // Global keyboard shortcut: Ctrl+K (Windows/Linux) or Cmd+K (macOS)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (isGlobalSearchShortcut(e)) {
        e.preventDefault();
        searchController.toggle();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [searchController]);

  const handleNavigate = useCallback((page: PageId, options?: NavOptions) => {
    hasManualNavRef.current = true;
    if (page === 'incidents' && (options?.statusFilter || options?.incidentId)) {
      setIncidentNavParams({
        statusFilter: options.statusFilter,
        incidentId: options.incidentId,
      });
    } else {
      setIncidentNavParams(null);
    }

    setEventsSearchParam(page === 'events' ? options?.searchTerm : undefined);
    setDetectionSearchParam(page === 'detection' ? options?.searchTerm : undefined);
    setAlertsSearchParam(page === 'alerts' ? options?.searchTerm : undefined);
    setActivePage(page);
  }, []);

  const handleSelectSearchResult = useCallback(
    (item: GlobalSearchItemApiResponse) => {
      searchController.close();
      if (item.entity_type === 'incident') {
        handleNavigate('incidents', { incidentId: item.id });
        return;
      }
      if (item.entity_type === 'event') {
        const queryHint =
          (typeof item.metadata?.source_ip === 'string' && item.metadata.source_ip) ||
          item.title;
        handleNavigate('events', { searchTerm: queryHint });
        return;
      }
      if (item.entity_type === 'alert') {
        const queryHint =
          (typeof item.metadata?.target_asset === 'string' && item.metadata.target_asset) ||
          item.title;
        handleNavigate('alerts', { searchTerm: queryHint });
        return;
      }
      if (item.entity_type === 'rule') {
        const queryHint =
          (typeof item.metadata?.code === 'string' && item.metadata.code) || item.title;
        handleNavigate('detection', { searchTerm: queryHint });
        return;
      }
      if (VALID_PAGE_IDS.has(item.target_page as PageId)) {
        handleNavigate(item.target_page as PageId);
      }
    },
    [handleNavigate, searchController]
  );

  const renderActivePage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage onNavigate={handleNavigate} />;
      case 'events':
        return (
          <SecurityEventsPage
            initialSearchTerm={eventsSearchParam}
            defaultPageSize={preferences?.events_page_size ?? 25}
            defaultAutoRefresh={preferences?.auto_refresh_events ?? true}
            onClearNavParams={() => setEventsSearchParam(undefined)}
          />
        );
      case 'detection':
        return (
          <ThreatDetectionPage
            initialSearchTerm={detectionSearchParam}
            onClearNavParams={() => setDetectionSearchParam(undefined)}
          />
        );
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
        return (
          <AlertsPage
            initialSearchTerm={alertsSearchParam}
            onClearNavParams={() => setAlertsSearchParam(undefined)}
          />
        );
      case 'reports':
        return (
          <ReportsPage
            defaultReportFormat={preferences?.default_report_format ?? 'html'}
          />
        );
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
    <div
      className={preferences?.compact_tables ? 'compact-tables' : undefined}
      style={{ display: 'flex', minHeight: '100vh', backgroundColor: 'var(--bg-secondary)' }}
    >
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
          onOpenSearch={() => searchController.open()}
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

      {/* Global Search Dialog (Ctrl+K / Cmd+K) */}
      <GlobalSearchModal
        state={searchState}
        controller={searchController}
        onSelectResult={handleSelectSearchResult}
      />

      {/* Slide-over Notifications Drawer */}
      <NotificationDrawer
        isOpen={notificationsOpen}
        onClose={() => setNotificationsOpen(false)}
        onNavigate={handleNavigate}
      />

      {/* Global SOC Copilot Floating Trigger & Drawer */}
      <CopilotDrawer onNavigate={handleNavigate} />
    </div>
  );
};

export const AppShell: React.FC = () => {
  const { user, isLoading } = useAuth();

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

  return (
    <NotificationProvider key={`notif-${user.id}`}>
      <PreferencesProvider key={`prefs-${user.id}`}>
        <AuthenticatedShell />
      </PreferencesProvider>
    </NotificationProvider>
  );
};

import React, { useState, useEffect } from 'react';
import {
  Sliders,
  Sun,
  CheckCircle2,
  Save,
  AlertCircle,
  Loader2,
  Shield,
  LayoutDashboard,
  RotateCcw,
} from 'lucide-react';
import { DemoNotice } from '../components/common/DemoNotice';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { useAuth } from '../context/AuthContext';
import { usePreferences } from '../context/usePreferences';
import { DEFAULT_USER_PREFERENCES } from '../context/preferencesStore';
import type {
  PreferredLandingPage,
  PreferredTimezone,
  UserPreferencesUpdatePayload,
} from '../types/api';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const {
    preferences,
    isLoading,
    hasLoaded,
    loadError,
    isSaving,
    saveError,
    saveSuccess,
    reloadPreferences,
    savePreferences,
    clearSaveFeedback,
  } = usePreferences();

  const [landingPage, setLandingPage] = useState<PreferredLandingPage>(
    DEFAULT_USER_PREFERENCES.default_landing_page
  );
  const [eventsPageSize, setEventsPageSize] = useState<10 | 25 | 50 | 100>(
    DEFAULT_USER_PREFERENCES.events_page_size as 10 | 25 | 50 | 100
  );
  const [timezone, setTimezone] = useState<PreferredTimezone | string>(
    DEFAULT_USER_PREFERENCES.timezone
  );
  const [defaultReportFormat, setDefaultReportFormat] = useState<'json' | 'csv' | 'html'>(
    DEFAULT_USER_PREFERENCES.default_report_format
  );
  const [alertMinSeverity, setAlertMinSeverity] = useState<
    'critical' | 'high' | 'medium' | 'low'
  >(DEFAULT_USER_PREFERENCES.alert_min_severity);
  const [compactTables, setCompactTables] = useState<boolean>(
    DEFAULT_USER_PREFERENCES.compact_tables
  );
  const [autoRefreshEvents, setAutoRefreshEvents] = useState<boolean>(
    DEFAULT_USER_PREFERENCES.auto_refresh_events
  );

  // Sync local form fields from persisted backend preferences
  useEffect(() => {
    if (preferences) {
      setLandingPage(preferences.default_landing_page);
      setEventsPageSize(preferences.events_page_size as 10 | 25 | 50 | 100);
      setTimezone(preferences.timezone);
      setDefaultReportFormat(preferences.default_report_format);
      setAlertMinSeverity(preferences.alert_min_severity);
      setCompactTables(preferences.compact_tables);
      setAutoRefreshEvents(preferences.auto_refresh_events);
    }
  }, [preferences]);

  const markDirty = () => {
    clearSaveFeedback();
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload: UserPreferencesUpdatePayload = {
      default_landing_page: landingPage,
      events_page_size: eventsPageSize,
      timezone,
      default_report_format: defaultReportFormat,
      alert_min_severity: alertMinSeverity,
      compact_tables: compactTables,
      auto_refresh_events: autoRefreshEvents,
    };
    await savePreferences(payload);
  };

  if (isLoading && !hasLoaded) {
    return (
      <LoadingSpinner message="Loading persisted user workspace preferences from SQLite..." />
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="User workspace preferences below are persisted per authenticated account in SQLite (/api/settings/preferences). Operational engine behaviors that are non-configurable in this single-node build are documented explicitly." />

      {loadError && !preferences && (
        <ErrorMessage
          title="Unable to Load Saved Preferences"
          message={loadError}
          onRetry={() => void reloadPreferences()}
        />
      )}

      {saveSuccess && (
        <div
          role="status"
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: '#F0FDF4',
            border: '1px solid #DCFCE7',
            borderRadius: 'var(--radius-md)',
            color: '#16A34A',
            fontSize: '0.825rem',
            fontWeight: 600,
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <CheckCircle2 size={16} />
          <span>
            Workspace preferences saved to SQLite for @{user?.username || 'current user'}. Changes persist across page refreshes and logins.
          </span>
        </div>
      )}

      {saveError && (
        <div
          role="alert"
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: '#FEF2F2',
            border: '1px solid #FECACA',
            borderRadius: 'var(--radius-md)',
            color: '#991B1B',
            fontSize: '0.825rem',
            fontWeight: 600,
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <AlertCircle size={16} />
          <span>Save failed: {saveError}</span>
        </div>
      )}

      <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        {/* Persisted Workspace & Console Preferences */}
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <LayoutDashboard size={18} color="var(--color-primary)" />
                <span>Analyst Workspace Preferences</span>
              </div>
              <div className="card-subtitle">
                Scoped strictly to authenticated account @{user?.username || 'operator'} and stored in SQLite
              </div>
            </div>
            {preferences?.updated_at && (
              <span className="badge badge-neutral" style={{ fontSize: '0.7rem' }}>
                Last saved: {new Date(preferences.updated_at).toLocaleString()}
              </span>
            )}
          </div>

          <div className="grid-2" style={{ gap: '1rem' }}>
            <div>
              <label
                htmlFor="pref-landing-page"
                style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}
              >
                Default Landing Page (On Sign-In / Refresh)
              </label>
              <select
                id="pref-landing-page"
                className="select"
                value={landingPage}
                onChange={(e) => {
                  setLandingPage(e.target.value as PreferredLandingPage);
                  markDirty();
                }}
                disabled={isSaving}
              >
                <option value="overview">Overview Dashboard</option>
                <option value="incidents">Incidents & Triage</option>
                <option value="events">Security Events Stream</option>
                <option value="alerts">Real-Time Alert Dispatch</option>
                <option value="detection">Threat Detection Rules</option>
                <option value="intelligence">Threat Intelligence (CTI)</option>
                <option value="reports">SOC Metrics & Reports</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="pref-timezone"
                style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}
              >
                Preferred Display Timezone
              </label>
              <select
                id="pref-timezone"
                className="select"
                value={timezone}
                onChange={(e) => {
                  setTimezone(e.target.value);
                  markDirty();
                }}
                disabled={isSaving}
              >
                <option value="UTC">UTC (Coordinated Universal Time)</option>
                <option value="America/New_York">America/New_York (ET)</option>
                <option value="America/Los_Angeles">America/Los_Angeles (PT)</option>
                <option value="Europe/London">Europe/London (GMT/BST)</option>
                <option value="Asia/Kolkata">Asia/Kolkata (IST)</option>
                <option value="Asia/Tokyo">Asia/Tokyo (JST)</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="pref-events-page-size"
                style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}
              >
                Security Events Table Page Size
              </label>
              <select
                id="pref-events-page-size"
                className="select"
                value={eventsPageSize}
                onChange={(e) => {
                  setEventsPageSize(Number(e.target.value) as 10 | 25 | 50 | 100);
                  markDirty();
                }}
                disabled={isSaving}
              >
                <option value={10}>10 rows per page</option>
                <option value={25}>25 rows per page (Default)</option>
                <option value={50}>50 rows per page</option>
                <option value={100}>100 rows per page</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="pref-report-format"
                style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}
              >
                Default SOC Report Export Format
              </label>
              <select
                id="pref-report-format"
                className="select"
                value={defaultReportFormat}
                onChange={(e) => {
                  setDefaultReportFormat(e.target.value as 'json' | 'csv' | 'html');
                  markDirty();
                }}
                disabled={isSaving}
              >
                <option value="html">HTML Report</option>
                <option value="json">JSON Evidence Export</option>
                <option value="csv">CSV Tabular Export</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="pref-alert-severity"
                style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}
              >
                Preferred Alert Triage Threshold
              </label>
              <select
                id="pref-alert-severity"
                className="select"
                value={alertMinSeverity}
                onChange={(e) => {
                  setAlertMinSeverity(e.target.value as 'critical' | 'high' | 'medium' | 'low');
                  markDirty();
                }}
                disabled={isSaving}
              >
                <option value="low">All Severities (Low and above)</option>
                <option value="medium">Medium and above</option>
                <option value="high">High and Critical only</option>
                <option value="critical">Critical only</option>
              </select>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', justifyContent: 'center' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', cursor: 'pointer', fontSize: '0.825rem', fontWeight: 500 }}>
                <input
                  type="checkbox"
                  id="pref-auto-refresh"
                  checked={autoRefreshEvents}
                  onChange={(e) => {
                    setAutoRefreshEvents(e.target.checked);
                    markDirty();
                  }}
                  disabled={isSaving}
                  style={{ width: '17px', height: '17px', cursor: 'pointer' }}
                />
                <span>Enable 5-second live polling on Security Events page</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', cursor: 'pointer', fontSize: '0.825rem', fontWeight: 500 }}>
                <input
                  type="checkbox"
                  id="pref-compact-tables"
                  checked={compactTables}
                  onChange={(e) => {
                    setCompactTables(e.target.checked);
                    markDirty();
                  }}
                  disabled={isSaving}
                  style={{ width: '17px', height: '17px', cursor: 'pointer' }}
                />
                <span>Use compact row density for SOC data tables</span>
              </label>
            </div>
          </div>
        </div>

        {/* Save Actions Bar */}
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void reloadPreferences()}
            disabled={isSaving || isLoading}
          >
            <RotateCcw size={15} />
            <span>Reload Saved</span>
          </button>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={isSaving}
          >
            {isSaving ? (
              <>
                <Loader2 size={15} className="spin" />
                <span>Saving...</span>
              </>
            ) : (
              <>
                <Save size={15} />
                <span>Save Workspace Preferences</span>
              </>
            )}
          </button>
        </div>
      </form>

      {/* Architectural Operational Settings & Limitations (Transparent Read-Only Policy) */}
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <Sliders size={18} color="var(--severity-high)" />
              <span>Operational Engine & Security Controls (Read-Only Architecture Scope)</span>
            </div>
            <div className="card-subtitle">
              Accurate status of backend controls that cannot be safely toggled as per-user preferences
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div
            style={{
              padding: '0.85rem 1rem',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--bg-secondary)',
              border: '1px solid var(--border-color)',
              fontSize: '0.825rem',
              color: 'var(--text-secondary)',
              lineHeight: 1.55,
            }}
          >
            <div style={{ fontWeight: 700, color: 'var(--text-main)', marginBottom: '0.25rem', display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <Shield size={15} color="var(--color-primary)" />
              <span>Authentication & Session Enforcement</span>
            </div>
            Authenticated with bcrypt password hashing and HS256-signed JWT bearer tokens (24-hour expiry) with database-backed token revocation on sign-out. Hardware MFA / WebAuthn is not enforced in this deployment.
          </div>

          <div
            style={{
              padding: '0.85rem 1rem',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--bg-secondary)',
              border: '1px solid var(--border-color)',
              fontSize: '0.825rem',
              color: 'var(--text-secondary)',
              lineHeight: 1.55,
            }}
          >
            <div style={{ fontWeight: 700, color: 'var(--text-main)', marginBottom: '0.25rem' }}>
              Non-Configurable Infrastructure Controls (Current Limitations)
            </div>
            <ul style={{ margin: '0.25rem 0 0 1.2rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
              <li>
                <strong>Detection Evaluation Cadence:</strong> Rules execute synchronously during event ingestion (<code>POST /api/events/ingest</code>) rather than on a configurable background polling interval.
              </li>
              <li>
                <strong>Log Retention & Cold Archival:</strong> SQLite storage retains ingested events without automated TTL deletion or background cold compression daemons in this single-node build.
              </li>
              <li>
                <strong>Automated EDR Quarantine:</strong> Endpoint isolation is not executed automatically because no live EDR agent control plane is attached; containment states are tracked via analyst incident triage and playbook attestation.
              </li>
            </ul>
          </div>
        </div>
      </div>

      {/* Visual Brand & Strict Light Theme Policy */}
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <Sun size={18} color="var(--color-primary)" />
              <span>Display & Visual Identity Specification</span>
            </div>
            <div className="card-subtitle">
              Corporate brand guidelines for CyberShield AI — Detect. Analyze. Respond.
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div
            style={{
              padding: '0.85rem',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--bg-secondary)',
              border: '1px solid var(--border-color)',
              fontSize: '0.825rem',
              color: 'var(--text-secondary)',
              lineHeight: 1.5,
            }}
          >
            <strong style={{ color: 'var(--text-main)' }}>Design System Note:</strong> CyberShield AI is engineered strictly with an <strong>Enterprise Light Theme</strong>. Dark mode is intentionally excluded to ensure maximum visual contrast, readability of critical telemetry tables, and compliance with clinical high-clarity SOC workstation specifications.
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 600 }}>Active Palette:</span>
            <span className="badge badge-primary">Electric Blue (#2563EB)</span>
            <span className="badge badge-neutral">Pure White (#FFFFFF)</span>
            <span className="badge badge-neutral">Soft Slate (#F8FAFC)</span>
          </div>
        </div>
      </div>
    </div>
  );
};

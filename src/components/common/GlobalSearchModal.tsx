import React, { useEffect, useMemo, useRef } from 'react';
import {
  Search,
  X,
  AlertTriangle,
  Activity,
  Bell,
  Shield,
  ArrowRight,
  Loader2,
  Lock,
  RotateCcw,
} from 'lucide-react';
import { Badge } from './Badge';
import {
  getFlattenedSearchItems,
  getSearchShortcutLabel,
  MIN_SEARCH_QUERY_LENGTH,
  type GlobalSearchController,
  type GlobalSearchState,
} from './globalSearchStore';
import type { GlobalSearchItemApiResponse } from '../../types/api';

interface GlobalSearchModalProps {
  state: GlobalSearchState;
  controller: GlobalSearchController;
  onSelectResult: (item: GlobalSearchItemApiResponse) => void;
}

const GROUP_CONFIG: Array<{
  key: 'incidents' | 'events' | 'alerts' | 'detection_rules';
  label: string;
  entityIcon: React.ReactNode;
}> = [
  {
    key: 'incidents',
    label: 'Incidents',
    entityIcon: <AlertTriangle size={14} color="var(--severity-critical)" />,
  },
  {
    key: 'events',
    label: 'Security Events',
    entityIcon: <Activity size={14} color="var(--color-primary)" />,
  },
  {
    key: 'alerts',
    label: 'Alert Notifications',
    entityIcon: <Bell size={14} color="var(--severity-high)" />,
  },
  {
    key: 'detection_rules',
    label: 'Detection Rules',
    entityIcon: <Shield size={14} color="var(--accent-indigo)" />,
  },
];

export const GlobalSearchModal: React.FC<GlobalSearchModalProps> = ({
  state,
  controller,
  onSelectResult,
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const shortcutLabel = useMemo(() => getSearchShortcutLabel(), []);
  const flattened = useMemo(() => getFlattenedSearchItems(state.results), [state.results]);

  const indexedGroups = useMemo(() => {
    const groups: Array<{
      key: 'incidents' | 'events' | 'alerts' | 'detection_rules';
      label: string;
      entityIcon: React.ReactNode;
      entries: Array<{ item: GlobalSearchItemApiResponse; flatIndex: number }>;
    }> = [];
    let cursor = 0;
    for (const group of GROUP_CONFIG) {
      const rawItems = state.results?.[group.key] || [];
      if (rawItems.length === 0) continue;
      const entries = rawItems.map((item) => {
        const flatIndex = cursor;
        cursor += 1;
        return { item, flatIndex };
      });
      groups.push({ ...group, entries });
    }
    return groups;
  }, [state.results]);

  useEffect(() => {
    if (!state.isOpen) return;
    document.body.style.overflow = 'hidden';
    const timer = setTimeout(() => {
      inputRef.current?.focus();
      inputRef.current?.select();
    }, 0);
    return () => {
      clearTimeout(timer);
      document.body.style.overflow = 'auto';
    };
  }, [state.isOpen]);

  useEffect(() => {
    if (state.selectedIndex >= 0) {
      itemRefs.current[state.selectedIndex]?.scrollIntoView({ block: 'nearest' });
    }
  }, [state.selectedIndex]);

  if (!state.isOpen) return null;

  const trimmedQuery = state.query.trim();
  const showShortHint = trimmedQuery.length > 0 && trimmedQuery.length < MIN_SEARCH_QUERY_LENGTH;
  const showInitialHint = trimmedQuery.length === 0;
  const hasResults = Boolean(state.results && state.results.total_results > 0);
  const showEmpty =
    !state.isLoading &&
    !state.error &&
    trimmedQuery.length >= MIN_SEARCH_QUERY_LENGTH &&
    state.results !== null &&
    state.results.total_results === 0;

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      controller.close();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      controller.moveSelection(1);
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      controller.moveSelection(-1);
      return;
    }
    if (e.key === 'Enter') {
      const selected = controller.getSelectedItem();
      if (selected) {
        e.preventDefault();
        onSelectResult(selected);
      }
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Global Security Search"
      onClick={() => controller.close()}
      onKeyDown={handleKeyDown}
      style={{
        position: 'fixed',
        inset: 0,
        backgroundColor: 'var(--backdrop-bg)',
        backdropFilter: 'blur(3px)',
        zIndex: 9999,
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'center',
        padding: '4.5rem 1rem 1.5rem 1rem',
      }}
    >
      <div
        className="card"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: '100%',
          maxWidth: '680px',
          maxHeight: '80vh',
          padding: 0,
          display: 'flex',
          flexDirection: 'column',
          backgroundColor: 'var(--bg-main)',
          border: '1px solid var(--border-color)',
          boxShadow: 'var(--shadow-lg)',
          overflow: 'hidden',
        }}
      >
        {/* Search Input Bar */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.75rem',
            padding: '0.9rem 1.1rem',
            borderBottom: '1px solid var(--border-color)',
            backgroundColor: 'var(--bg-main)',
          }}
        >
          {state.isLoading ? (
            <Loader2 size={18} className="spin" color="var(--color-primary)" />
          ) : (
            <Search size={18} color="var(--color-primary)" />
          )}
          <input
            ref={inputRef}
            type="text"
            value={state.query}
            onChange={(e) => controller.setQuery(e.target.value)}
            placeholder="Search incidents, IP addresses, alerts, detection rules, MITRE IDs..."
            aria-label="Global search query"
            style={{
              flex: 1,
              border: 'none',
              outline: 'none',
              fontSize: '0.95rem',
              color: 'var(--text-main)',
              backgroundColor: 'transparent',
              fontFamily: 'var(--font-sans)',
            }}
          />
          {state.query && (
            <button
              type="button"
              onClick={() => {
                controller.setQuery('');
                inputRef.current?.focus();
              }}
              className="btn btn-ghost btn-sm"
              aria-label="Clear search query"
              style={{ padding: '0.2rem 0.4rem', fontSize: '0.725rem' }}
            >
              Clear
            </button>
          )}
          <button
            type="button"
            onClick={() => controller.close()}
            className="btn-icon"
            aria-label="Close global search"
            style={{ width: '30px', height: '30px', border: 'none' }}
          >
            <X size={16} />
          </button>
        </div>

        {/* Body */}
        <div style={{ overflowY: 'auto', padding: '0.75rem 1rem', maxHeight: '56vh' }}>
          {showInitialHint && (
            <div
              style={{
                padding: '1.75rem 1rem',
                textAlign: 'center',
                color: 'var(--text-secondary)',
                fontSize: '0.85rem',
              }}
            >
              <div style={{ fontWeight: 600, color: 'var(--text-main)', marginBottom: '0.35rem' }}>
                Search live SOC telemetry and entities
              </div>
              <div>
                Type at least 2 characters to search across incidents, security events, alert notifications, and detection rules.
              </div>
            </div>
          )}

          {showShortHint && (
            <div
              style={{
                padding: '1.5rem 1rem',
                textAlign: 'center',
                color: 'var(--text-secondary)',
                fontSize: '0.825rem',
              }}
            >
              Enter at least {MIN_SEARCH_QUERY_LENGTH} characters to query backend records.
            </div>
          )}

          {state.isLoading && trimmedQuery.length >= MIN_SEARCH_QUERY_LENGTH && !hasResults && (
            <div
              style={{
                padding: '1.75rem 1rem',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '0.6rem',
                color: 'var(--text-secondary)',
                fontSize: '0.85rem',
              }}
            >
              <Loader2 size={16} className="spin" color="var(--color-primary)" />
              <span>Searching CyberShield database for &ldquo;{trimmedQuery}&rdquo;...</span>
            </div>
          )}

          {state.error && (
            <div
              role="alert"
              style={{
                margin: '0.5rem 0',
                padding: '1rem',
                borderRadius: 'var(--radius-md)',
                backgroundColor: state.isUnauthorized ? 'var(--color-warning-bg)' : 'var(--color-danger-bg)',
                border: state.isUnauthorized ? '1px solid var(--color-warning-border)' : '1px solid var(--color-danger-border)',
                color: state.isUnauthorized ? 'var(--color-warning-text)' : 'var(--color-danger-text)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.75rem',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.825rem' }}>
                {state.isUnauthorized ? <Lock size={16} /> : <AlertTriangle size={16} />}
                <span>{state.error}</span>
              </div>
              {!state.isUnauthorized && (
                <button
                  type="button"
                  onClick={() => void controller.retry()}
                  className="btn btn-secondary btn-sm"
                >
                  <RotateCcw size={13} />
                  <span>Retry</span>
                </button>
              )}
            </div>
          )}

          {showEmpty && (
            <div
              style={{
                padding: '2rem 1rem',
                textAlign: 'center',
                color: 'var(--text-secondary)',
                fontSize: '0.85rem',
              }}
            >
              <div style={{ fontWeight: 600, color: 'var(--text-main)', marginBottom: '0.3rem' }}>
                No matching records found
              </div>
              <div>
                No incidents, security events, alerts, or detection rules matched &ldquo;{trimmedQuery}&rdquo;.
              </div>
            </div>
          )}

          {!state.error && hasResults && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
              {indexedGroups.map((group) => (
                <div key={group.key}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '0.25rem 0.5rem',
                      marginBottom: '0.25rem',
                      fontSize: '0.725rem',
                      fontWeight: 700,
                      textTransform: 'uppercase',
                      letterSpacing: '0.04em',
                      color: 'var(--text-muted)',
                    }}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
                      {group.entityIcon}
                      {group.label}
                    </span>
                    <span>{group.entries.length}</span>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                    {group.entries.map(({ item, flatIndex }) => {
                      const isSelected = flatIndex === state.selectedIndex;
                      const sev =
                        item.severity === 'critical' ||
                        item.severity === 'high' ||
                        item.severity === 'medium' ||
                        item.severity === 'low'
                          ? item.severity
                          : null;

                      return (
                        <button
                          key={`${item.entity_type}-${item.id}`}
                          ref={(el) => {
                            itemRefs.current[flatIndex] = el;
                          }}
                          type="button"
                          onMouseEnter={() => controller.setSelectedIndex(flatIndex)}
                          onClick={() => onSelectResult(item)}
                          style={{
                            width: '100%',
                            textAlign: 'left',
                            padding: '0.6rem 0.75rem',
                            borderRadius: 'var(--radius-md)',
                            border: isSelected
                              ? '1px solid var(--color-primary-border)'
                              : '1px solid transparent',
                            backgroundColor: isSelected ? 'var(--color-primary-light)' : 'var(--bg-main)',
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: '0.75rem',
                            transition: 'background-color 120ms ease',
                          }}
                        >
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.5rem',
                                marginBottom: '0.15rem',
                              }}
                            >
                              <span
                                style={{
                                  fontWeight: 600,
                                  fontSize: '0.85rem',
                                  color: 'var(--text-main)',
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                              >
                                {item.title}
                              </span>
                              {sev && <Badge variant={sev}>{sev}</Badge>}
                              {item.status && (
                                <span
                                  className="badge badge-neutral"
                                  style={{ fontSize: '0.675rem', padding: '0.1rem 0.45rem' }}
                                >
                                  {item.status}
                                </span>
                              )}
                            </div>
                            <div
                              style={{
                                fontSize: '0.75rem',
                                color: 'var(--text-secondary)',
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {item.subtitle}
                            </div>
                          </div>

                          <ArrowRight
                            size={15}
                            color={isSelected ? 'var(--color-primary)' : 'var(--text-muted)'}
                            style={{ flexShrink: 0 }}
                          />
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Footer keyboard hints */}
        <div
          style={{
            padding: '0.6rem 1rem',
            borderTop: '1px solid var(--border-color)',
            backgroundColor: 'var(--bg-secondary)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '0.725rem',
            color: 'var(--text-secondary)',
            flexWrap: 'wrap',
            gap: '0.5rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
            <span>
              <kbd style={kbdStyle}>↑</kbd> <kbd style={kbdStyle}>↓</kbd> Navigate
            </span>
            <span>
              <kbd style={kbdStyle}>Enter</kbd> Open
            </span>
            <span>
              <kbd style={kbdStyle}>Esc</kbd> Close
            </span>
          </div>
          <div>
            {state.results ? `${flattened.length} result${flattened.length === 1 ? '' : 's'}` : shortcutLabel}
          </div>
        </div>
      </div>
    </div>
  );
};

const kbdStyle: React.CSSProperties = {
  backgroundColor: 'var(--bg-main)',
  border: '1px solid var(--border-color)',
  borderRadius: '4px',
  padding: '0.05rem 0.35rem',
  fontSize: '0.675rem',
  fontWeight: 600,
  color: 'var(--text-main)',
};

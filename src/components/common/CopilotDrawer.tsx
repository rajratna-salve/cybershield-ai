import React, { useState, useEffect, useRef } from 'react';
import {
  Sparkles,
  X,
  Send,
  Bell,
  ArrowRight,
  Loader2,
  AlertCircle,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../../api/client';
import { useNotifications } from '../../context/useNotifications';
import type { PageId } from '../../types';
import type { AIQuickQueryResponse } from '../../types/api';

interface CopilotDrawerProps {
  onNavigate: (page: PageId) => void;
}

interface CopilotMessage {
  id: string;
  role: 'user' | 'assistant' | 'error';
  text: string;
  response?: AIQuickQueryResponse;
}

const SUGGESTED_PROMPTS = [
  'Summarize open critical incidents',
  'Top suspicious source IPs',
  'Recent brute force or auth failures',
  'Which detection rules fired most?',
];

export const CopilotDrawer: React.FC<CopilotDrawerProps> = ({ onNavigate }) => {
  const { unreadCount, hasLoaded: notificationsLoaded } = useNotifications();
  const [isOpen, setIsOpen] = useState(false);
  const [input, setInput] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [messages, setMessages] = useState<CopilotMessage[]>([]);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const drawerRef = useRef<HTMLElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const msgCounterRef = useRef(0);

  const nextId = (prefix: string) => {
    msgCounterRef.current += 1;
    return `${prefix}-${msgCounterRef.current}`;
  };

  useEffect(() => {
    if (!isOpen) return;
    const prevActive = document.activeElement as HTMLElement | null;
    const triggerEl = triggerRef.current;
    inputRef.current?.focus();

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setIsOpen(false);
        return;
      }
      if (e.key === 'Tab' && drawerRef.current) {
        const focusable = drawerRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
        );
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      if (triggerEl) {
        triggerEl.focus();
      } else {
        prevActive?.focus();
      }
    };
  }, [isOpen]);

  useEffect(() => {
    if (bodyRef.current) {
      bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
    }
  }, [messages, isLoading]);

  const submitQuery = async (rawQuery: string) => {
    const query = rawQuery.trim();
    if (!query || isLoading) return;

    const userMsg: CopilotMessage = {
      id: nextId('u'),
      role: 'user',
      text: query,
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setIsLoading(true);

    try {
      const res = await api.quickAiQuery({ query });
      setMessages((prev) => [
        ...prev,
        {
          id: nextId('a'),
          role: 'assistant',
          text: res.answer,
          response: res,
        },
      ]);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to reach backend SOC analysis endpoint.';
      setMessages((prev) => [
        ...prev,
        {
          id: nextId('e'),
          role: 'error',
          text: message,
        },
      ]);
    } finally {
      setIsLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void submitQuery(input);
  };

  return (
    <>
      {/* Floating Trigger Button */}
      {!isOpen && (
        <button
          ref={triggerRef}
          type="button"
          className="copilot-fab"
          onClick={() => setIsOpen(true)}
          aria-label="Open SOC Copilot panel"
          aria-expanded={isOpen}
          title="Open SOC Copilot (rule-based backend analysis)"
        >
          <Sparkles size={17} />
          <span className="copilot-fab-label">SOC Copilot</span>
        </button>
      )}

      {/* Slide-over Backdrop & Drawer */}
      {isOpen && (
        <>
          <div
            className="copilot-drawer-backdrop"
            onClick={() => setIsOpen(false)}
            aria-hidden="true"
          />
          <aside
            ref={drawerRef}
            className="copilot-drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Global SOC Copilot"
          >
            {/* Header */}
            <div
              style={{
                padding: '1rem 1.25rem',
                borderBottom: '1px solid var(--border-color)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                backgroundColor: 'var(--bg-main)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <div
                  style={{
                    width: '32px',
                    height: '32px',
                    borderRadius: 'var(--radius-md)',
                    backgroundColor: 'var(--color-primary-light)',
                    color: 'var(--color-primary)',
                    border: '1px solid var(--color-primary-border)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                >
                  <Sparkles size={16} />
                </div>
                <div>
                  <div
                    style={{
                      fontSize: '0.92rem',
                      fontWeight: 700,
                      color: 'var(--text-main)',
                      fontFamily: 'var(--font-display)',
                    }}
                  >
                    SOC Copilot
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                    Rule-based backend analysis (no external LLM)
                  </div>
                </div>
              </div>

              <button
                type="button"
                className="btn-icon"
                onClick={() => setIsOpen(false)}
                aria-label="Close SOC Copilot panel"
                style={{ width: '32px', height: '32px' }}
              >
                <X size={16} />
              </button>
            </div>

            {/* Active Alert Context Strip */}
            {notificationsLoaded && unreadCount > 0 && (
              <div
                style={{
                  padding: '0.55rem 1.25rem',
                  backgroundColor: 'var(--severity-high-bg)',
                  borderBottom: '1px solid var(--severity-high-border)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '0.5rem',
                  fontSize: '0.75rem',
                  color: 'var(--severity-high)',
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontWeight: 600 }}>
                  <Bell size={13} />
                  {unreadCount} active alert{unreadCount === 1 ? '' : 's'} awaiting review
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setIsOpen(false);
                    onNavigate('alerts');
                  }}
                  style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--severity-high)',
                    fontWeight: 700,
                    fontSize: '0.72rem',
                    cursor: 'pointer',
                    textDecoration: 'underline',
                  }}
                >
                  View
                </button>
              </div>
            )}

            {/* Honest Capability Notice */}
            <div
              style={{
                padding: '0.6rem 1.25rem',
                backgroundColor: 'var(--bg-secondary)',
                borderBottom: '1px solid var(--border-subtle)',
                display: 'flex',
                alignItems: 'center',
                gap: '0.45rem',
                fontSize: '0.72rem',
                color: 'var(--text-secondary)',
              }}
            >
              <ShieldCheck size={14} color="var(--color-primary)" style={{ flexShrink: 0 }} />
              <span>
                Queries deterministic backend triage logic against SQLite records via{' '}
                <code>/api/ai/quick-query</code>.
              </span>
            </div>

            {/* Conversation Body */}
            <div
              ref={bodyRef}
              style={{
                flex: 1,
                overflowY: 'auto',
                padding: '1rem 1.25rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.85rem',
                backgroundColor: 'var(--bg-main)',
              }}
            >
              {messages.length === 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                  <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                    Ask a focused question about current incidents, alerts, source IPs, or detection
                    rules in the database.
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    <span
                      style={{
                        fontSize: '0.68rem',
                        fontWeight: 700,
                        color: 'var(--text-muted)',
                        textTransform: 'uppercase',
                        letterSpacing: '0.06em',
                      }}
                    >
                      Quick Prompts
                    </span>
                    {SUGGESTED_PROMPTS.map((prompt) => (
                      <button
                        key={prompt}
                        type="button"
                        onClick={() => void submitQuery(prompt)}
                        style={{
                          textAlign: 'left',
                          padding: '0.55rem 0.75rem',
                          borderRadius: 'var(--radius-md)',
                          border: '1px solid var(--border-color)',
                          backgroundColor: 'var(--bg-secondary)',
                          color: 'var(--text-main)',
                          fontSize: '0.8rem',
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '0.5rem',
                          transition: 'border-color var(--transition-fast), background-color var(--transition-fast)',
                        }}
                        onMouseEnter={(e) => {
                          e.currentTarget.style.borderColor = 'var(--color-primary-border)';
                          e.currentTarget.style.backgroundColor = 'var(--color-primary-light)';
                        }}
                        onMouseLeave={(e) => {
                          e.currentTarget.style.borderColor = 'var(--border-color)';
                          e.currentTarget.style.backgroundColor = 'var(--bg-secondary)';
                        }}
                      >
                        <span>{prompt}</span>
                        <ArrowRight size={13} color="var(--text-muted)" />
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {messages.map((msg) => (
                <div
                  key={msg.id}
                  style={{
                    alignSelf: msg.role === 'user' ? 'flex-end' : 'stretch',
                    maxWidth: msg.role === 'user' ? '85%' : '100%',
                    padding: '0.65rem 0.85rem',
                    borderRadius: 'var(--radius-md)',
                    fontSize: '0.815rem',
                    lineHeight: 1.5,
                    backgroundColor:
                      msg.role === 'user'
                        ? 'var(--color-primary)'
                        : msg.role === 'error'
                        ? 'var(--color-danger-bg)'
                        : 'var(--bg-secondary)',
                    color:
                      msg.role === 'user'
                        ? '#FFFFFF'
                        : msg.role === 'error'
                        ? 'var(--color-danger)'
                        : 'var(--text-main)',
                    border:
                      msg.role === 'user'
                        ? 'none'
                        : msg.role === 'error'
                        ? '1px solid var(--color-danger-border)'
                        : '1px solid var(--border-color)',
                  }}
                >
                  {msg.role === 'error' && (
                    <div
                      role="alert"
                      style={{ display: 'flex', alignItems: 'flex-start', gap: '0.4rem' }}
                    >
                      <AlertCircle size={15} style={{ flexShrink: 0, marginTop: '2px' }} />
                      <span>{msg.text}</span>
                    </div>
                  )}
                  {msg.role !== 'error' && (
                    <div style={{ whiteSpace: 'pre-wrap' }}>{msg.text}</div>
                  )}
                  {msg.response && (
                    <div
                      style={{
                        marginTop: '0.5rem',
                        paddingTop: '0.45rem',
                        borderTop: '1px solid var(--border-subtle)',
                        fontSize: '0.7rem',
                        color: 'var(--text-muted)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.35rem',
                      }}
                    >
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.6rem' }}>
                        <span>Engine: {msg.response.analysis_type}</span>
                        <span>Intent: {msg.response.intent}</span>
                      </div>
                      {msg.response.citations && msg.response.citations.length > 0 && (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                          {msg.response.citations.slice(0, 4).map((c) => (
                            <span
                              key={`${c.entity_type}-${c.entity_id}`}
                              className="badge badge-neutral"
                              style={{ fontSize: '0.66rem' }}
                              title={c.detail || c.label}
                            >
                              {c.entity_type}: {c.label}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ))}

              {isLoading && (
                <div
                  role="status"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                    fontSize: '0.8rem',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <Loader2 size={15} className="spin" />
                  <span>Querying backend analysis...</span>
                </div>
              )}
            </div>

            {/* Footer Input & Deep Link */}
            <div
              style={{
                padding: '0.85rem 1.25rem 1rem',
                borderTop: '1px solid var(--border-color)',
                backgroundColor: 'var(--bg-secondary)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.55rem',
              }}
            >
              <form onSubmit={handleSubmit} style={{ display: 'flex', gap: '0.5rem' }}>
                <input
                  ref={inputRef}
                  type="text"
                  className="input"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="Ask about incidents, alerts, rules..."
                  disabled={isLoading}
                  aria-label="SOC Copilot query"
                  style={{ fontSize: '0.82rem', padding: '0.5rem 0.75rem' }}
                />
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={isLoading || !input.trim()}
                  aria-label="Send query"
                  style={{ padding: '0.5rem 0.8rem' }}
                >
                  <Send size={15} />
                </button>
              </form>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <button
                  type="button"
                  onClick={() => {
                    setIsOpen(false);
                    onNavigate('assistant');
                  }}
                  style={{
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    color: 'var(--color-primary)',
                    fontSize: '0.73rem',
                    fontWeight: 600,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.3rem',
                  }}
                >
                  <span>Open full AI Assistant view</span>
                  <ArrowRight size={12} />
                </button>
                {messages.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setMessages([])}
                    style={{
                      background: 'none',
                      border: 'none',
                      padding: 0,
                      color: 'var(--text-muted)',
                      fontSize: '0.72rem',
                      cursor: 'pointer',
                    }}
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
          </aside>
        </>
      )}
    </>
  );
};

import React, { useState } from 'react';
import {
  Sparkles,
  Send,
  Bot,
  RotateCcw,
  Loader2,
  AlertCircle,
} from 'lucide-react';
import { DemoNotice } from '../components/common/DemoNotice';
import { api, ApiClientError } from '../api/client';
import type {
  AIIncidentAnalysisResponse,
  AIEventAnalysisResponse,
  InvestigationPlaybookResponse,
} from '../types/api';

interface ChatMessage {
  id: string;
  sender: 'user' | 'assistant';
  timestamp: string;
  content: string;
  incidentAnalysis?: AIIncidentAnalysisResponse;
  eventAnalysis?: AIEventAnalysisResponse;
  playbookResponse?: InvestigationPlaybookResponse;
  mitreMapping?: string;
  recommendedAction?: string;
  isError?: boolean;
}

const INITIAL_MESSAGES: ChatMessage[] = [
  {
    id: 'msg-1',
    sender: 'assistant',
    timestamp: 'Ready',
    content:
      'Welcome Analyst. CyberShield SecOps Copilot uses the deterministic backend Rule-Based Security Analysis Engine (no external LLM). Responses are generated from real incidents, events, detection rules, and threat indicators stored in your SQLite database.\n\nTry asking to:\n• Analyze an incident (e.g. "Analyze incident inc-1")\n• Inspect a security event (e.g. "Analyze event evt-1")\n• Retrieve a documented playbook (e.g. "Playbook for CS-002")\n• Ask a general SOC question (routed to POST /api/ai/quick-query)',
  },
];

export const AIAssistantPage: React.FC = () => {
  const [messages, setMessages] = useState<ChatMessage[]>(INITIAL_MESSAGES);

  const [inputPrompt, setInputPrompt] = useState('');
  const [isTyping, setIsTyping] = useState(false);

  // Helper to extract IDs or codes from user input
  const parsePromptIntent = (text: string) => {
    const clean = text.trim();

    // Check for incident ID: inc-... or INC-... or "incident <id>"
    const incidentMatch = clean.match(/(?:inc[-_][a-zA-Z0-9-]+|inc\d+)/i) ||
      clean.match(/incident\s*[:#]?\s*([a-zA-Z0-9-_]+)/i);
    if (incidentMatch) {
      const id = incidentMatch[1] || incidentMatch[0];
      return { type: 'incident', id: id.trim() };
    }

    // Check for event ID: evt-... or EVT-... or "event <id>"
    const eventMatch = clean.match(/(?:evt[-_][a-zA-Z0-9-]+|evt\d+)/i) ||
      clean.match(/event\s*[:#]?\s*([a-zA-Z0-9-_]+)/i);
    if (eventMatch) {
      const id = eventMatch[1] || eventMatch[0];
      return { type: 'event', id: id.trim() };
    }

    // Check for rule code: CS-001, CS-002, etc.
    const ruleMatch = clean.match(/CS-\d{3}/i) ||
      clean.match(/(?:playbook|rule)\s+(?:for\s+)?([a-zA-Z0-9-]+)/i);
    if (ruleMatch) {
      const code = (ruleMatch[1] || ruleMatch[0]).toUpperCase().trim();
      return { type: 'playbook', code };
    }

    return { type: 'general', query: clean };
  };

  const handleSendPrompt = async (promptText?: string) => {
    const textToSend = promptText || inputPrompt;
    if (!textToSend.trim() || isTyping) return;

    const userMsg: ChatMessage = {
      id: `msg-${Date.now()}`,
      sender: 'user',
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      content: textToSend,
    };

    setMessages((prev) => [...prev, userMsg]);
    if (!promptText) setInputPrompt('');
    setIsTyping(true);

    const intent = parsePromptIntent(textToSend);

    try {
      if (intent.type === 'incident' && intent.id) {
        // Query backend incident analysis endpoint
        try {
          const analysis = await api.analyzeIncident(intent.id);
          const assistantMsg: ChatMessage = {
            id: `msg-${Date.now() + 1}`,
            sender: 'assistant',
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
            content: `Structured analysis report generated for Incident ${intent.id}:`,
            incidentAnalysis: analysis,
            mitreMapping: analysis.mitre_mapping.length > 0
              ? `${analysis.mitre_mapping[0].technique_id} - ${analysis.mitre_mapping[0].technique_name}`
              : undefined,
            recommendedAction: analysis.recommended_actions[0] || 'Review Incident Dossier',
          };
          setMessages((prev) => [...prev, assistantMsg]);
        } catch (err: unknown) {
          const detail = err instanceof ApiClientError ? err.message : 'Analysis request failed.';
          setMessages((prev) => [
            ...prev,
            {
              id: `msg-${Date.now() + 1}`,
              sender: 'assistant',
              timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
              content: `⚠️ Incident analysis could not be completed for "${intent.id}".\n\nDetail: ${detail}\n\nTip: Ensure the incident ID exists in the database (e.g. check the Incidents table for active IDs).`,
              isError: true,
            },
          ]);
        }
      } else if (intent.type === 'event' && intent.id) {
        // Query backend event analysis endpoint
        try {
          const analysis = await api.analyzeEvent(intent.id);
          const assistantMsg: ChatMessage = {
            id: `msg-${Date.now() + 1}`,
            sender: 'assistant',
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
            content: `Contextual security analysis for Event ${intent.id}:`,
            eventAnalysis: analysis,
            mitreMapping: analysis.matching_rules.length > 0
              ? `${analysis.matching_rules[0].mitre_id} - ${analysis.matching_rules[0].mitre_name}`
              : undefined,
            recommendedAction: analysis.suggested_next_steps[0] || 'Monitor correlated traffic',
          };
          setMessages((prev) => [...prev, assistantMsg]);
        } catch (err: unknown) {
          const detail = err instanceof ApiClientError ? err.message : 'Analysis request failed.';
          setMessages((prev) => [
            ...prev,
            {
              id: `msg-${Date.now() + 1}`,
              sender: 'assistant',
              timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
              content: `⚠️ Event analysis could not be completed for "${intent.id}".\n\nDetail: ${detail}\n\nTip: You can find valid event IDs on the Live Telemetry page.`,
              isError: true,
            },
          ]);
        }
      } else if (intent.type === 'playbook' && intent.code) {
        // Query backend playbook endpoint
        try {
          const playbook = await api.getPlaybook(intent.code);
          const assistantMsg: ChatMessage = {
            id: `msg-${Date.now() + 1}`,
            sender: 'assistant',
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
            content: `Retrieved investigation playbook for detection rule ${intent.code}:`,
            playbookResponse: playbook,
            mitreMapping: `${playbook.mitre_id} - ${playbook.mitre_name}`,
            recommendedAction: playbook.playbook_steps.containment[0] || 'Initiate containment steps',
          };
          setMessages((prev) => [...prev, assistantMsg]);
        } catch (err: unknown) {
          const detail = err instanceof ApiClientError ? err.message : 'Playbook lookup failed.';
          setMessages((prev) => [
            ...prev,
            {
              id: `msg-${Date.now() + 1}`,
              sender: 'assistant',
              timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
              content: `⚠️ Playbook for rule "${intent.code}" could not be retrieved.\n\nDetail: ${detail}\n\nSupported rule codes include: CS-001 (TOR Exit Node), CS-002 (SSH Brute Force), CS-003 (Cobalt Strike C2), CS-004 (Ransomware), CS-005 (Credential Dumping), CS-010 (Reverse Shell), CS-012 (Port Scan).`,
              isError: true,
            },
          ]);
        }
      } else {
        // Route general SOC queries to the real backend quick-query endpoint
        try {
          const res = await api.quickAiQuery({ query: textToSend.trim() });
          const citationLines =
            res.citations && res.citations.length > 0
              ? `\n\nCitations:\n${res.citations.map((c) => `• ${c.entity_type}: ${c.label}${c.detail ? ` — ${c.detail}` : ''}`).join('\n')}`
              : '';
          const assistantMsg: ChatMessage = {
            id: `msg-${Date.now() + 1}`,
            sender: 'assistant',
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
            content: `${res.answer}${citationLines}\n\nNote: ${res.disclaimer}`,
            mitreMapping: res.intent ? `Intent: ${res.intent}` : undefined,
            recommendedAction: 'Advisory only — no automated security action executed',
          };
          setMessages((prev) => [...prev, assistantMsg]);
        } catch (err: unknown) {
          const detail =
            err instanceof ApiClientError
              ? err.message
              : 'Unable to reach backend /api/ai/quick-query endpoint.';
          setMessages((prev) => [
            ...prev,
            {
              id: `msg-${Date.now() + 1}`,
              sender: 'assistant',
              timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
              content: `Query could not be completed.\n\nDetail: ${detail}`,
              isError: true,
            },
          ]);
        }
      }
    } finally {
      setIsTyping(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="CyberShield Copilot uses the backend Rule-Based Security Analysis Engine. All analyses cite real database records and Documented SOC Playbooks without external LLM dependencies." />

      {/* Main AI Chat Interface */}
      <div
        className="card"
        style={{
          height: 'calc(100vh - 230px)',
          minHeight: '640px',
          display: 'flex',
          flexDirection: 'column',
          padding: 0,
        }}
      >
        {/* Chat Header */}
        <div
          style={{
            padding: '1rem 1.5rem',
            borderBottom: '1px solid var(--border-color)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            backgroundColor: 'var(--bg-main)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div
              style={{
                width: '36px',
                height: '36px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--color-primary-light)',
                color: 'var(--color-primary)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                border: '1px solid var(--color-primary-border)',
              }}
            >
              <Sparkles size={20} />
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <h3 style={{ margin: 0, fontSize: '1.05rem' }}>CyberShield SecOps Copilot</h3>
                <span className="badge badge-primary">Backend Rule Engine</span>
              </div>
              <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                Evidence-Based Incident Analysis & Documented Playbook Synthesizer
              </p>
            </div>
          </div>

          <button
            onClick={() => {
              setMessages([
                {
                  id: 'msg-reset',
                  sender: 'assistant',
                  timestamp: 'Just now',
                  content:
                    'Session cleared. Enter an incident ID (e.g. "Analyze incident inc-1"), event ID, or detection rule code (e.g. "Playbook for CS-002") to begin.',
                },
              ]);
            }}
            className="btn btn-secondary btn-sm"
          >
            <RotateCcw size={14} />
            Reset Chat
          </button>
        </div>

        {/* Message Stream */}
        <div
          style={{
            flex: 1,
            overflowY: 'auto',
            padding: '1.5rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '1.25rem',
            backgroundColor: 'var(--bg-secondary)',
          }}
        >
          {messages.map((msg) => (
            <div
              key={msg.id}
              style={{
                display: 'flex',
                gap: '0.85rem',
                alignSelf: msg.sender === 'user' ? 'flex-end' : 'flex-start',
                maxWidth: msg.sender === 'user' ? '70%' : '90%',
              }}
            >
              {msg.sender === 'assistant' && (
                <div
                  style={{
                    width: '32px',
                    height: '32px',
                    borderRadius: '50%',
                    backgroundColor: msg.isError ? 'var(--color-danger)' : 'var(--color-primary)',
                    color: '#FFFFFF',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                  }}
                >
                  {msg.isError ? <AlertCircle size={18} /> : <Bot size={18} />}
                </div>
              )}

              <div
                style={{
                  backgroundColor: msg.sender === 'user' ? 'var(--color-primary)' : 'var(--bg-main)',
                  color: msg.sender === 'user' ? '#FFFFFF' : 'var(--text-main)',
                  borderRadius: 'var(--radius-lg)',
                  padding: '1rem 1.25rem',
                  boxShadow: 'var(--shadow-xs)',
                  border: msg.sender === 'user'
                    ? 'none'
                    : msg.isError
                    ? '1px solid var(--color-danger-border)'
                    : '1px solid var(--border-color)',
                  fontSize: '0.85rem',
                  lineHeight: 1.55,
                  width: msg.incidentAnalysis || msg.playbookResponse || msg.eventAnalysis ? '100%' : 'auto',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '1rem',
                    marginBottom: '0.5rem',
                    fontSize: '0.725rem',
                    color: msg.sender === 'user' ? 'rgba(255,255,255,0.8)' : 'var(--text-muted)',
                  }}
                >
                  <span style={{ fontWeight: 600 }}>
                    {msg.sender === 'user' ? 'You (Analyst)' : 'CyberShield Copilot'}
                  </span>
                  <span>{msg.timestamp}</span>
                </div>

                <div style={{ whiteSpace: 'pre-line', marginBottom: (msg.incidentAnalysis || msg.playbookResponse || msg.eventAnalysis) ? '0.75rem' : 0 }}>
                  {msg.content}
                </div>

                {/* Structured Incident Analysis Card */}
                {msg.incidentAnalysis && (
                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.85rem',
                      marginTop: '0.75rem',
                      padding: '1rem',
                      backgroundColor: 'var(--bg-secondary)',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                    }}
                  >
                    {/* Header Badges */}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                      <span className="badge badge-primary">
                        🤖 {msg.incidentAnalysis.analysis_type}
                      </span>
                      <span style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                        Generated: {new Date(msg.incidentAnalysis.generated_at).toLocaleTimeString()}
                      </span>
                    </div>

                    {/* Executive Summary */}
                    <div>
                      <div style={{ fontWeight: 600, fontSize: '0.8rem', color: 'var(--text-main)', marginBottom: '0.25rem' }}>
                        Executive Summary:
                      </div>
                      <div style={{ fontSize: '0.825rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                        {msg.incidentAnalysis.executive_summary}
                      </div>
                    </div>

                    {/* Risk Assessment Grid */}
                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
                        gap: '0.5rem',
                        padding: '0.65rem',
                        backgroundColor: 'var(--bg-main)',
                        borderRadius: 'var(--radius-sm)',
                        border: '1px solid var(--border-color)',
                      }}
                    >
                      <div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Risk Level</span>
                        <div style={{ fontWeight: 700, fontSize: '0.85rem', color: msg.incidentAnalysis.risk_assessment.risk_level === 'Critical' ? 'var(--color-danger)' : 'var(--color-warning)' }}>
                          {msg.incidentAnalysis.risk_assessment.risk_level}
                        </div>
                      </div>
                      <div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Response Priority</span>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>
                          {msg.incidentAnalysis.risk_assessment.priority}
                        </div>
                      </div>
                      <div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Correlated Events</span>
                        <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>
                          {msg.incidentAnalysis.risk_assessment.correlated_events}
                        </div>
                      </div>
                      <div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Asset</span>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>
                          {msg.incidentAnalysis.affected_assets.join(', ') || 'N/A'}
                        </div>
                      </div>
                    </div>

                    {/* MITRE ATT&CK Mapping */}
                    {msg.incidentAnalysis.mitre_mapping.length > 0 && (
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem', color: 'var(--text-main)', marginBottom: '0.25rem' }}>
                          MITRE ATT&CK Techniques:
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                          {msg.incidentAnalysis.mitre_mapping.map((m, idx) => (
                            <span
                              key={idx}
                              style={{
                                padding: '0.2rem 0.55rem',
                                borderRadius: 'var(--radius-sm)',
                                backgroundColor: 'var(--color-primary-light)',
                                color: 'var(--color-primary)',
                                fontSize: '0.75rem',
                                fontWeight: 600,
                                border: '1px solid var(--color-primary-border)',
                              }}
                            >
                              📌 {m.technique_id} — {m.technique_name} ({m.source})
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Timeline */}
                    {msg.incidentAnalysis.timeline.length > 0 && (
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem', color: 'var(--text-main)', marginBottom: '0.35rem' }}>
                          Chronological Evidence Timeline:
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                          {msg.incidentAnalysis.timeline.map((entry, idx) => (
                            <div
                              key={idx}
                              style={{
                                fontSize: '0.75rem',
                                padding: '0.35rem 0.5rem',
                                backgroundColor: 'var(--bg-main)',
                                borderRadius: 'var(--radius-sm)',
                                border: '1px solid var(--border-color)',
                                display: 'flex',
                                gap: '0.5rem',
                              }}
                            >
                              <span style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                                {entry.timestamp ? new Date(entry.timestamp).toLocaleTimeString() : 'N/A'}
                              </span>
                              <span style={{ fontWeight: 600, color: 'var(--text-main)' }}>{entry.event}:</span>
                              <span style={{ color: 'var(--text-secondary)' }}>{entry.detail}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Recommended Actions */}
                    {msg.incidentAnalysis.recommended_actions.length > 0 && (
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem', color: 'var(--text-main)', marginBottom: '0.25rem' }}>
                          Recommended Response Actions:
                        </div>
                        <ul style={{ margin: 0, paddingLeft: '1.25rem', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                          {msg.incidentAnalysis.recommended_actions.map((act, idx) => (
                            <li key={idx} style={{ marginBottom: '0.25rem' }}>
                              {act}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Evidence Citations Summary */}
                    <div
                      style={{
                        padding: '0.5rem 0.75rem',
                        backgroundColor: 'var(--bg-main)',
                        borderRadius: 'var(--radius-sm)',
                        fontSize: '0.725rem',
                        color: 'var(--text-muted)',
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                      }}
                    >
                      <span>
                        Evidence: {msg.incidentAnalysis.evidence_citations.related_events_count} events · {msg.incidentAnalysis.evidence_citations.related_indicators_count} IOCs · {msg.incidentAnalysis.evidence_citations.investigation_notes_count} notes
                      </span>
                      <span>Advisory only</span>
                    </div>
                  </div>
                )}

                {/* Structured Playbook Card */}
                {msg.playbookResponse && (
                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.85rem',
                      marginTop: '0.75rem',
                      padding: '1rem',
                      backgroundColor: 'var(--bg-secondary)',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <span className="badge badge-primary">
                          📘 {msg.playbookResponse.rule_code}
                        </span>
                        <span style={{ fontWeight: 600, fontSize: '0.85rem' }}>
                          {msg.playbookResponse.rule_name}
                        </span>
                      </div>
                      <span
                        style={{
                          fontSize: '0.75rem',
                          padding: '0.15rem 0.45rem',
                          backgroundColor: 'var(--color-primary-light)',
                          color: 'var(--color-primary)',
                          borderRadius: 'var(--radius-sm)',
                          border: '1px solid var(--color-primary-border)',
                        }}
                      >
                        MITRE {msg.playbookResponse.mitre_id} ({msg.playbookResponse.mitre_name})
                      </span>
                    </div>

                    <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {msg.playbookResponse.description}
                    </p>

                    {/* 4 Steps Columns */}
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.75rem' }}>
                      {/* Containment */}
                      <div
                        style={{
                          padding: '0.65rem',
                          backgroundColor: 'var(--bg-main)',
                          borderRadius: 'var(--radius-sm)',
                          border: '1px solid var(--border-color)',
                        }}
                      >
                        <div style={{ fontWeight: 700, fontSize: '0.75rem', color: 'var(--color-danger)', marginBottom: '0.35rem' }}>
                          1. Containment Actions
                        </div>
                        <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {msg.playbookResponse.playbook_steps.containment.map((s, idx) => (
                            <li key={idx} style={{ marginBottom: '0.2rem' }}>{s}</li>
                          ))}
                        </ul>
                      </div>

                      {/* Investigation */}
                      <div
                        style={{
                          padding: '0.65rem',
                          backgroundColor: 'var(--bg-main)',
                          borderRadius: 'var(--radius-sm)',
                          border: '1px solid var(--border-color)',
                        }}
                      >
                        <div style={{ fontWeight: 700, fontSize: '0.75rem', color: 'var(--color-primary)', marginBottom: '0.35rem' }}>
                          2. Investigation Steps
                        </div>
                        <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {msg.playbookResponse.playbook_steps.investigation.map((s, idx) => (
                            <li key={idx} style={{ marginBottom: '0.2rem' }}>{s}</li>
                          ))}
                        </ul>
                      </div>

                      {/* Eradication */}
                      <div
                        style={{
                          padding: '0.65rem',
                          backgroundColor: 'var(--bg-main)',
                          borderRadius: 'var(--radius-sm)',
                          border: '1px solid var(--border-color)',
                        }}
                      >
                        <div style={{ fontWeight: 700, fontSize: '0.75rem', color: 'var(--color-warning)', marginBottom: '0.35rem' }}>
                          3. Eradication Steps
                        </div>
                        <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {msg.playbookResponse.playbook_steps.eradication.map((s, idx) => (
                            <li key={idx} style={{ marginBottom: '0.2rem' }}>{s}</li>
                          ))}
                        </ul>
                      </div>

                      {/* Recovery */}
                      <div
                        style={{
                          padding: '0.65rem',
                          backgroundColor: 'var(--bg-main)',
                          borderRadius: 'var(--radius-sm)',
                          border: '1px solid var(--border-color)',
                        }}
                      >
                        <div style={{ fontWeight: 700, fontSize: '0.75rem', color: 'var(--color-success)', marginBottom: '0.35rem' }}>
                          4. Recovery Checklist
                        </div>
                        <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {msg.playbookResponse.playbook_steps.recovery.map((s, idx) => (
                            <li key={idx} style={{ marginBottom: '0.2rem' }}>{s}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </div>
                )}

                {/* Structured Event Analysis Card */}
                {msg.eventAnalysis && (
                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.85rem',
                      marginTop: '0.75rem',
                      padding: '1rem',
                      backgroundColor: 'var(--bg-secondary)',
                      borderRadius: 'var(--radius-md)',
                      border: '1px solid var(--border-color)',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span className="badge badge-primary">
                        🔍 Event Analysis: {msg.eventAnalysis.event_id}
                      </span>
                      <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                        Risk: {msg.eventAnalysis.threat_assessment.risk_level}
                      </span>
                    </div>

                    <div style={{ fontSize: '0.825rem', color: 'var(--text-secondary)' }}>
                      {msg.eventAnalysis.event_context}
                    </div>

                    {msg.eventAnalysis.related_indicators.length > 0 && (
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem', marginBottom: '0.25rem' }}>
                          Correlated Threat Indicators:
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                          {msg.eventAnalysis.related_indicators.map((ioc, idx) => (
                            <span
                              key={idx}
                              style={{
                                fontSize: '0.75rem',
                                padding: '0.2rem 0.5rem',
                                backgroundColor: 'var(--color-danger-bg)',
                                color: 'var(--color-danger-text)',
                                borderRadius: 'var(--radius-sm)',
                                border: '1px solid var(--color-danger-border)',
                              }}
                            >
                              🚨 {ioc.type.toUpperCase()}: {ioc.value} (Score: {ioc.threat_score})
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {msg.eventAnalysis.suggested_next_steps.length > 0 && (
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem', marginBottom: '0.25rem' }}>
                          Suggested Next Steps:
                        </div>
                        <ul style={{ margin: 0, paddingLeft: '1.25rem', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                          {msg.eventAnalysis.suggested_next_steps.map((st, idx) => (
                            <li key={idx} style={{ marginBottom: '0.2rem' }}>{st}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {/* Footer Badges */}
                {msg.mitreMapping && !msg.incidentAnalysis && !msg.playbookResponse && (
                  <div
                    style={{
                      marginTop: '0.85rem',
                      paddingTop: '0.65rem',
                      borderTop: '1px solid var(--border-subtle)',
                      display: 'flex',
                      flexWrap: 'wrap',
                      gap: '0.75rem',
                      fontSize: '0.75rem',
                    }}
                  >
                    <span style={{ color: 'var(--color-primary)', fontWeight: 600 }}>
                      📌 {msg.mitreMapping}
                    </span>
                    {msg.recommendedAction && (
                      <span style={{ color: 'var(--severity-low)', fontWeight: 600 }}>
                        ⚡ Suggested: {msg.recommendedAction}
                      </span>
                    )}
                  </div>
                )}
              </div>

              {msg.sender === 'user' && (
                <div
                  style={{
                    width: '32px',
                    height: '32px',
                    borderRadius: '50%',
                    backgroundColor: 'var(--color-primary-light)',
                    color: 'var(--color-primary)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                    fontWeight: 700,
                    fontSize: '0.75rem',
                    border: '1px solid var(--color-primary-border)',
                  }}
                >
                  R
                </div>
              )}
            </div>
          ))}

          {isTyping && (
            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
              <Loader2 size={18} className="spin" color="var(--color-primary)" />
              <span>CyberShield Copilot is querying database records and analyzing evidence...</span>
            </div>
          )}
        </div>

        {/* Suggested Prompts Pill Bar */}
        <div
          style={{
            padding: '0.65rem 1.25rem',
            borderTop: '1px solid var(--border-color)',
            backgroundColor: 'var(--bg-main)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
            overflowX: 'auto',
          }}
        >
          <span style={{ fontSize: '0.725rem', fontWeight: 600, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
            Suggested:
          </span>
          {[
            'Playbook for CS-001 (TOR Exit Node)',
            'Playbook for CS-002 (SSH Brute Force)',
            'Playbook for CS-012 (Port Scan)',
            'Draft containment playbook for C2 beaconing',
            'Explain Tor brute-force indicators',
          ].map((prompt, idx) => (
            <button
              key={idx}
              onClick={() => handleSendPrompt(prompt)}
              disabled={isTyping}
              style={{
                padding: '0.25rem 0.65rem',
                borderRadius: 'var(--radius-full)',
                fontSize: '0.725rem',
                border: '1px solid var(--border-color)',
                backgroundColor: 'var(--bg-secondary)',
                color: 'var(--color-primary)',
                cursor: 'pointer',
                whiteSpace: 'nowrap',
              }}
            >
              + {prompt}
            </button>
          ))}
        </div>

        {/* Input Form */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSendPrompt();
          }}
          style={{
            padding: '1rem 1.25rem',
            borderTop: '1px solid var(--border-color)',
            backgroundColor: 'var(--bg-main)',
            display: 'flex',
            gap: '0.75rem',
          }}
        >
          <input
            type="text"
            className="input"
            placeholder="Ask about an incident (e.g. 'Analyze incident inc-1'), event, or rule playbook (e.g. 'Playbook for CS-002')..."
            value={inputPrompt}
            onChange={(e) => setInputPrompt(e.target.value)}
            disabled={isTyping}
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={isTyping || !inputPrompt.trim()}
          >
            <Send size={15} />
            <span>Send</span>
          </button>
        </form>
      </div>
    </div>
  );
};

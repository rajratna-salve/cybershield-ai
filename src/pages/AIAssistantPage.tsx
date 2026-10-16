import React, { useState } from 'react';
import {
  Sparkles,
  Send,
  Bot,
  RotateCcw,
} from 'lucide-react';
import { DemoNotice } from '../components/common/DemoNotice';

interface ChatMessage {
  id: string;
  sender: 'user' | 'assistant';
  timestamp: string;
  content: string;
  mitreMapping?: string;
  recommendedAction?: string;
}

export const AIAssistantPage: React.FC = () => {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'msg-1',
      sender: 'assistant',
      timestamp: '10:20 AM',
      content:
        'Greetings Analyst. I am CyberShield SecOps Copilot. I have indexed active telemetry, detection alerts, and the MITRE ATT&CK framework across your environment. How can I assist your investigation today?',
    },
    {
      id: 'msg-2',
      sender: 'user',
      timestamp: '10:21 AM',
      content:
        'Synthesize root cause and recommend containment actions for Incident INC-2026-0842 (SSH Brute Force).',
    },
    {
      id: 'msg-3',
      sender: 'assistant',
      timestamp: '10:21 AM',
      content:
        '### 🔍 Threat Analysis for INC-2026-0842\n\n**Observed Activity:**\n14 distinct Tor exit node IPv4 addresses initiated automated password spraying against `prod-auth-01` (10.0.4.12:22). Over 48 failed attempts were recorded within 60 seconds targeting default administrative accounts (`root`, `admin`, `deploy`).\n\n**MITRE ATT&CK Mapping:**\n- **T1110.001**: Credential Access — Password Guessing\n- **T1046**: Network Service Discovery\n\n**Immediate Response Recommendations:**\n1. Enforce ephemeral perimeter drop on the active subnet via firewall rule `SEC-BRUTE-01`.\n2. Invalidate any SSH host key caches for compromised users.\n3. Verify whether SSH public key authentication is strictly enforced (`PasswordAuthentication no`).',
      mitreMapping: 'T1110.001 - Password Guessing',
      recommendedAction: 'Enforce perimeter IP block & rotate SSH host credentials',
    },
  ]);

  const [inputPrompt, setInputPrompt] = useState('');
  const [isTyping, setIsTyping] = useState(false);

  const handleSendPrompt = (promptText?: string) => {
    const textToSend = promptText || inputPrompt;
    if (!textToSend.trim()) return;

    const userMsg: ChatMessage = {
      id: `msg-${Date.now()}`,
      sender: 'user',
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      content: textToSend,
    };

    setMessages((prev) => [...prev, userMsg]);
    if (!promptText) setInputPrompt('');
    setIsTyping(true);

    setTimeout(() => {
      let replyContent = '';
      let mitre = 'MITRE ATT&CK Correlated';
      let action = 'Review SOC Playbook';

      if (textToSend.toLowerCase().includes('beacon') || textToSend.toLowerCase().includes('c2')) {
        replyContent =
          '### 🛑 Command & Control (C2) Response Playbook\n\n**Telemetry Correlation:**\nEndpoint `workstation-eng-9` exhibited periodic HTTP requests with low statistical jitter (<5%) to `telemetry-cdn-updates[.]top`.\n\n**Forensic Analysis:**\n- JA3 fingerprint matches Cobalt Strike 4.9 stage listener.\n- Process parentage indicates child process execution under `powershell.exe` with base64 encoded parameters.\n\n**Action Plan:**\n1. **Containment:** Host quarantine applied via EDR sensor.\n2. **DNS Sinkhole:** Block domain at perimeter resolver.\n3. **Memory Capture:** Initiate volatility dump for LSASS injection verification.';
        mitre = 'T1071.001 - Web Protocols (C2)';
        action = 'EDR Network Isolation Enforced';
      } else if (textToSend.toLowerCase().includes('sigma') || textToSend.toLowerCase().includes('rule')) {
        replyContent =
          '### 📜 Generated Sigma Rule for Detection Engine\n\n```yaml\ntitle: Suspicious Tor SSH Password Spraying\nid: f98a2130-94e8-46cb-8341-ce9100fa1b98\nstatus: production\ndescription: Detects velocity threshold of failed SSH authentications from Tor network\nlogsource:\n  category: authentication\n  product: linux\ndetection:\n  selection:\n    service: sshd\n    event_id: 1100\n    result: failure\n  timeframe: 1m\n  condition: selection | count() > 30\nlevel: high\n```';
        mitre = 'T1110 - Brute Force';
        action = 'Deploy Rule to Detection Engine';
      } else {
        replyContent = `### 🛡️ AI Investigation Assessment for "${textToSend}"\n\n**Correlated Telemetry:**\nAnalysis of the active synthetic telemetry graph indicates no direct host compromise for the query entity, but elevated reconnaissance activity was detected in the last 2 hours.\n\n**Action Items:**\n- Review perimeter firewall telemetry logs.\n- Ensure multi-factor authentication (MFA) challenges are enforced on all public gateway ingress points.\n- Monitor threat intelligence IOC feed updates.`;
      }

      const assistantMsg: ChatMessage = {
        id: `msg-${Date.now() + 1}`,
        sender: 'assistant',
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        content: replyContent,
        mitreMapping: mitre,
        recommendedAction: action,
      };

      setMessages((prev) => [...prev, assistantMsg]);
      setIsTyping(false);
    }, 800);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="CyberShield Copilot simulates context-aware LLM security investigation reasoning and MITRE ATT&CK correlation." />

      {/* Main AI Chat Interface */}
      <div
        className="card"
        style={{
          height: 'calc(100vh - 230px)',
          minHeight: '620px',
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
            backgroundColor: '#FFFFFF',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div
              style={{
                width: '36px',
                height: '36px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: '#EFF6FF',
                color: 'var(--color-primary)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                border: '1px solid #BFDBFE',
              }}
            >
              <Sparkles size={20} />
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <h3 style={{ margin: 0, fontSize: '1.05rem' }}>CyberShield SecOps Copilot</h3>
                <span className="badge badge-primary">Model v2.4</span>
              </div>
              <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                Deterministic Security Reasoning & Incident Playbook Synthesizer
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
                  content: 'Session cleared. How can I assist your investigation?',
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
                maxWidth: msg.sender === 'user' ? '70%' : '85%',
              }}
            >
              {msg.sender === 'assistant' && (
                <div
                  style={{
                    width: '32px',
                    height: '32px',
                    borderRadius: '50%',
                    backgroundColor: 'var(--color-primary)',
                    color: '#FFFFFF',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                  }}
                >
                  <Bot size={18} />
                </div>
              )}

              <div
                style={{
                  backgroundColor: msg.sender === 'user' ? 'var(--color-primary)' : '#FFFFFF',
                  color: msg.sender === 'user' ? '#FFFFFF' : 'var(--text-main)',
                  borderRadius: 'var(--radius-lg)',
                  padding: '1rem 1.25rem',
                  boxShadow: 'var(--shadow-xs)',
                  border: msg.sender === 'user' ? 'none' : '1px solid var(--border-color)',
                  fontSize: '0.85rem',
                  lineHeight: 1.55,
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

                <div style={{ whiteSpace: 'pre-line' }}>{msg.content}</div>

                {msg.mitreMapping && (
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
                    backgroundColor: '#EFF6FF',
                    color: 'var(--color-primary)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                    fontWeight: 700,
                    fontSize: '0.75rem',
                    border: '1px solid #BFDBFE',
                  }}
                >
                  ER
                </div>
              )}
            </div>
          ))}

          {isTyping && (
            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
              <Bot size={18} color="var(--color-primary)" />
              <span>CyberShield Copilot is synthesizing telemetry and security policies...</span>
            </div>
          )}
        </div>

        {/* Suggested Prompts Pill Bar */}
        <div
          style={{
            padding: '0.65rem 1.25rem',
            borderTop: '1px solid var(--border-color)',
            backgroundColor: '#FFFFFF',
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
            'Explain Tor brute-force indicators',
            'Draft containment playbook for C2 beaconing',
            'Generate Sigma rule for SSH velocity',
            'Correlate Impossible Travel for s_chen',
          ].map((prompt, idx) => (
            <button
              key={idx}
              onClick={() => handleSendPrompt(prompt)}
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
            backgroundColor: '#FFFFFF',
            display: 'flex',
            gap: '0.75rem',
          }}
        >
          <input
            type="text"
            className="input"
            placeholder="Type your security inquiry or paste telemetry payload..."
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

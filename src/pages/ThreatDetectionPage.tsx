import React, { useState } from 'react';
import {
  Plus,
  Clock,
  Search,
} from 'lucide-react';
import { MOCK_DETECTION_RULES } from '../data/mockData';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import type { DetectionRule, Severity } from '../types';

export const ThreatDetectionPage: React.FC = () => {
  const [rules, setRules] = useState<DetectionRule[]>(MOCK_DETECTION_RULES);
  const [searchTerm, setSearchTerm] = useState('');
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);

  // New Rule Form State
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleCategory, setNewRuleCategory] = useState('Credential Access');
  const [newRuleSeverity, setNewRuleSeverity] = useState<Severity>('high');
  const [newRuleThreshold, setNewRuleThreshold] = useState('5 attempts / 60s');

  const toggleRuleStatus = (id: string) => {
    setRules((prev) =>
      prev.map((r) =>
        r.id === id
          ? { ...r, status: r.status === 'active' ? 'disabled' : 'active' }
          : r
      )
    );
  };

  const handleCreateRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRuleName.trim()) return;

    const created: DetectionRule = {
      id: `RULE-${100 + rules.length + 1}`,
      code: `SEC-CUSTOM-0${rules.length + 1}`,
      name: newRuleName,
      category: newRuleCategory,
      mitreId: 'T1059',
      mitreName: 'Command and Scripting Interpreter',
      severity: newRuleSeverity,
      status: 'active',
      triggersCount: 0,
      lastTriggered: 'Just added',
      description: `Custom deterministic rule configured to monitor ${newRuleThreshold}.`,
      threshold: newRuleThreshold,
    };

    setRules([created, ...rules]);
    setNewRuleName('');
    setIsCreateModalOpen(false);
  };

  const filteredRules = rules.filter(
    (r) =>
      r.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      r.code.toLowerCase().includes(searchTerm.toLowerCase()) ||
      r.category.toLowerCase().includes(searchTerm.toLowerCase()) ||
      r.mitreId.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Deterministic detection rules execute zero-heuristic threshold checks on incoming event stream." />

      {/* Rules Stats & Actions Bar */}
      <div className="card" style={{ padding: '1.25rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '1rem' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem' }}>Detection Rule Inventory</h3>
            <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Deterministic signature-based detection logic mapped to the MITRE ATT&CK framework.
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div className="input-with-icon" style={{ width: '240px' }}>
              <span className="input-icon">
                <Search size={15} />
              </span>
              <input
                type="text"
                className="input"
                placeholder="Search rule code, MITRE..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>

            <button
              onClick={() => setIsCreateModalOpen(true)}
              className="btn btn-primary"
            >
              <Plus size={15} />
              <span>Create Rule</span>
            </button>
          </div>
        </div>
      </div>

      {/* Rules Grid / Cards */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
        {filteredRules.map((rule) => (
          <div
            key={rule.id}
            className="card"
            style={{
              padding: '1.25rem',
              transition: 'box-shadow var(--transition-fast)',
              borderLeft:
                rule.status === 'active'
                  ? `4px solid ${
                      rule.severity === 'critical'
                        ? 'var(--severity-critical)'
                        : rule.severity === 'high'
                        ? 'var(--severity-high)'
                        : 'var(--color-primary)'
                    }`
                  : '4px solid #CBD5E1',
            }}
          >
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem' }}>
              <div style={{ flex: 1, minWidth: '280px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.35rem' }}>
                  <code style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                    {rule.code}
                  </code>
                  <Badge variant={rule.severity} showDot>
                    {rule.severity}
                  </Badge>
                  <span
                    style={{
                      fontSize: '0.725rem',
                      fontWeight: 600,
                      padding: '0.15rem 0.45rem',
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: 'var(--bg-secondary)',
                      border: '1px solid var(--border-color)',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    MITRE {rule.mitreId}: {rule.mitreName}
                  </span>
                </div>

                <h4 style={{ margin: '0.25rem 0 0.35rem 0', fontSize: '0.975rem', fontWeight: 700 }}>
                  {rule.name}
                </h4>

                <p style={{ fontSize: '0.825rem', color: 'var(--text-secondary)', marginBottom: '0.65rem' }}>
                  {rule.description}
                </p>

                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '1rem', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  <span>
                    Category: <strong>{rule.category}</strong>
                  </span>
                  <span>
                    Threshold: <code>{rule.threshold}</code>
                  </span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
                    <Clock size={12} />
                    Last triggered: {rule.lastTriggered}
                  </span>
                </div>
              </div>

              {/* Status and Toggle */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: '1.25rem', fontWeight: 800, color: 'var(--text-main)', fontFamily: 'var(--font-display)' }}>
                    {rule.triggersCount}
                  </div>
                  <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                    total breaches
                  </div>
                </div>

                <button
                  onClick={() => toggleRuleStatus(rule.id)}
                  style={{
                    padding: '0.4rem 0.85rem',
                    borderRadius: 'var(--radius-full)',
                    fontSize: '0.75rem',
                    fontWeight: 600,
                    cursor: 'pointer',
                    border: '1px solid',
                    backgroundColor: rule.status === 'active' ? '#ECFDF5' : '#F1F5F9',
                    color: rule.status === 'active' ? '#16A34A' : '#64748B',
                    borderColor: rule.status === 'active' ? '#A7F3D0' : '#E2E8F0',
                  }}
                >
                  {rule.status === 'active' ? '● Active' : '○ Disabled'}
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Create Rule Modal */}
      {isCreateModalOpen && (
        <Modal
          isOpen={true}
          onClose={() => setIsCreateModalOpen(false)}
          title="Create Deterministic Detection Rule"
          subtitle="Define signature parameters, velocity bounds, and MITRE mapping"
        >
          <form onSubmit={handleCreateRule} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div>
              <label style={{ fontSize: '0.775rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Rule Title
              </label>
              <input
                type="text"
                className="input"
                placeholder="e.g. Excessive Kerberos Ticket Granting Service (TGS) Requests"
                value={newRuleName}
                onChange={(e) => setNewRuleName(e.target.value)}
                required
              />
            </div>

            <div className="grid-2">
              <div>
                <label style={{ fontSize: '0.775rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Threat Category
                </label>
                <select
                  className="select"
                  value={newRuleCategory}
                  onChange={(e) => setNewRuleCategory(e.target.value)}
                >
                  <option value="Credential Access">Credential Access</option>
                  <option value="Initial Access">Initial Access</option>
                  <option value="Execution">Execution</option>
                  <option value="Defense Evasion">Defense Evasion</option>
                  <option value="Command & Control">Command & Control</option>
                  <option value="Exfiltration">Exfiltration</option>
                </select>
              </div>

              <div>
                <label style={{ fontSize: '0.775rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Severity Level
                </label>
                <select
                  className="select"
                  value={newRuleSeverity}
                  onChange={(e) => setNewRuleSeverity(e.target.value as Severity)}
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>

            <div>
              <label style={{ fontSize: '0.775rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Evaluation Velocity / Threshold Rule
              </label>
              <input
                type="text"
                className="input"
                placeholder="e.g. >15 TGS requests / 30 seconds"
                value={newRuleThreshold}
                onChange={(e) => setNewRuleThreshold(e.target.value)}
                required
              />
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button
                type="button"
                onClick={() => setIsCreateModalOpen(false)}
                className="btn btn-secondary"
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary">
                Deploy Rule
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
};

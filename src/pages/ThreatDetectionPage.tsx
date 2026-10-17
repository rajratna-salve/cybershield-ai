import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Plus,
  Clock,
  Search,
  Info,
} from 'lucide-react';
import { api, mapDetectionRule, ApiClientError } from '../api/client';
import { Badge } from '../components/common/Badge';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { EmptyState } from '../components/common/EmptyState';
import { useAuth } from '../context/AuthContext';
import type { DetectionRule, Severity } from '../types';

export const ThreatDetectionPage: React.FC = () => {
  const { canManageRules, role } = useAuth();
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);

  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // New Rule Form State (Draft Preview)
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleCategory, setNewRuleCategory] = useState('Credential Access');
  const [newRuleSeverity, setNewRuleSeverity] = useState<Severity>('high');
  const [newRuleThreshold, setNewRuleThreshold] = useState('5 attempts / 60s');

  const abortControllerRef = useRef<AbortController | null>(null);

  const fetchRules = useCallback(async (sevVal: string, statVal: string) => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setIsLoading(true);
    setError(null);

    try {
      const response = await api.getDetectionRules(
        {
          severity: sevVal !== 'all' ? sevVal : undefined,
          status: statVal !== 'all' ? statVal : undefined,
        },
        controller.signal
      );
      setRules(response.map(mapDetectionRule));
      setIsLoading(false);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setIsLoading(false);
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Could not connect to FastAPI detection rules endpoint.';
      setError(msg);
    }
  }, []);

  useEffect(() => {
    fetchRules(severityFilter, statusFilter);
  }, [severityFilter, statusFilter, fetchRules]);

  // Status toggle handler
  const handleToggleClick = async (rule: DetectionRule) => {
    if (!canManageRules) {
      alert(
        `Read-Only Access:\nModifying detection rules requires Administrator privileges (your role: ${role.toUpperCase()}).`
      );
      return;
    }
    const nextStatus = rule.status === 'active' ? 'disabled' : 'active';
    try {
      const updated = await api.updateDetectionRule(rule.id, { status: nextStatus });
      setRules((prev) =>
        prev.map((r) => (r.id === rule.id ? mapDetectionRule(updated) : r))
      );
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to update rule status.';
      alert(msg);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRuleName.trim()) return;

    if (!canManageRules) {
      alert(`Provisioning detection rules requires Administrator permissions (your role: ${role.toUpperCase()}).`);
      return;
    }

    try {
      const created = await api.createDetectionRule({
        code: `SEC-${Date.now().toString().slice(-4)}`,
        name: newRuleName.trim(),
        category: newRuleCategory,
        mitre_id: 'T1059',
        mitre_name: 'Command and Scripting Interpreter',
        severity: newRuleSeverity,
        status: 'active',
        threshold: newRuleThreshold,
        description: `Rule configured by Administrator to evaluate: ${newRuleThreshold}.`,
      });
      setRules([mapDetectionRule(created), ...rules]);
      setNewRuleName('');
      setIsCreateModalOpen(false);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to create detection rule.';
      alert(msg);
    }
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
      <DemoNotice
        isLiveApi={!error && !isLoading}
        endpointInfo="GET /api/detection-rules (SQLite Engine)"
        customMessage="Deterministic detection rules retrieved directly from the FastAPI backend and SQLite database."
      />

      {/* Rules Stats & Actions Bar */}
      <div className="card" style={{ padding: '1.25rem' }}>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
          }}
        >
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem' }}>Detection Rule Inventory</h3>
            <p
              style={{
                margin: '0.2rem 0 0 0',
                fontSize: '0.8rem',
                color: 'var(--text-secondary)',
              }}
            >
              Deterministic signature-based detection logic mapped to the MITRE ATT&CK framework ({rules.length} Active in Database).
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            {/* Search Input */}
            <div className="input-with-icon" style={{ width: '220px' }}>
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

            {/* Severity Filter */}
            <select
              className="select"
              style={{ width: '130px' }}
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter rules by severity"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            {/* Status Filter */}
            <select
              className="select"
              style={{ width: '130px' }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter rules by status"
            >
              <option value="all">All Statuses</option>
              <option value="active">Active</option>
              <option value="disabled">Disabled</option>
              <option value="testing">Testing</option>
            </select>

            <button
              onClick={() => setIsCreateModalOpen(true)}
              className="btn btn-primary"
            >
              <Plus size={15} />
              <span>Draft Rule</span>
            </button>
          </div>
        </div>
      </div>

      {/* Loading State */}
      {isLoading && <LoadingSpinner message="Fetching detection rules from /api/detection-rules..." />}

      {/* Error State */}
      {!isLoading && error && (
        <ErrorMessage
          title="Unable to Load Detection Rules"
          message={error}
          onRetry={() => fetchRules(severityFilter, statusFilter)}
        />
      )}

      {/* Empty State */}
      {!isLoading && !error && filteredRules.length === 0 && (
        <EmptyState
          title="No Detection Rules Found"
          description="No detection rules match your current search query or filter selection."
          onReset={() => {
            setSearchTerm('');
            setSeverityFilter('all');
            setStatusFilter('all');
          }}
        />
      )}

      {/* Rules Grid / Cards */}
      {!isLoading && !error && filteredRules.length > 0 && (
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
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'flex-start',
                  justifyContent: 'space-between',
                  gap: '1rem',
                }}
              >
                <div style={{ flex: 1, minWidth: '280px' }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      marginBottom: '0.35rem',
                      flexWrap: 'wrap',
                    }}
                  >
                    <code
                      style={{
                        fontSize: '0.8rem',
                        fontWeight: 700,
                        color: 'var(--color-primary)',
                      }}
                    >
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

                  <h4
                    style={{
                      margin: '0.25rem 0 0.35rem 0',
                      fontSize: '0.975rem',
                      fontWeight: 700,
                    }}
                  >
                    {rule.name}
                  </h4>

                  <p
                    style={{
                      fontSize: '0.825rem',
                      color: 'var(--text-secondary)',
                      marginBottom: '0.65rem',
                    }}
                  >
                    {rule.description}
                  </p>

                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      gap: '1rem',
                      fontSize: '0.75rem',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    <span>
                      Category: <strong>{rule.category}</strong>
                    </span>
                    <span>
                      Threshold: <code>{rule.threshold}</code>
                    </span>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
                      <Clock size={12} />
                      Created: {rule.lastTriggered}
                    </span>
                  </div>
                </div>

                {/* Status and Read-Only Action Indicator */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                  <div style={{ textAlign: 'right' }}>
                    <div
                      style={{
                        fontSize: '1.25rem',
                        fontWeight: 800,
                        color: 'var(--text-main)',
                        fontFamily: 'var(--font-display)',
                      }}
                    >
                      {rule.triggersCount}
                    </div>
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                      total triggers
                    </div>
                  </div>

                  <button
                    onClick={() => handleToggleClick(rule)}
                    title={canManageRules ? 'Click to toggle rule status' : 'Admin permissions required to toggle'}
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
      )}

      {/* Create / Draft Rule Modal */}
      {isCreateModalOpen && (
        <Modal
          isOpen={true}
          onClose={() => setIsCreateModalOpen(false)}
          title="Draft Detection Rule (Preview Mode)"
          subtitle="Rule drafting sandbox — Backend persistence (POST /api/detection-rules) is scheduled for a future phase."
        >
          <div
            style={{
              padding: '0.75rem',
              backgroundColor: '#EFF6FF',
              border: '1px solid #BFDBFE',
              borderRadius: 'var(--radius-md)',
              marginBottom: '1rem',
              fontSize: '0.75rem',
              color: '#1E40AF',
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
            }}
          >
            <Info size={16} />
            <span>
              <strong>Notice:</strong> Rules drafted here remain in-memory for this session and are not saved to the SQLite database.
            </span>
          </div>

          <form onSubmit={handleCreateRule} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div>
              <label
                style={{
                  fontSize: '0.775rem',
                  fontWeight: 600,
                  display: 'block',
                  marginBottom: '0.35rem',
                }}
              >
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
                <label
                  style={{
                    fontSize: '0.775rem',
                    fontWeight: 600,
                    display: 'block',
                    marginBottom: '0.35rem',
                  }}
                >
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
                <label
                  style={{
                    fontSize: '0.775rem',
                    fontWeight: 600,
                    display: 'block',
                    marginBottom: '0.35rem',
                  }}
                >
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
              <label
                style={{
                  fontSize: '0.775rem',
                  fontWeight: 600,
                  display: 'block',
                  marginBottom: '0.35rem',
                }}
              >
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

            <div
              style={{
                display: 'flex',
                justifyContent: 'flex-end',
                gap: '0.5rem',
                marginTop: '0.5rem',
              }}
            >
              <button
                type="button"
                onClick={() => setIsCreateModalOpen(false)}
                className="btn btn-secondary"
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary">
                Preview In-Memory Rule
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
};

import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Plus,
  Clock,
  Search,
  Info,
  Play,
  FileCode,
  Shield,
  Check,
  Copy,
  Download,
  AlertTriangle,
  Layers,
  Activity,
  RefreshCw,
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
import type {
  MitreMatrixResponse,
  SimulationResult,
  SigmaExportResponse,
} from '../types/api';

interface ThreatDetectionPageProps {
  initialSearchTerm?: string;
  onClearNavParams?: () => void;
}

export const ThreatDetectionPage: React.FC<ThreatDetectionPageProps> = ({
  initialSearchTerm,
  onClearNavParams,
}) => {
  const { canManageRules, role } = useAuth();
  const isViewer = role === 'viewer';

  // Navigation tab state: 'rules' or 'mitre'
  const [activeTab, setActiveTab] = useState<'rules' | 'mitre'>('rules');

  // Rules list state
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [searchTerm, setSearchTerm] = useState(initialSearchTerm || '');

  useEffect(() => {
    if (initialSearchTerm !== undefined) {
      setActiveTab('rules');
      setSearchTerm(initialSearchTerm);
      onClearNavParams?.();
    }
  }, [initialSearchTerm, onClearNavParams]);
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

  // Simulation modal & run state
  const [simulationRule, setSimulationRule] = useState<DetectionRule | null>(null);
  const [isSimulating, setIsSimulating] = useState(false);
  const [simulationResult, setSimulationResult] = useState<SimulationResult | null>(null);
  const [simulationError, setSimulationError] = useState<string | null>(null);
  const [simulationLimit, setSimulationLimit] = useState<number>(100);
  const [simulationDaysBack, setSimulationDaysBack] = useState<number>(30);

  // Sigma export modal & state
  const [sigmaRule, setSigmaRule] = useState<DetectionRule | null>(null);
  const [isExportingSigma, setIsExportingSigma] = useState(false);
  const [sigmaResult, setSigmaResult] = useState<SigmaExportResponse | null>(null);
  const [sigmaError, setSigmaError] = useState<string | null>(null);
  const [copiedSigma, setCopiedSigma] = useState(false);

  // MITRE Matrix State
  const [mitreData, setMitreData] = useState<MitreMatrixResponse | null>(null);
  const [isLoadingMitre, setIsLoadingMitre] = useState(false);
  const [mitreError, setMitreError] = useState<string | null>(null);
  const [mitreSearch, setMitreSearch] = useState('');
  const [mitreCoverageFilter, setMitreCoverageFilter] = useState<'all' | 'covered' | 'uncovered'>('all');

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

  const fetchMitreMatrix = useCallback(async () => {
    setIsLoadingMitre(true);
    setMitreError(null);
    try {
      const data = await api.getMitreMatrix();
      setMitreData(data);
      setIsLoadingMitre(false);
    } catch (err: unknown) {
      setIsLoadingMitre(false);
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Failed to retrieve MITRE ATT&CK Enterprise coverage matrix.';
      setMitreError(msg);
    }
  }, []);

  useEffect(() => {
    fetchRules(severityFilter, statusFilter);
  }, [severityFilter, statusFilter, fetchRules]);

  useEffect(() => {
    if (activeTab === 'mitre' && !mitreData && !isLoadingMitre) {
      fetchMitreMatrix();
    }
  }, [activeTab, mitreData, isLoadingMitre, fetchMitreMatrix]);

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

  // Run Simulation Handler
  const handleOpenSimulation = (rule: DetectionRule) => {
    setSimulationRule(rule);
    setSimulationResult(null);
    setSimulationError(null);
    executeSimulation(rule.id, simulationLimit, simulationDaysBack);
  };

  const executeSimulation = async (ruleId: string, limit: number, daysBack: number) => {
    setIsSimulating(true);
    setSimulationError(null);
    try {
      const result = await api.simulateDetectionRule(ruleId, {
        limit,
        daysBack,
      });
      setSimulationResult(result);
      setIsSimulating(false);
    } catch (err: unknown) {
      setIsSimulating(false);
      if (err instanceof ApiClientError) {
        if (err.status === 403) {
          setSimulationError('Access Denied: Running detection rule simulations requires Security Analyst or SOC Administrator privileges.');
        } else {
          setSimulationError(err.message);
        }
      } else {
        setSimulationError('Unexpected error occurred during detection rule simulation.');
      }
    }
  };

  // Open Sigma Export Handler
  const handleOpenSigma = async (rule: DetectionRule) => {
    setSigmaRule(rule);
    setIsExportingSigma(true);
    setSigmaResult(null);
    setSigmaError(null);
    setCopiedSigma(false);

    try {
      const result = await api.exportSigmaRule(rule.id);
      setSigmaResult(result);
      setIsExportingSigma(false);
    } catch (err: unknown) {
      setIsExportingSigma(false);
      if (err instanceof ApiClientError) {
        if (err.status === 422) {
          setSigmaError(
            `Sigma Conversion Unsupported: ${err.message || 'Threshold/velocity-based rules cannot be represented in static Sigma signature format.'}`
          );
        } else if (err.status === 403) {
          setSigmaError('Access Denied: You do not have permission to export Sigma rules.');
        } else {
          setSigmaError(err.message);
        }
      } else {
        setSigmaError('Failed to generate Sigma YAML specification for this rule.');
      }
    }
  };

  const handleDownloadSigma = () => {
    if (!sigmaResult || !sigmaRule) return;
    const blob = new Blob([sigmaResult.sigma_yaml], { type: 'text/yaml;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sigma_${sigmaRule.code.toLowerCase().replace(/[^a-z0-9_-]/g, '_')}.yml`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const filteredRules = rules.filter(
    (r) =>
      r.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      r.code.toLowerCase().includes(searchTerm.toLowerCase()) ||
      r.category.toLowerCase().includes(searchTerm.toLowerCase()) ||
      r.mitreId.toLowerCase().includes(searchTerm.toLowerCase())
  );

  // MITRE Matrix Filtering
  const filteredTactics = mitreData?.tactics.filter((tactic) => {
    if (mitreCoverageFilter === 'covered' && !tactic.is_covered) return false;
    if (mitreCoverageFilter === 'uncovered' && tactic.is_covered) return false;

    if (!mitreSearch.trim()) return true;
    const q = mitreSearch.toLowerCase();
    const matchesTactic =
      tactic.tactic_id.toLowerCase().includes(q) ||
      tactic.tactic_name.toLowerCase().includes(q) ||
      tactic.description.toLowerCase().includes(q);

    const matchesTechnique = tactic.techniques.some(
      (tech) =>
        tech.technique_id.toLowerCase().includes(q) ||
        tech.technique_name.toLowerCase().includes(q)
    );

    return matchesTactic || matchesTechnique;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice
        isLiveApi={!error && !isLoading}
        endpointInfo={
          activeTab === 'rules'
            ? 'GET /api/detection-rules · POST /simulate · GET /sigma'
            : 'GET /api/mitre/matrix (ATT&CK Enterprise Matrix)'
        }
        customMessage="Deterministic detection rules, dry-run event simulations, Sigma YAML exports, and MITRE ATT&CK coverage matrix."
      />

      {/* Top Navigation Tabs */}
      <div
        style={{
          display: 'flex',
          gap: '0.5rem',
          borderBottom: '1px solid var(--border-color)',
          paddingBottom: '0.25rem',
        }}
      >
        <button
          type="button"
          onClick={() => setActiveTab('rules')}
          className="btn"
          style={{
            backgroundColor: activeTab === 'rules' ? 'var(--color-primary)' : 'transparent',
            color: activeTab === 'rules' ? '#FFFFFF' : 'var(--text-secondary)',
            fontWeight: 600,
            fontSize: '0.825rem',
            padding: '0.45rem 1rem',
            borderRadius: 'var(--radius-md)',
            border: 'none',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.45rem',
            cursor: 'pointer',
          }}
        >
          <Layers size={15} />
          <span>Detection Rules</span>
          <span
            style={{
              fontSize: '0.7rem',
              backgroundColor: activeTab === 'rules' ? 'rgba(255,255,255,0.2)' : 'var(--bg-secondary)',
              color: activeTab === 'rules' ? '#FFFFFF' : 'var(--text-muted)',
              padding: '0.1rem 0.4rem',
              borderRadius: 'var(--radius-full)',
            }}
          >
            {rules.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('mitre')}
          className="btn"
          style={{
            backgroundColor: activeTab === 'mitre' ? 'var(--color-primary)' : 'transparent',
            color: activeTab === 'mitre' ? '#FFFFFF' : 'var(--text-secondary)',
            fontWeight: 600,
            fontSize: '0.825rem',
            padding: '0.45rem 1rem',
            borderRadius: 'var(--radius-md)',
            border: 'none',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.45rem',
            cursor: 'pointer',
          }}
        >
          <Shield size={15} />
          <span>MITRE ATT&CK Matrix</span>
          {mitreData && (
            <span
              style={{
                fontSize: '0.7rem',
                backgroundColor: activeTab === 'mitre' ? 'rgba(255,255,255,0.2)' : 'var(--bg-secondary)',
                color: activeTab === 'mitre' ? '#FFFFFF' : 'var(--text-muted)',
                padding: '0.1rem 0.4rem',
                borderRadius: 'var(--radius-full)',
              }}
            >
              {mitreData.summary.overall_coverage_pct}%
            </span>
          )}
        </button>
      </div>

      {/* TAB 1: DETECTION RULES INVENTORY */}
      {activeTab === 'rules' && (
        <>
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

                    {/* Action Controls & Trigger Stats */}
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.75rem' }}>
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
                            backgroundColor: rule.status === 'active' ? 'var(--color-emerald-bg)' : 'var(--bg-hover)',
                            color: rule.status === 'active' ? 'var(--color-success)' : 'var(--text-muted)',
                            borderColor: rule.status === 'active' ? 'var(--color-emerald-border)' : 'var(--border-color)',
                          }}
                        >
                          {rule.status === 'active' ? '● Active' : '○ Disabled'}
                        </button>
                      </div>

                      {/* Phase 09 Step 3: Simulation and Sigma Export Buttons */}
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleOpenSimulation(rule)}
                          title="Simulate rule evaluation against historical security events"
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.35rem',
                            fontSize: '0.75rem',
                            padding: '0.35rem 0.75rem',
                          }}
                        >
                          <Play size={13} color="var(--color-primary)" />
                          <span>Simulate</span>
                        </button>

                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleOpenSigma(rule)}
                          title="Export rule to standard Sigma YAML format"
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '0.35rem',
                            fontSize: '0.75rem',
                            padding: '0.35rem 0.75rem',
                          }}
                        >
                          <FileCode size={13} color="var(--text-secondary)" />
                          <span>Sigma YAML</span>
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {/* TAB 2: MITRE ATT&CK ENTERPRISE MATRIX */}
      {activeTab === 'mitre' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {/* Header Summary & Metrics */}
          <div className="card" style={{ padding: '1.25rem' }}>
            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '1rem',
                marginBottom: '1rem',
              }}
            >
              <div>
                <h3 style={{ margin: 0, fontSize: '1.15rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <Shield size={18} color="var(--color-primary)" />
                  <span>MITRE ATT&CK Enterprise Matrix</span>
                </h3>
                <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                  Defensive posture mapping across standard Enterprise tactics. Distinguishes mapped rule logic from empirical incident telemetry.
                </p>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                <div className="input-with-icon" style={{ width: '220px' }}>
                  <span className="input-icon">
                    <Search size={15} />
                  </span>
                  <input
                    type="text"
                    className="input"
                    placeholder="Search tactic or technique..."
                    value={mitreSearch}
                    onChange={(e) => setMitreSearch(e.target.value)}
                  />
                </div>

                <select
                  className="select"
                  style={{ width: '150px' }}
                  value={mitreCoverageFilter}
                  onChange={(e) => setMitreCoverageFilter(e.target.value as 'all' | 'covered' | 'uncovered')}
                  aria-label="Filter matrix by coverage"
                >
                  <option value="all">All Tactics (14)</option>
                  <option value="covered">Covered Only</option>
                  <option value="uncovered">Uncovered Only</option>
                </select>

                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={fetchMitreMatrix}
                  disabled={isLoadingMitre}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                >
                  <RefreshCw size={13} className={isLoadingMitre ? 'spin' : ''} />
                  <span>Refresh</span>
                </button>
              </div>
            </div>

            {/* Metrics Cards */}
            {mitreData && (
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))',
                  gap: '0.75rem',
                }}
              >
                <div
                  style={{
                    backgroundColor: 'var(--bg-secondary)',
                    padding: '0.75rem',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 600 }}>
                    TACTICS COVERED
                  </div>
                  <div style={{ fontSize: '1.35rem', fontWeight: 800, color: 'var(--text-main)', marginTop: '0.2rem' }}>
                    {mitreData.summary.covered_tactics} / {mitreData.summary.total_tactics}
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--color-success)', marginTop: '0.1rem' }}>
                    {((mitreData.summary.covered_tactics / mitreData.summary.total_tactics) * 100).toFixed(0)}% Tactic Coverage
                  </div>
                </div>

                <div
                  style={{
                    backgroundColor: 'var(--bg-secondary)',
                    padding: '0.75rem',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 600 }}>
                    TECHNIQUES MAPPED
                  </div>
                  <div style={{ fontSize: '1.35rem', fontWeight: 800, color: 'var(--text-main)', marginTop: '0.2rem' }}>
                    {mitreData.summary.mapped_techniques_count} / {mitreData.summary.total_techniques_catalog}
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--color-primary)', marginTop: '0.1rem' }}>
                    {mitreData.summary.overall_coverage_pct}% Catalog Coverage
                  </div>
                </div>

                <div
                  style={{
                    backgroundColor: 'var(--bg-secondary)',
                    padding: '0.75rem',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 600 }}>
                    ACTIVE DEFENSIVE RULES
                  </div>
                  <div style={{ fontSize: '1.35rem', fontWeight: 800, color: 'var(--text-main)', marginTop: '0.2rem' }}>
                    {mitreData.summary.total_active_rules}
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '0.1rem' }}>
                    Mapped signatures
                  </div>
                </div>

                <div
                  style={{
                    backgroundColor: 'var(--bg-secondary)',
                    padding: '0.75rem',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 600 }}>
                    OBSERVED INCIDENTS
                  </div>
                  <div style={{ fontSize: '1.35rem', fontWeight: 800, color: 'var(--text-main)', marginTop: '0.2rem' }}>
                    {mitreData.summary.total_observed_incidents}
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '0.1rem' }}>
                    Correlated telemetry
                  </div>
                </div>
              </div>
            )}

            {/* MITRE Efficacy Disclaimer */}
            <div
              style={{
                marginTop: '1rem',
                padding: '0.75rem 1rem',
                backgroundColor: 'var(--color-primary-light)',
                border: '1px solid var(--color-primary-border)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '0.75rem',
                color: 'var(--color-info-text)',
                display: 'flex',
                alignItems: 'flex-start',
                gap: '0.5rem',
              }}
            >
              <Info size={16} style={{ flexShrink: 0, marginTop: '0.1rem' }} />
              <div>
                <strong>Defensive Coverage Disclaimer:</strong>{' '}
                {mitreData?.summary.disclaimer ||
                  'Defensive coverage indicates deterministic rule mapping only. It does not certify empirical detection efficacy or guarantee prevention against novel evasion techniques.'}
              </div>
            </div>
          </div>

          {/* Loading MITRE State */}
          {isLoadingMitre && <LoadingSpinner message="Evaluating MITRE ATT&CK coverage across active rules..." />}

          {/* MITRE Error State */}
          {!isLoadingMitre && mitreError && (
            <ErrorMessage
              title="Unable to Load MITRE ATT&CK Matrix"
              message={mitreError}
              onRetry={fetchMitreMatrix}
            />
          )}

          {/* MITRE Empty State */}
          {!isLoadingMitre && !mitreError && filteredTactics && filteredTactics.length === 0 && (
            <EmptyState
              title="No MITRE Tactics Found"
              description="No tactics match the current search query or filter selection."
              onReset={() => {
                setMitreSearch('');
                setMitreCoverageFilter('all');
              }}
            />
          )}

          {/* Tactics Grid */}
          {!isLoadingMitre && !mitreError && filteredTactics && filteredTactics.length > 0 && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(min(100%, 340px), 1fr))', gap: '1rem' }}>
              {filteredTactics.map((tactic) => (
                <div
                  key={tactic.tactic_id}
                  className="card"
                  style={{
                    padding: '1.25rem',
                    borderTop: tactic.is_covered
                      ? '3px solid var(--color-success)'
                      : '3px solid var(--border-hover)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.85rem',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <code style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                          {tactic.tactic_id}
                        </code>
                        <span
                          style={{
                            fontSize: '0.675rem',
                            fontWeight: 700,
                            padding: '0.15rem 0.45rem',
                            borderRadius: 'var(--radius-full)',
                            backgroundColor: tactic.is_covered ? 'var(--color-emerald-bg)' : 'var(--bg-hover)',
                            color: tactic.is_covered ? 'var(--color-success)' : 'var(--text-muted)',
                            border: `1px solid ${tactic.is_covered ? 'var(--color-emerald-border)' : 'var(--border-color)'}`,
                          }}
                        >
                          {tactic.is_covered ? 'Covered' : 'Uncovered'}
                        </span>
                      </div>
                      <h4 style={{ margin: '0.25rem 0 0 0', fontSize: '0.95rem', fontWeight: 700 }}>
                        {tactic.tactic_name}
                      </h4>
                    </div>

                    <div style={{ textAlign: 'right', fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                      <div><strong>{tactic.mapped_rules_count}</strong> active rules</div>
                      <div><strong>{tactic.observed_incidents_count}</strong> incidents</div>
                    </div>
                  </div>

                  <p style={{ margin: 0, fontSize: '0.775rem', color: 'var(--text-secondary)', lineHeight: 1.4 }}>
                    {tactic.description}
                  </p>

                  {/* Techniques list */}
                  <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.75rem' }}>
                    <div style={{ fontSize: '0.7rem', fontWeight: 700, color: 'var(--text-muted)', marginBottom: '0.5rem' }}>
                      CORE TECHNIQUES ({tactic.techniques.length})
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                      {tactic.techniques.map((tech) => (
                        <div
                          key={tech.technique_id}
                          style={{
                            padding: '0.6rem 0.75rem',
                            borderRadius: 'var(--radius-sm)',
                            backgroundColor: tech.is_covered ? 'var(--color-success-bg)' : 'var(--bg-secondary)',
                            border: `1px solid ${tech.is_covered ? 'var(--color-success-border)' : 'var(--border-color)'}`,
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                              <code style={{ fontSize: '0.725rem', fontWeight: 700 }}>{tech.technique_id}</code>
                              <span style={{ fontSize: '0.775rem', fontWeight: 600, color: 'var(--text-main)' }}>
                                {tech.technique_name}
                              </span>
                            </div>

                            <span
                              style={{
                                fontSize: '0.65rem',
                                fontWeight: 700,
                                padding: '0.1rem 0.35rem',
                                borderRadius: 'var(--radius-sm)',
                                backgroundColor: tech.is_covered ? 'var(--color-success-bg)' : 'var(--bg-active)',
                                color: tech.is_covered ? 'var(--color-success-text)' : 'var(--text-secondary)',
                              }}
                            >
                              {tech.is_covered ? `${tech.active_rules_count} Rules` : 'No Rules'}
                            </span>
                          </div>

                          {/* Rule Mappings vs Observed Incidents */}
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              marginTop: '0.4rem',
                              fontSize: '0.7rem',
                              color: 'var(--text-secondary)',
                            }}
                          >
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
                              <Layers size={11} />
                              {tech.mapped_rules.length > 0 ? (
                                <span>
                                  Mapped:{' '}
                                  {tech.mapped_rules.map((r) => r.rule_code).join(', ')}
                                </span>
                              ) : (
                                <span>No mapped detection rules</span>
                              )}
                            </span>

                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}>
                              <Activity size={11} />
                              <span>{tech.observed_incidents_count} incidents observed</span>
                            </span>
                          </div>

                          {tech.mapping_rationale && (
                            <div
                              style={{
                                marginTop: '0.35rem',
                                fontSize: '0.675rem',
                                color: 'var(--text-muted)',
                                fontStyle: 'italic',
                              }}
                            >
                              Rationale: {tech.mapping_rationale}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* SIMULATION MODAL (Phase 09 Step 3) */}
      {simulationRule && (
        <Modal
          isOpen={true}
          onClose={() => setSimulationRule(null)}
          title={`Detection Rule Simulator — ${simulationRule.code}`}
          subtitle={`Simulate ${simulationRule.name} against historical telemetry.`}
          maxWidth="700px"
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {/* Dry Run Notice */}
            <div
              style={{
                padding: '0.65rem 0.85rem',
                backgroundColor: 'var(--color-primary-light)',
                border: '1px solid var(--color-primary-border)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '0.75rem',
                color: 'var(--color-info-text)',
                display: 'flex',
                alignItems: 'flex-start',
                gap: '0.5rem',
              }}
            >
              <Info size={16} style={{ flexShrink: 0, marginTop: '0.1rem' }} />
              <div>
                <strong>Dry-Run Simulation:</strong> Replays stored historical security events against rule criteria.
                No operational incidents, alerts, or system records are created or modified.
              </div>
            </div>

            {/* Viewer RBAC Warning if viewer */}
            {isViewer && (
              <div
                style={{
                  padding: '0.65rem 0.85rem',
                  backgroundColor: 'var(--color-warning-bg)',
                  border: '1px solid var(--color-warning-border)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.75rem',
                  color: 'var(--color-warning-text)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                }}
              >
                <AlertTriangle size={16} />
                <span>
                  <strong>Read-Only Role:</strong> Your account has Viewer privileges. Running live simulations requires Analyst or Administrator role.
                </span>
              </div>
            )}

            {/* Simulation Parameter Controls */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '1rem',
                padding: '0.75rem',
                backgroundColor: 'var(--bg-secondary)',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-color)',
                flexWrap: 'wrap',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.775rem' }}>
                <label htmlFor="sim-limit" style={{ fontWeight: 600 }}>Event Scan Limit:</label>
                <select
                  id="sim-limit"
                  className="select"
                  style={{ width: '100px', padding: '0.25rem 0.5rem', fontSize: '0.75rem' }}
                  value={simulationLimit}
                  onChange={(e) => setSimulationLimit(Number(e.target.value))}
                >
                  <option value={50}>50 events</option>
                  <option value={100}>100 events</option>
                  <option value={200}>200 events</option>
                  <option value={500}>500 events</option>
                </select>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.775rem' }}>
                <label htmlFor="sim-days" style={{ fontWeight: 600 }}>Historical Window:</label>
                <select
                  id="sim-days"
                  className="select"
                  style={{ width: '110px', padding: '0.25rem 0.5rem', fontSize: '0.75rem' }}
                  value={simulationDaysBack}
                  onChange={(e) => setSimulationDaysBack(Number(e.target.value))}
                >
                  <option value={7}>Last 7 days</option>
                  <option value={30}>Last 30 days</option>
                  <option value={90}>Last 90 days</option>
                </select>
              </div>

              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => executeSimulation(simulationRule.id, simulationLimit, simulationDaysBack)}
                disabled={isSimulating}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', marginLeft: 'auto' }}
              >
                <Play size={13} />
                <span>{isSimulating ? 'Evaluating...' : 'Re-run Simulation'}</span>
              </button>
              <div style={{ width: '100%', fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
                Scope applied on backend: up to <strong>{simulationLimit}</strong> newest stored events within the last{' '}
                <strong>{simulationDaysBack}</strong> UTC day{simulationDaysBack === 1 ? '' : 's'}.
              </div>
            </div>

            {/* Loading Spinner */}
            {isSimulating && <LoadingSpinner message="Replaying stored events through detection criteria..." />}

            {/* Error Message */}
            {!isSimulating && simulationError && (
              <div
                style={{
                  padding: '0.75rem 1rem',
                  backgroundColor: 'var(--color-danger-bg)',
                  border: '1px solid var(--color-danger-border)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.775rem',
                  color: 'var(--color-danger-text)',
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: '0.5rem',
                }}
              >
                <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: '0.1rem' }} />
                <div>
                  <strong>Simulation Error:</strong> {simulationError}
                </div>
              </div>
            )}

            {/* Results Display */}
            {!isSimulating && simulationResult && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                {/* Metric Summary Cards */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '0.5rem' }}>
                  <div
                    style={{
                      backgroundColor: 'var(--bg-secondary)',
                      padding: '0.6rem',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-color)',
                      textAlign: 'center',
                    }}
                  >
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-secondary)' }}>EVENTS SCANNED</div>
                    <div style={{ fontSize: '1.2rem', fontWeight: 800, color: 'var(--text-main)' }}>
                      {simulationResult.events_scanned}
                    </div>
                  </div>

                  <div
                    style={{
                      backgroundColor: 'var(--bg-secondary)',
                      padding: '0.6rem',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-color)',
                      textAlign: 'center',
                    }}
                  >
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-secondary)' }}>MATCHES FOUND</div>
                    <div
                      style={{
                        fontSize: '1.2rem',
                        fontWeight: 800,
                        color: simulationResult.match_count > 0 ? 'var(--severity-critical)' : 'var(--color-success)',
                      }}
                    >
                      {simulationResult.match_count}
                    </div>
                  </div>

                  <div
                    style={{
                      backgroundColor: 'var(--bg-secondary)',
                      padding: '0.6rem',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-color)',
                      textAlign: 'center',
                    }}
                  >
                    <div style={{ fontSize: '0.675rem', color: 'var(--text-secondary)' }}>MATCH RATE</div>
                    <div style={{ fontSize: '1.2rem', fontWeight: 800, color: 'var(--text-main)' }}>
                      {simulationResult.events_scanned > 0
                        ? `${((simulationResult.match_count / simulationResult.events_scanned) * 100).toFixed(1)}%`
                        : '0.0%'}
                    </div>
                  </div>
                </div>

                {/* Partial Simulation / Limitations Banner */}
                {!simulationResult.is_full_simulation && (
                  <div
                    style={{
                      padding: '0.65rem 0.85rem',
                      backgroundColor: 'var(--color-warning-bg)',
                      border: '1px solid var(--color-warning-border)',
                      borderRadius: 'var(--radius-sm)',
                      fontSize: '0.75rem',
                      color: 'var(--color-warning-text)',
                    }}
                  >
                    <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: '0.35rem', marginBottom: '0.2rem' }}>
                      <AlertTriangle size={14} />
                      <span>Partial Evaluation Notice (Limitations Apply):</span>
                    </div>
                    <div>{simulationResult.evaluation_notes}</div>
                    {simulationResult.unsupported_conditions.length > 0 && (
                      <div style={{ marginTop: '0.25rem', fontSize: '0.7rem' }}>
                        Unsupported criteria: <code>{simulationResult.unsupported_conditions.join(', ')}</code>
                      </div>
                    )}
                  </div>
                )}

                {/* Conditions Evaluated */}
                {simulationResult.conditions_evaluated.length > 0 && (
                  <div style={{ fontSize: '0.725rem', color: 'var(--text-secondary)' }}>
                    Evaluated conditions: <code>{simulationResult.conditions_evaluated.join(' AND ')}</code>
                  </div>
                )}

                {/* Sample Matches List */}
                <div>
                  <div style={{ fontSize: '0.725rem', fontWeight: 700, color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                    SAMPLE MATCHES ({simulationResult.matched_events.length})
                  </div>

                  {simulationResult.matched_events.length === 0 ? (
                    <div
                      style={{
                        padding: '1rem',
                        textAlign: 'center',
                        fontSize: '0.75rem',
                        color: 'var(--text-muted)',
                        backgroundColor: 'var(--bg-secondary)',
                        borderRadius: 'var(--radius-sm)',
                      }}
                    >
                      No historical security events matched this rule's evaluated conditions.
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', maxHeight: '180px', overflowY: 'auto' }}>
                      {simulationResult.matched_events.map((evt) => (
                        <div
                          key={evt.event_id}
                          style={{
                            padding: '0.45rem 0.65rem',
                            borderRadius: 'var(--radius-sm)',
                            backgroundColor: 'var(--bg-secondary)',
                            border: '1px solid var(--border-color)',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            fontSize: '0.725rem',
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <Badge variant={evt.severity.toLowerCase() as Severity} showDot>
                              {evt.severity}
                            </Badge>
                            <span style={{ fontWeight: 600 }}>{evt.event_type}</span>
                            <span style={{ color: 'var(--text-secondary)' }}>({evt.source_ip})</span>
                          </div>
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.675rem' }}>{evt.timestamp}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Disclaimer Text */}
                <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)', borderTop: '1px solid var(--border-color)', paddingTop: '0.5rem' }}>
                  {simulationResult.disclaimer}
                </div>
              </div>
            )}

            {/* Footer Close Button */}
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '0.5rem' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setSimulationRule(null)}
              >
                Close Simulator
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* SIGMA EXPORT MODAL (Phase 09 Step 3) */}
      {sigmaRule && (
        <Modal
          isOpen={true}
          onClose={() => setSigmaRule(null)}
          title={`Sigma Rule Export — ${sigmaRule.code}`}
          subtitle={`Export ${sigmaRule.name} as cross-platform Sigma YAML`}
          maxWidth="700px"
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {/* Loading */}
            {isExportingSigma && <LoadingSpinner message="Converting detection rule to Sigma YAML..." />}

            {/* Error (especially 422 for velocity rules) */}
            {!isExportingSigma && sigmaError && (
              <div
                style={{
                  padding: '0.75rem 1rem',
                  backgroundColor: 'var(--color-danger-bg)',
                  border: '1px solid var(--color-danger-border)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.775rem',
                  color: 'var(--color-danger-text)',
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: '0.5rem',
                }}
              >
                <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: '0.1rem' }} />
                <div>
                  <strong>Export Limitation:</strong> {sigmaError}
                </div>
              </div>
            )}

            {/* Success Result */}
            {!isExportingSigma && sigmaResult && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                <div
                  style={{
                    padding: '0.65rem 0.85rem',
                    backgroundColor: 'var(--color-primary-light)',
                    border: '1px solid var(--color-primary-border)',
                    borderRadius: 'var(--radius-sm)',
                    fontSize: '0.75rem',
                    color: 'var(--color-info-text)',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '0.5rem',
                  }}
                >
                  <Info size={16} style={{ flexShrink: 0, marginTop: '0.1rem' }} />
                  <div>
                    <strong>Cross-Platform Rule Export:</strong> {sigmaResult.export_notes}
                  </div>
                </div>

                {/* YAML Code Area */}
                <div style={{ position: 'relative' }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      backgroundColor: '#1E293B',
                      color: 'var(--text-muted)',
                      padding: '0.4rem 0.75rem',
                      borderTopLeftRadius: 'var(--radius-sm)',
                      borderTopRightRadius: 'var(--radius-sm)',
                      fontSize: '0.7rem',
                      fontFamily: 'monospace',
                    }}
                  >
                    <span>{sigmaRule.code.toLowerCase()}_sigma.yml</span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(sigmaResult.sigma_yaml);
                        setCopiedSigma(true);
                        setTimeout(() => setCopiedSigma(false), 2000);
                      }}
                      style={{
                        background: 'none',
                        border: 'none',
                        color: copiedSigma ? '#34D399' : '#CBD5E1',
                        cursor: 'pointer',
                        fontSize: '0.7rem',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '0.3rem',
                      }}
                    >
                      {copiedSigma ? <Check size={12} /> : <Copy size={12} />}
                      <span>{copiedSigma ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>

                  <pre
                    style={{
                      margin: 0,
                      padding: '0.85rem',
                      backgroundColor: '#0F172A',
                      color: '#F8FAFC',
                      borderBottomLeftRadius: 'var(--radius-sm)',
                      borderBottomRightRadius: 'var(--radius-sm)',
                      fontSize: '0.75rem',
                      fontFamily: 'Consolas, Monaco, "Courier New", monospace',
                      lineHeight: 1.45,
                      maxHeight: '260px',
                      overflowY: 'auto',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-all',
                    }}
                  >
                    {sigmaResult.sigma_yaml}
                  </pre>
                </div>

                {/* Disclaimer */}
                <div style={{ fontSize: '0.675rem', color: 'var(--text-muted)' }}>
                  {sigmaResult.disclaimer}
                </div>
              </div>
            )}

            {/* Footer Buttons */}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setSigmaRule(null)}
              >
                Close
              </button>

              {sigmaResult && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={handleDownloadSigma}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                >
                  <Download size={13} />
                  <span>Download .yml</span>
                </button>
              )}
            </div>
          </div>
        </Modal>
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
              backgroundColor: 'var(--color-primary-light)',
              border: '1px solid var(--color-primary-border)',
              borderRadius: 'var(--radius-md)',
              marginBottom: '1rem',
              fontSize: '0.75rem',
              color: 'var(--color-info-text)',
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

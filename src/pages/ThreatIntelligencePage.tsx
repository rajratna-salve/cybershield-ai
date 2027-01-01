import React, { useState, useEffect, useSyncExternalStore } from 'react';
import {
  Globe2,
  Search,
  ShieldAlert,
  Hash,
  Server,
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  AlertCircle,
  Loader2,
  X,
} from 'lucide-react';
import { api, mapThreatIndicator } from '../api/client';
import { MOCK_IOCS } from '../data/mockData';
import { DemoNotice } from '../components/common/DemoNotice';
import { createThreatIntelStore } from './threatIntelHelpers';

export const ThreatIntelligencePage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'all' | 'ip' | 'domain' | 'hash' | 'cve'>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [lookupQuery, setLookupQuery] = useState('');
  const [lookupResult, setLookupResult] = useState<string | null>(null);
  const [isLookingUp, setIsLookingUp] = useState(false);

  const [store] = useState(() =>
    createThreatIntelStore({
      apiPort: api,
      mapIndicator: mapThreatIndicator,
      initialIocs: MOCK_IOCS,
    })
  );
  const { iocs, blockingIds, actionError, actionSuccess } = useSyncExternalStore(
    store.subscribe,
    store.getSnapshot
  );

  // Load curated indicators from backend on mount with fallback
  useEffect(() => {
    let isMounted = true;
    api
      .getThreatIndicators()
      .then((res) => {
        if (isMounted && res.items.length > 0) {
          store.setIocs(res.items.map(mapThreatIndicator));
        }
      })
      .catch(() => {
        // Fallback to local curated mock data if backend unavailable
      });
    return () => {
      isMounted = false;
    };
  }, [store]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookupQuery.trim()) return;

    setIsLookingUp(true);
    try {
      const res = await api.lookupThreatIndicator(lookupQuery.trim());
      setLookupResult(res.reputation_summary);
    } catch {
      // Fallback simulated local lookup
      const clean = lookupQuery.trim().toLowerCase().replace('[.]', '.');
      const localMatch = iocs.find(
        (i) => i.indicator.toLowerCase().replace('[.]', '.') === clean
      );
      if (localMatch) {
        setLookupResult(
          `Simulated Reputation for "${lookupQuery}": Classified ${localMatch.status.toUpperCase()} (Risk Score ${localMatch.threatScore}/100). Correlated with ${localMatch.adversary}. Confidence: ${localMatch.confidence}. (Local Synthetic Feed).`
        );
      } else {
        setLookupResult(
          `No matching malicious reputation records found in simulated threat feed for "${lookupQuery}".`
        );
      }
    } finally {
      setIsLookingUp(false);
    }
  };

  const handleBlockIOC = async (id: string) => {
    await store.blockIOC(id);
  };

  const filteredIocs = iocs.filter((ioc) => {
    const matchesTab = activeTab === 'all' || ioc.type === activeTab;
    const matchesSearch =
      ioc.indicator.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ioc.adversary.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ioc.tags.some((t) => t.toLowerCase().includes(searchTerm.toLowerCase()));
    return matchesTab && matchesSearch;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice
        customMessage="Curated synthetic threat intelligence feed for testing and demonstrations. No external feeds (MISP / AlienVault OTX) are connected."
      />


      {/* Instant Indicator Lookup Sandbox */}
      <div className="card" style={{ borderColor: 'var(--color-primary-border)', backgroundColor: 'var(--bg-secondary)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
          <Search size={18} color="var(--color-primary)" />
          <h3 style={{ margin: 0, fontSize: '1rem', color: 'var(--color-primary)' }}>
            Real-Time Threat Intelligence & Reputation Lookup
          </h3>
        </div>
        <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '0.85rem' }}>
          Query external reputation feeds for suspicious IPv4 addresses, domains, file hashes (SHA-256), or CVE advisories.
        </p>

        <form onSubmit={handleLookup} style={{ display: 'flex', gap: '0.5rem' }}>
          <input
            type="text"
            className="input"
            placeholder="e.g. 185.220.101.42, telemetry-cdn-updates.top, or CVE-2024-3400..."
            value={lookupQuery}
            onChange={(e) => setLookupQuery(e.target.value)}
            style={{ backgroundColor: 'var(--bg-main)' }}
          />
          <button type="submit" className="btn btn-primary" disabled={isLookingUp}>
            {isLookingUp ? 'Analyzing...' : 'Analyze IOC'}
          </button>

        </form>

        {lookupResult && (
          <div
            style={{
              marginTop: '0.85rem',
              padding: '0.85rem',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--bg-main)',
              border: '1px solid var(--color-primary-border)',
              fontSize: '0.825rem',
              lineHeight: 1.5,
              color: 'var(--text-main)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontWeight: 700, color: 'var(--severity-critical)', marginBottom: '0.25rem' }}>
              <ShieldAlert size={15} />
              Threat Intelligence Correlation Match
            </div>
            {lookupResult}
          </div>
        )}
      </div>

      {/* Indicators Feed Card */}
      <div className="card">
        {actionError && (
          <div
            role="alert"
            style={{
              marginBottom: '1rem',
              padding: '0.75rem 1rem',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--color-danger-bg)',
              border: '1px solid var(--color-danger-border)',
              color: 'var(--color-danger-text)',
              fontSize: '0.825rem',
              fontWeight: 600,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.75rem',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <AlertCircle size={16} />
              <span>{actionError}</span>
            </div>
            <button
              type="button"
              onClick={() => store.clearFeedback()}
              className="btn btn-ghost btn-sm"
              aria-label="Dismiss error notification"
              style={{ padding: '0.2rem', color: 'var(--color-danger-text)' }}
            >
              <X size={14} />
            </button>
          </div>
        )}

        {actionSuccess && (
          <div
            role="status"
            style={{
              marginBottom: '1rem',
              padding: '0.75rem 1rem',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--color-success-bg)',
              border: '1px solid var(--color-success-border)',
              color: 'var(--color-success-text)',
              fontSize: '0.825rem',
              fontWeight: 600,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.75rem',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <CheckCircle2 size={16} />
              <span>{actionSuccess}</span>
            </div>
            <button
              type="button"
              onClick={() => store.clearFeedback()}
              className="btn btn-ghost btn-sm"
              aria-label="Dismiss confirmation notification"
              style={{ padding: '0.2rem', color: 'var(--color-success-text)' }}
            >
              <X size={14} />
            </button>
          </div>
        )}

        {/* Navigation Tabs */}
        <div className="tabs">
          {[
            { id: 'all', label: 'All Indicators', icon: Globe2 },
            { id: 'ip', label: 'Malicious IPs', icon: Server },
            { id: 'domain', label: 'C2 Domains', icon: Globe2 },
            { id: 'hash', label: 'File Hashes', icon: Hash },
            { id: 'cve', label: 'CVE Vulnerabilities', icon: AlertTriangle },
          ].map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as any)}
                className={`tab-btn ${activeTab === tab.id ? 'active' : ''}`}
              >
                <Icon size={15} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {/* Search */}
        <div style={{ marginBottom: '1rem', width: '300px' }}>
          <div className="input-with-icon">
            <span className="input-icon">
              <Search size={15} />
            </span>
            <input
              type="text"
              className="input"
              placeholder="Filter IOCs, adversary or tags..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>
        </div>

        {/* IOC Table */}
        <div className="table-container">
          <table className="table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Indicator / Artifact</th>
                <th>Threat Score</th>
                <th>Threat Actor / Adversary</th>
                <th>Confidence</th>
                <th>Tags</th>
                <th>Status</th>
                <th>Enforcement</th>
              </tr>
            </thead>
            <tbody>
              {filteredIocs.map((ioc) => (
                <tr key={ioc.id}>
                  <td>
                    <span
                      style={{
                        textTransform: 'uppercase',
                        fontSize: '0.725rem',
                        fontWeight: 700,
                        padding: '0.2rem 0.45rem',
                        borderRadius: 'var(--radius-sm)',
                        backgroundColor: 'var(--bg-secondary)',
                        color: 'var(--color-primary)',
                      }}
                    >
                      {ioc.type}
                    </span>
                  </td>
                  <td>
                    <code style={{ fontSize: '0.825rem', fontWeight: 600 }}>{ioc.indicator}</code>
                  </td>
                  <td>
                    <span
                      style={{
                        fontWeight: 800,
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.85rem',
                        color:
                          ioc.threatScore >= 90
                            ? 'var(--severity-critical)'
                            : ioc.threatScore >= 70
                            ? 'var(--severity-high)'
                            : 'var(--severity-medium)',
                      }}
                    >
                      {ioc.threatScore}/100
                    </span>
                  </td>
                  <td style={{ fontWeight: 600, fontSize: '0.8rem' }}>{ioc.adversary}</td>
                  <td>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                      {ioc.confidence}
                    </span>
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                      {ioc.tags.map((tag, idx) => (
                        <span
                          key={idx}
                          style={{
                            fontSize: '0.675rem',
                            padding: '0.1rem 0.35rem',
                            backgroundColor: 'var(--bg-secondary)',
                            borderRadius: '4px',
                            color: 'var(--text-secondary)',
                            border: '1px solid var(--border-color)',
                          }}
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <span
                      style={{
                        fontSize: '0.75rem',
                        fontWeight: 600,
                        color: ioc.status === 'blocked' ? 'var(--severity-critical)' : 'var(--severity-medium)',
                      }}
                    >
                      {ioc.status.toUpperCase()}
                    </span>
                  </td>
                  <td>
                    {ioc.status === 'blocked' ? (
                      <span style={{ fontSize: '0.75rem', color: 'var(--severity-low)', display: 'inline-flex', alignItems: 'center', gap: '0.2rem', fontWeight: 600 }}>
                        <Check size={13} /> Blocked
                      </span>
                    ) : (
                      (() => {
                        const isBlocking = blockingIds.includes(ioc.id);
                        return (
                          <button
                            type="button"
                            onClick={() => void handleBlockIOC(ioc.id)}
                            disabled={isBlocking}
                            aria-busy={isBlocking}
                            className="btn btn-secondary btn-sm"
                            style={{ color: 'var(--severity-critical)' }}
                          >
                            {isBlocking ? (
                              <>
                                <Loader2 size={13} className="spin" />
                                Blocking...
                              </>
                            ) : (
                              <>
                                <Ban size={13} />
                                Block
                              </>
                            )}
                          </button>
                        );
                      })()
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

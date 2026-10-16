import React, { useState } from 'react';
import {
  CheckCircle2,
  Settings2,
  RefreshCw,
  Power,
} from 'lucide-react';
import { MOCK_INTEGRATIONS } from '../data/mockData';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import type { SecurityIntegration } from '../types';

export const IntegrationsPage: React.FC = () => {
  const [integrations, setIntegrations] = useState<SecurityIntegration[]>(MOCK_INTEGRATIONS);
  const [selectedConfig, setSelectedConfig] = useState<SecurityIntegration | null>(null);

  const toggleStatus = (id: string) => {
    setIntegrations((prev) =>
      prev.map((item) => {
        if (item.id === id) {
          const nextStatus = item.status === 'connected' ? 'disconnected' : 'connected';
          return {
            ...item,
            status: nextStatus,
            lastSync: nextStatus === 'connected' ? 'Just connected' : 'Disconnected',
          };
        }
        return item;
      })
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Enterprise security integration hub for multi-cloud, identity, EDR, and network telemetry." />

      {/* Header Info */}
      <div className="card" style={{ padding: '1.25rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '1rem' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: '1.1rem' }}>Telemetry Ingestion Connectors</h3>
            <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Normalize incoming security streams from enterprise cloud providers, endpoint sensors, and firewalls.
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <span style={{ fontSize: '0.8rem', fontWeight: 600, color: '#16A34A', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <CheckCircle2 size={16} /> 5 Connectors Healthy
            </span>
            <button
              onClick={() => alert('Simulated telemetry sync across all connectors.')}
              className="btn btn-secondary btn-sm"
            >
              <RefreshCw size={14} />
              <span>Sync All</span>
            </button>
          </div>
        </div>
      </div>

      {/* Connectors Grid */}
      <div className="grid-2">
        {integrations.map((item) => (
          <div
            key={item.id}
            className="card"
            style={{
              padding: '1.25rem',
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
              borderTop: item.status === 'connected' ? '3px solid var(--color-primary)' : '3px solid #CBD5E1',
            }}
          >
            <div>
              <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: '0.75rem' }}>
                <div>
                  <span
                    style={{
                      fontSize: '0.7rem',
                      fontWeight: 700,
                      textTransform: 'uppercase',
                      color: 'var(--text-muted)',
                      letterSpacing: '0.04em',
                    }}
                  >
                    {item.category}
                  </span>
                  <h4 style={{ margin: '0.15rem 0 0 0', fontSize: '1.05rem', fontWeight: 700 }}>
                    {item.name}
                  </h4>
                </div>

                <button
                  onClick={() => toggleStatus(item.id)}
                  style={{
                    padding: '0.3rem 0.65rem',
                    borderRadius: 'var(--radius-full)',
                    fontSize: '0.725rem',
                    fontWeight: 600,
                    cursor: 'pointer',
                    border: '1px solid',
                    backgroundColor: item.status === 'connected' ? '#ECFDF5' : '#F1F5F9',
                    color: item.status === 'connected' ? '#16A34A' : '#64748B',
                    borderColor: item.status === 'connected' ? '#A7F3D0' : '#E2E8F0',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.35rem',
                  }}
                >
                  <Power size={12} />
                  {item.status === 'connected' ? 'Connected' : 'Offline'}
                </button>
              </div>

              <p style={{ fontSize: '0.825rem', color: 'var(--text-secondary)', marginBottom: '1rem', lineHeight: 1.45 }}>
                {item.description}
              </p>
            </div>

            <div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '0.65rem 0.85rem',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--bg-secondary)',
                  fontSize: '0.75rem',
                  marginBottom: '0.85rem',
                }}
              >
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Throughput: </span>
                  <strong>{item.eventsPerSec.toLocaleString()} EPS</strong>
                </div>
                <div style={{ color: 'var(--text-secondary)' }}>
                  {item.lastSync}
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <code style={{ fontSize: '0.725rem', color: 'var(--text-muted)', maxWidth: '200px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {item.configKey}
                </code>

                <button
                  onClick={() => setSelectedConfig(item)}
                  className="btn btn-secondary btn-sm"
                >
                  <Settings2 size={13} />
                  Configure
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Integration Config Modal */}
      {selectedConfig && (
        <Modal
          isOpen={true}
          onClose={() => setSelectedConfig(null)}
          title={`Integration Parameters: ${selectedConfig.name}`}
          subtitle={`Category: ${selectedConfig.category}`}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div>
              <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Endpoint URL / ARN Reference:
              </label>
              <input
                type="text"
                className="input"
                defaultValue={selectedConfig.configKey}
              />
            </div>

            <div className="grid-2">
              <div>
                <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Buffer Ingestion Mode:
                </label>
                <select className="select" defaultValue="streaming">
                  <option value="streaming">Real-time Stream (Zero buffer)</option>
                  <option value="batch">Micro-Batch (500ms window)</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: '0.75rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  TLS Verification:
                </label>
                <select className="select" defaultValue="strict">
                  <option value="strict">Strict (mTLS 1.3 Enforced)</option>
                  <option value="standard">Standard TLS 1.2+</option>
                </select>
              </div>
            </div>

            <div style={{ padding: '0.85rem', backgroundColor: 'var(--bg-secondary)', borderRadius: 'var(--radius-md)', fontSize: '0.775rem', color: 'var(--text-secondary)' }}>
              🔒 All credentials, tokens, and certificates are encrypted in transit and stored in a simulated local HSM enclave.
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button onClick={() => setSelectedConfig(null)} className="btn btn-secondary">
                Cancel
              </button>
              <button
                onClick={() => {
                  alert(`Configuration saved for ${selectedConfig.name}`);
                  setSelectedConfig(null);
                }}
                className="btn btn-primary"
              >
                Save Changes
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

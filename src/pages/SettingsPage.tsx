import React, { useState } from 'react';
import {
  Database,
  Sliders,
  Sun,
  CheckCircle2,
  Save,
} from 'lucide-react';
import { DemoNotice } from '../components/common/DemoNotice';

export const SettingsPage: React.FC = () => {
  const [retentionDays, setRetentionDays] = useState('90');
  const [sensitivity, setSensitivity] = useState('standard');
  const [autoContainment, setAutoContainment] = useState(true);
  const [savedNotice, setSavedNotice] = useState(false);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2500);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Platform configurations govern ingestion windows, detection bounds, and automated response actions." />

      {savedNotice && (
        <div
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
          Platform settings successfully updated and saved.
        </div>
      )}

      <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
        {/* Retention Policy */}
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Database size={18} color="var(--color-primary)" />
                <span>Security Event Ingestion & Log Retention</span>
              </div>
              <div className="card-subtitle">
                Compliance storage windows for raw event streams and normalized indices
              </div>
            </div>
          </div>

          <div className="grid-2">
            <div>
              <label style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Hot Storage Search Window
              </label>
              <select
                className="select"
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
              >
                <option value="30">30 Days (Fast In-Memory Index)</option>
                <option value="90">90 Days (Recommended SOC Standard)</option>
                <option value="180">180 Days (Extended)</option>
                <option value="365">365 Days (Annual Compliance Archive)</option>
              </select>
            </div>

            <div>
              <label style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                Cold Storage Archive Compression
              </label>
              <select className="select" defaultValue="zstd">
                <option value="zstd">Zstandard (High Throughput / 8x Ratio)</option>
                <option value="gzip">Gzip Standard</option>
              </select>
            </div>
          </div>
        </div>

        {/* Threat Detection Engine Sensitivity */}
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Sliders size={18} color="var(--severity-high)" />
                <span>Detection Engine Tuning & Auto-Response</span>
              </div>
              <div className="card-subtitle">
                Calibrate false positive tolerance and automated host isolation triggers
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div className="grid-2">
              <div>
                <label style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Rule Engine Evaluation Frequency
                </label>
                <select
                  className="select"
                  value={sensitivity}
                  onChange={(e) => setSensitivity(e.target.value)}
                >
                  <option value="aggressive">Aggressive (Evaluate every 5 seconds)</option>
                  <option value="standard">Standard (Evaluate every 15 seconds)</option>
                  <option value="relaxed">Relaxed (Evaluate every 60 seconds)</option>
                </select>
              </div>

              <div>
                <label style={{ fontSize: '0.8rem', fontWeight: 600, display: 'block', marginBottom: '0.35rem' }}>
                  Auto-Containment Policy (EDR Quarantine)
                </label>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', height: '38px' }}>
                  <input
                    type="checkbox"
                    id="autoContain"
                    checked={autoContainment}
                    onChange={(e) => setAutoContainment(e.target.checked)}
                    style={{ width: '18px', height: '18px', cursor: 'pointer' }}
                  />
                  <label htmlFor="autoContain" style={{ fontSize: '0.825rem', cursor: 'pointer', fontWeight: 500 }}>
                    Automatically isolate endpoints on Critical C2 detections
                  </label>
                </div>
              </div>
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
                Corporate brand guidelines for CyberShield AI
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

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <span style={{ fontSize: '0.8rem', fontWeight: 600 }}>Active Palette:</span>
              <span className="badge badge-primary">Electric Blue (#2563EB)</span>
              <span className="badge badge-neutral">Pure White (#FFFFFF)</span>
              <span className="badge badge-neutral">Soft Slate (#F8FAFC)</span>
            </div>
          </div>
        </div>

        {/* Save Actions Bar */}
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
          <button type="submit" className="btn btn-primary">
            <Save size={15} />
            <span>Save All Configurations</span>
          </button>
        </div>
      </form>
    </div>
  );
};

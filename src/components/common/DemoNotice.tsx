import React from 'react';
import { ShieldAlert, Database, Info } from 'lucide-react';
import { DEMO_DATA_TAG } from '../../data/mockData';

interface DemoNoticeProps {
  customMessage?: string;
  isLiveApi?: boolean;
  endpointInfo?: string;
}

export const DemoNotice: React.FC<DemoNoticeProps> = ({
  customMessage,
  isLiveApi = false,
  endpointInfo,
}) => {
  return (
    <div className="demo-banner">
      <div className="demo-banner-left">
        <ShieldAlert size={16} color="var(--color-primary)" />
        <span>
          <strong style={{ letterSpacing: '0.02em' }}>{DEMO_DATA_TAG}</strong>
          {' — '}
          {customMessage ||
            'Simulated Security Operations Environment for Portfolio & Architecture Review. Not connected to a live physical enterprise network.'}
        </span>
      </div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '0.4rem',
          color: isLiveApi ? 'var(--color-success)' : 'var(--color-primary)',
          fontSize: '0.75rem',
          fontWeight: 600,
        }}
      >
        {isLiveApi ? (
          <>
            <Database size={14} />
            <span>{endpointInfo || 'FastAPI + SQLite Active'}</span>
          </>
        ) : (
          <>
            <Info size={14} />
            <span>Deterministic Rules Sandbox</span>
          </>
        )}
      </div>
    </div>
  );
};

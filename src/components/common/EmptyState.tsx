import React from 'react';
import { Database, RotateCcw } from 'lucide-react';

interface EmptyStateProps {
  title?: string;
  description?: string;
  onReset?: () => void;
  resetLabel?: string;
  minHeight?: string;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  title = 'No Records Found',
  description = 'No matching data was returned by the database. Try adjusting your search query or severity filters.',
  onReset,
  resetLabel = 'Reset Filters',
  minHeight = '220px',
}) => {
  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        textAlign: 'center',
        minHeight,
        padding: '2.5rem 1.5rem',
        gap: '0.75rem',
      }}
    >
      <div
        style={{
          width: '42px',
          height: '42px',
          borderRadius: '50%',
          backgroundColor: 'var(--bg-secondary)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: 'var(--text-muted)',
          border: '1px solid var(--border-color)',
        }}
      >
        <Database size={20} />
      </div>

      <div style={{ maxWidth: '420px' }}>
        <h4
          style={{
            fontSize: '0.95rem',
            fontWeight: 600,
            color: 'var(--text-main)',
            marginBottom: '0.25rem',
          }}
        >
          {title}
        </h4>
        <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', lineHeight: 1.45 }}>
          {description}
        </p>
      </div>

      {onReset && (
        <button onClick={onReset} className="btn btn-secondary btn-sm" style={{ marginTop: '0.25rem' }}>
          <RotateCcw size={13} />
          <span>{resetLabel}</span>
        </button>
      )}
    </div>
  );
};

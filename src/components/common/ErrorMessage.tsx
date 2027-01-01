import React from 'react';
import { AlertCircle, RotateCcw } from 'lucide-react';

interface ErrorMessageProps {
  title?: string;
  message: string;
  details?: string;
  onRetry?: () => void;
  minHeight?: string;
}

export const ErrorMessage: React.FC<ErrorMessageProps> = ({
  title = 'API Connection Error',
  message,
  details,
  onRetry,
  minHeight = '240px',
}) => {
  return (
    <div
      className="card"
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        textAlign: 'center',
        minHeight,
        padding: '2.5rem 1.5rem',
        backgroundColor: 'var(--color-danger-bg)',
        borderColor: 'var(--color-danger-border)',
        gap: '0.85rem',
      }}
      role="alert"
    >
      <div
        style={{
          width: '44px',
          height: '44px',
          borderRadius: '50%',
          backgroundColor: 'var(--color-danger-bg)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: 'var(--severity-critical)',
        }}
      >
        <AlertCircle size={24} />
      </div>

      <div style={{ maxWidth: '480px' }}>
        <h3
          style={{
            fontSize: '1rem',
            fontWeight: 700,
            color: 'var(--color-danger-text)',
            marginBottom: '0.25rem',
          }}
        >
          {title}
        </h3>
        <p style={{ fontSize: '0.825rem', color: 'var(--color-danger-text)', lineHeight: 1.5 }}>
          {message}
        </p>
        {details && (
          <pre
            style={{
              marginTop: '0.5rem',
              padding: '0.5rem 0.75rem',
              backgroundColor: 'var(--bg-main)',
              border: '1px solid var(--color-danger-border)',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.725rem',
              color: 'var(--color-danger-text)',
              textAlign: 'left',
              overflowX: 'auto',
            }}
          >
            {details}
          </pre>
        )}
      </div>

      {onRetry && (
        <button
          onClick={onRetry}
          className="btn btn-secondary btn-sm"
          style={{
            borderColor: 'var(--color-danger-border)',
            backgroundColor: 'var(--bg-main)',
            color: 'var(--color-danger-text)',
            marginTop: '0.25rem',
          }}
        >
          <RotateCcw size={14} />
          <span>Retry Request</span>
        </button>
      )}
    </div>
  );
};

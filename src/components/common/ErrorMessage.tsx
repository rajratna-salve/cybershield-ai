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
        backgroundColor: '#FEF2F2',
        borderColor: '#FECACA',
        gap: '0.85rem',
      }}
      role="alert"
    >
      <div
        style={{
          width: '44px',
          height: '44px',
          borderRadius: '50%',
          backgroundColor: '#FEE2E2',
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
            color: '#991B1B',
            marginBottom: '0.25rem',
          }}
        >
          {title}
        </h3>
        <p style={{ fontSize: '0.825rem', color: '#B91C1C', lineHeight: 1.5 }}>
          {message}
        </p>
        {details && (
          <pre
            style={{
              marginTop: '0.5rem',
              padding: '0.5rem 0.75rem',
              backgroundColor: '#FFFFFF',
              border: '1px solid #FECACA',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.725rem',
              color: '#7F1D1D',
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
            borderColor: '#FCA5A5',
            backgroundColor: '#FFFFFF',
            color: '#991B1B',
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

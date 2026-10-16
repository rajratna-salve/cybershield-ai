import React from 'react';
import type { Severity } from '../../types';

interface BadgeProps {
  children: React.ReactNode;
  variant?: Severity | 'active' | 'neutral' | 'primary';
  className?: string;
  showDot?: boolean;
}

export const Badge: React.FC<BadgeProps> = ({
  children,
  variant = 'neutral',
  className = '',
  showDot = false,
}) => {
  const getVariantClass = () => {
    switch (variant) {
      case 'critical':
        return 'badge-critical';
      case 'high':
        return 'badge-high';
      case 'medium':
        return 'badge-medium';
      case 'low':
        return 'badge-low';
      case 'active':
        return 'badge-active';
      case 'primary':
        return 'badge-primary';
      default:
        return 'badge-neutral';
    }
  };

  const getDotColor = () => {
    switch (variant) {
      case 'critical':
        return 'var(--severity-critical)';
      case 'high':
        return 'var(--severity-high)';
      case 'medium':
        return 'var(--severity-medium)';
      case 'low':
        return 'var(--severity-low)';
      case 'active':
        return 'var(--status-active)';
      case 'primary':
        return 'var(--color-primary)';
      default:
        return 'var(--text-secondary)';
    }
  };

  return (
    <span className={`badge ${getVariantClass()} ${className}`}>
      {showDot && (
        <span
          style={{
            width: '6px',
            height: '6px',
            borderRadius: '50%',
            backgroundColor: getDotColor(),
            display: 'inline-block',
          }}
        />
      )}
      {children}
    </span>
  );
};

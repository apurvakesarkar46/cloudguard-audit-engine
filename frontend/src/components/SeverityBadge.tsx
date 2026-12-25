import type { Severity } from '../types/api';

interface SeverityBadgeProps {
  severity: Severity | string;
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  const upper = severity.toUpperCase();
  const cls =
    upper === 'CRITICAL'
      ? 'badge-critical'
      : upper === 'HIGH'
        ? 'badge-high'
        : upper === 'MEDIUM'
          ? 'badge-medium'
          : upper === 'LOW'
            ? 'badge-low'
            : 'badge-info';

  return <span className={`badge ${cls}`}>{upper}</span>;
}

import { X, AlertTriangle, CheckCircle2, FileCode2 } from 'lucide-react';
import { useEffect } from 'react';
import type { Finding } from '../types/api';
import { SeverityBadge } from './SeverityBadge';

interface FindingModalProps {
  finding: Finding | null;
  onClose: () => void;
}

export function FindingModal({ finding, onClose }: FindingModalProps) {
  useEffect(() => {
    if (!finding) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [finding, onClose]);

  if (!finding) return null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="finding-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-panel">
        <div className="modal-header">
          <div style={{ minWidth: 0 }}>
            <div className="row" style={{ marginBottom: 8 }}>
              <SeverityBadge severity={finding.severity} />
              <span className="rule-code">{finding.rule_id}</span>
              <span className="badge-provider">{finding.provider}</span>
              <span className="badge badge-info">{finding.confidence} confidence</span>
            </div>
            <h2 id="finding-modal-title" style={{ margin: 0, fontSize: 18 }}>
              {finding.title}
            </h2>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onClose}
            aria-label="Close finding details"
          >
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div
            className="grid-2"
            style={{
              background: 'var(--bg-input)',
              padding: 14,
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border-subtle)',
              fontSize: 12.5,
              gap: 10,
            }}
          >
            <div>
              <span style={{ color: 'var(--text-subtle)' }}>Resource Name:</span>{' '}
              <strong className="mono">{finding.resource_name}</strong>
            </div>
            <div>
              <span style={{ color: 'var(--text-subtle)' }}>Category:</span>{' '}
              <strong>{finding.category}</strong>
            </div>
            <div>
              <span style={{ color: 'var(--text-subtle)' }}>Resource Type:</span>{' '}
              <span className="mono">{finding.resource_type}</span>
            </div>
            <div>
              <span style={{ color: 'var(--text-subtle)' }}>Region:</span>{' '}
              <span className="mono">{finding.region}</span>
            </div>
            <div style={{ gridColumn: '1 / -1' }}>
              <span style={{ color: 'var(--text-subtle)' }}>Resource ID:</span>{' '}
              <span className="mono" style={{ wordBreak: 'break-all' }}>
                {finding.resource_id}
              </span>
            </div>
            <div style={{ gridColumn: '1 / -1' }}>
              <span style={{ color: 'var(--text-subtle)' }}>Fingerprint:</span>{' '}
              <span className="mono" style={{ color: 'var(--accent-sky)' }}>
                {finding.fingerprint}
              </span>
            </div>
          </div>

          <section>
            <h3 className="card-title" style={{ marginBottom: 6 }}>
              Description &amp; Severity Rationale
            </h3>
            <p style={{ margin: '0 0 6px', color: 'var(--text-secondary)' }}>
              {finding.description}
            </p>
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-muted)' }}>
              {finding.rationale}
            </p>
          </section>

          <section>
            <div className="row" style={{ marginBottom: 8 }}>
              <FileCode2 size={15} color="var(--accent-sky)" />
              <h3 className="card-title">Observed Evidence</h3>
            </div>
            <pre className="evidence-box">
              {JSON.stringify(finding.evidence, null, 2)}
            </pre>
          </section>

          <section>
            <div className="row" style={{ marginBottom: 6 }}>
              <AlertTriangle size={15} color="var(--sev-high)" />
              <h3 className="card-title">Potential Impact</h3>
            </div>
            <p style={{ margin: 0, color: 'var(--text-secondary)' }}>{finding.impact}</p>
          </section>

          <section>
            <div className="row" style={{ marginBottom: 8 }}>
              <CheckCircle2 size={15} color="var(--status-ok)" />
              <h3 className="card-title">Recommended Remediation</h3>
            </div>
            <ol
              style={{
                margin: 0,
                paddingLeft: 20,
                color: 'var(--text-secondary)',
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              {finding.remediation.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </section>

          <div className="alert alert-info" style={{ fontSize: 12 }}>
            CloudGuard Audit never modifies cloud resources automatically. Review remediation
            steps in your infrastructure-as-code or staging environment before applying changes.
          </div>
        </div>
      </div>
    </div>
  );
}

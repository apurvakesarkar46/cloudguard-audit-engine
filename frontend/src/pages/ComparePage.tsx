import { AlertTriangle, CheckCircle2, GitCompareArrows, MinusCircle, PlusCircle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { FindingModal } from '../components/FindingModal';
import { SeverityBadge } from '../components/SeverityBadge';
import { ApiError, api } from '../services/api';
import type { AuditComparison, AuditSummary, Finding } from '../types/api';

interface ComparePageProps {
  initialBaselineId?: string | null;
}

export function ComparePage({ initialBaselineId }: ComparePageProps) {
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [baselineId, setBaselineId] = useState(initialBaselineId || '');
  const [currentId, setCurrentId] = useState('');
  const [comparison, setComparison] = useState<AuditComparison | null>(null);
  const [tab, setTab] = useState<'new' | 'resolved' | 'unchanged'>('new');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .listAudits(1, 50)
      .then((res) => {
        setAudits(res.items);
        if (res.items.length >= 2) {
          setCurrentId(res.items[0].id);
          setBaselineId((prev) => prev || res.items[1].id);
        } else if (res.items.length === 1) {
          setBaselineId((prev) => prev || res.items[0].id);
        }
      })
      .catch(() => setError('Failed to load audit list for comparison.'));
  }, []);

  const handleCompare = async () => {
    setError('');
    setComparison(null);
    if (!baselineId || !currentId) {
      setError('Select both a baseline scan and a current scan to compare.');
      return;
    }
    if (baselineId === currentId) {
      setError('Choose two different audit runs for a meaningful comparison.');
      return;
    }
    setLoading(true);
    try {
      const res = await api.compareAudits(baselineId, currentId);
      setComparison(res);
      if (res.summary.new > 0) setTab('new');
      else if (res.summary.resolved > 0) setTab('resolved');
      else setTab('unchanged');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Comparison failed.');
    } finally {
      setLoading(false);
    }
  };

  const activeList =
    tab === 'new'
      ? comparison?.new_findings || []
      : tab === 'resolved'
        ? comparison?.resolved_findings || []
        : comparison?.unchanged_findings || [];

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Scan Comparison</h1>
          <p>
            Diff findings between two snapshots using deterministic fingerprints (rule ID +
            provider + resource ID).
          </p>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 20 }}>
        <div className="grid-3" style={{ alignItems: 'end' }}>
          <div className="form-group">
            <label className="form-label" htmlFor="compare-baseline">
              Baseline Audit (Before)
            </label>
            <select
              id="compare-baseline"
              className="select"
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
            >
              <option value="">Select baseline scan...</option>
              {audits.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.provider.toUpperCase()} — {a.findings_count} findings)
                </option>
              ))}
            </select>
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="compare-current">
              Current Audit (After)
            </label>
            <select
              id="compare-current"
              className="select"
              value={currentId}
              onChange={(e) => setCurrentId(e.target.value)}
            >
              <option value="">Select current scan...</option>
              {audits.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.provider.toUpperCase()} — {a.findings_count} findings)
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            style={{ height: 38 }}
            disabled={loading || audits.length < 2}
            onClick={handleCompare}
          >
            {loading ? <span className="spinner" /> : <GitCompareArrows size={15} />}
            Compare Scans
          </button>
        </div>

        {audits.length < 2 && (
          <div className="alert alert-info" style={{ marginTop: 14 }}>
            Run at least two audits (for example, <strong>AWS Sample Snapshot</strong> and{' '}
            <strong>AWS Hardened v2 Snapshot</strong>) to compare findings.
          </div>
        )}

        {error && (
          <div className="alert alert-error" role="alert" style={{ marginTop: 14 }}>
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
        )}
      </div>

      {comparison && (
        <>
          <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
            <div className="kpi-card">
              <div className="kpi-top">
                <span>New Findings</span>
                <PlusCircle size={16} color="var(--sev-critical)" />
              </div>
              <div className="kpi-value" style={{ color: 'var(--sev-critical)' }}>
                {comparison.summary.new}
              </div>
              <div className="kpi-foot">Introduced since baseline</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-top">
                <span>Resolved Findings</span>
                <CheckCircle2 size={16} color="var(--status-ok)" />
              </div>
              <div className="kpi-value" style={{ color: 'var(--status-ok)' }}>
                {comparison.summary.resolved}
              </div>
              <div className="kpi-foot">No longer present in current scan</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-top">
                <span>Unchanged Findings</span>
                <MinusCircle size={16} color="var(--text-muted)" />
              </div>
              <div className="kpi-value">{comparison.summary.unchanged}</div>
              <div className="kpi-foot">Present in both scans</div>
            </div>
          </div>

          <div className="card">
            <div className="sub-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'new'}
                className={`sub-tab ${tab === 'new' ? 'active' : ''}`}
                onClick={() => setTab('new')}
              >
                New ({comparison.summary.new})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'resolved'}
                className={`sub-tab ${tab === 'resolved' ? 'active' : ''}`}
                onClick={() => setTab('resolved')}
              >
                Resolved ({comparison.summary.resolved})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'unchanged'}
                className={`sub-tab ${tab === 'unchanged' ? 'active' : ''}`}
                onClick={() => setTab('unchanged')}
              >
                Unchanged ({comparison.summary.unchanged})
              </button>
            </div>

            {activeList.length === 0 ? (
              <div className="empty-state">
                <span>No {tab} findings between the selected scans.</span>
              </div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Rule ID</th>
                      <th>Finding</th>
                      <th>Resource</th>
                      <th>Fingerprint</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeList.map((f) => (
                      <tr
                        key={f.fingerprint}
                        className="clickable"
                        onClick={() => setSelectedFinding(f)}
                      >
                        <td>
                          <SeverityBadge severity={f.severity} />
                        </td>
                        <td>
                          <span className="rule-code">{f.rule_id}</span>
                        </td>
                        <td style={{ fontWeight: 500 }}>{f.title}</td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {f.resource_name}
                        </td>
                        <td className="mono" style={{ fontSize: 11, color: 'var(--text-subtle)' }}>
                          {f.fingerprint.slice(0, 12)}…
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      <FindingModal finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}

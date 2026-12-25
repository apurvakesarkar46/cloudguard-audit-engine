import {
  AlertTriangle,
  Download,
  FileText,
  Info,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { FindingModal } from '../components/FindingModal';
import { SeverityBadge } from '../components/SeverityBadge';
import { ApiError, api } from '../services/api';
import type { AuditDetail, Finding, Severity } from '../types/api';

interface AuditResultsPageProps {
  auditId: string | null;
  onNavigate: (page: string, auditId?: string) => void;
}

const SEV_ORDER: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };

export function AuditResultsPage({ auditId, onNavigate }: AuditResultsPageProps) {
  const [audit, setAudit] = useState<AuditDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState<'findings' | 'notes'>('findings');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [exporting, setExporting] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('ALL');
  const [catFilter, setCatFilter] = useState('all');
  const [sortBy, setSortBy] = useState<'severity' | 'rule_id' | 'resource'>('severity');

  useEffect(() => {
    if (!auditId) return;
    let active = true;
    setLoading(true);
    setError('');
    api
      .getAudit(auditId)
      .then((data) => {
        if (active) setAudit(data);
      })
      .catch((err) => {
        if (active) setError(err instanceof ApiError ? err.message : 'Failed to load audit.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [auditId]);

  const categories = useMemo(() => {
    if (!audit) return [];
    return Array.from(new Set(audit.findings.map((f) => f.category))).sort();
  }, [audit]);

  const filteredFindings = useMemo(() => {
    if (!audit) return [];
    const q = search.trim().toLowerCase();
    const list = audit.findings.filter((f) => {
      if (sevFilter !== 'ALL' && f.severity !== sevFilter) return false;
      if (catFilter !== 'all' && f.category !== catFilter) return false;
      if (
        q &&
        !(
          f.rule_id.toLowerCase().includes(q) ||
          f.title.toLowerCase().includes(q) ||
          f.resource_name.toLowerCase().includes(q) ||
          f.resource_id.toLowerCase().includes(q)
        )
      ) {
        return false;
      }
      return true;
    });
    return [...list].sort((a, b) => {
      if (sortBy === 'rule_id') return a.rule_id.localeCompare(b.rule_id);
      if (sortBy === 'resource') return a.resource_name.localeCompare(b.resource_name);
      return (SEV_ORDER[a.severity] ?? 99) - (SEV_ORDER[b.severity] ?? 99) || a.rule_id.localeCompare(b.rule_id);
    });
  }, [audit, search, sevFilter, catFilter, sortBy]);

  const handleExport = async (format: 'json' | 'csv' | 'html') => {
    if (!audit) return;
    setExporting(format);
    setError('');
    try {
      await api.downloadExport(audit.id, format);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Export failed.');
    } finally {
      setExporting(null);
    }
  };

  if (!auditId) {
    return (
      <div className="card">
        <div className="empty-state">
          <FileText size={38} color="var(--accent-sky)" />
          <h2 style={{ margin: 0, color: 'var(--text-primary)' }}>No audit selected</h2>
          <p style={{ margin: 0 }}>Run a new snapshot audit or pick one from Audit History.</p>
          <div className="row" style={{ marginTop: 8 }}>
            <button type="button" className="btn btn-primary" onClick={() => onNavigate('run')}>
              Run Audit
            </button>
            <button type="button" className="btn btn-secondary" onClick={() => onNavigate('history')}>
              Browse History
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (loading) {
    return (
      <div className="empty-state">
        <div className="spinner" />
        <span>Loading audit findings...</span>
      </div>
    );
  }

  if (error && !audit) {
    return (
      <div className="alert alert-error" role="alert">
        <AlertTriangle size={18} />
        <span>{error}</span>
      </div>
    );
  }

  if (!audit) return null;

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="row" style={{ marginBottom: 6 }}>
            <span className="badge-provider">{audit.provider}</span>
            <span className="badge badge-info">
              {audit.source_type === 'demo_fixture' ? 'Demo Fixture' : 'Uploaded Snapshot'}
            </span>
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-subtle)' }}>
              {audit.id.slice(0, 8)}
            </span>
          </div>
          <h1>{audit.name}</h1>
          <p>
            Account: <span className="mono">{audit.account_id}</span> &bull; Completed{' '}
            {new Date(audit.completed_at).toLocaleString()}
          </p>
        </div>

        <div className="row">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => handleExport('json')}
            disabled={exporting !== null}
          >
            <Download size={14} /> JSON
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => handleExport('csv')}
            disabled={exporting !== null}
          >
            <Download size={14} /> CSV
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => handleExport('html')}
            disabled={exporting !== null}
          >
            <Download size={14} /> HTML Report
          </button>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert" style={{ marginBottom: 16 }}>
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Resources Evaluated</span>
          </div>
          <div className="kpi-value">
            {audit.resources_evaluated}
            <span style={{ fontSize: 15, color: 'var(--text-subtle)' }}>
              /{audit.resources_received}
            </span>
          </div>
          <div className="kpi-foot">{audit.rules_evaluated} rule checks executed</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Total Findings</span>
          </div>
          <div className="kpi-value">{audit.findings_count}</div>
          <div className="kpi-foot">{audit.no_finding_count} passed checks</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Critical / High</span>
          </div>
          <div className="kpi-value" style={{ color: 'var(--sev-critical)' }}>
            {(audit.severity_counts.CRITICAL || 0) + (audit.severity_counts.HIGH || 0)}
          </div>
          <div className="kpi-foot">
            {audit.severity_counts.CRITICAL || 0} critical, {audit.severity_counts.HIGH || 0} high
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Not Evaluated</span>
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-warn)' }}>
            {audit.not_evaluated_count}
          </div>
          <div className="kpi-foot">Missing optional metadata</div>
        </div>
      </div>

      <div className="row" style={{ marginBottom: 16 }}>
        {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as Severity[]).map((sev) => (
          <button
            key={sev}
            type="button"
            className="btn btn-secondary btn-sm"
            style={{
              borderColor: sevFilter === sev ? 'var(--accent-sky)' : undefined,
            }}
            onClick={() => setSevFilter(sevFilter === sev ? 'ALL' : sev)}
          >
            <SeverityBadge severity={sev} />
            <span className="mono">{audit.severity_counts[sev] || 0}</span>
          </button>
        ))}
      </div>

      <div className="card">
        <div className="sub-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'findings'}
            className={`sub-tab ${activeTab === 'findings' ? 'active' : ''}`}
            onClick={() => setActiveTab('findings')}
          >
            <AlertTriangle size={14} /> Findings ({audit.findings_count})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'notes'}
            className={`sub-tab ${activeTab === 'notes' ? 'active' : ''}`}
            onClick={() => setActiveTab('notes')}
          >
            <Info size={14} /> Not Evaluated &amp; Notes ({audit.evaluation_notes.length})
          </button>
        </div>

        {activeTab === 'findings' ? (
          <>
            <div className="row" style={{ marginBottom: 16 }}>
              <div className="input-wrap" style={{ flex: '1 1 240px' }}>
                <span className="input-icon">
                  <Search size={15} />
                </span>
                <input
                  type="search"
                  className="input with-icon"
                  placeholder="Search rule ID, title, or resource..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  aria-label="Search findings"
                />
              </div>
              <select
                className="select"
                style={{ width: 170 }}
                value={sevFilter}
                onChange={(e) => setSevFilter(e.target.value)}
                aria-label="Filter by severity"
              >
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
                <option value="INFO">Info</option>
              </select>
              <select
                className="select"
                style={{ width: 180 }}
                value={catFilter}
                onChange={(e) => setCatFilter(e.target.value)}
                aria-label="Filter by category"
              >
                <option value="all">All Categories</option>
                {categories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
              <select
                className="select"
                style={{ width: 160 }}
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as 'severity' | 'rule_id' | 'resource')}
                aria-label="Sort findings"
              >
                <option value="severity">Sort: Severity</option>
                <option value="rule_id">Sort: Rule ID</option>
                <option value="resource">Sort: Resource</option>
              </select>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="empty-state">
                <ShieldCheck size={36} color="var(--status-ok)" />
                <strong style={{ color: 'var(--text-primary)' }}>
                  {audit.findings_count === 0
                    ? 'Zero findings detected for evaluated rules'
                    : 'No findings match your current filters'}
                </strong>
                {audit.findings_count === 0 && audit.not_evaluated_count > 0 && (
                  <span>
                    Check the &ldquo;Not Evaluated &amp; Notes&rdquo; tab for rules skipped due to
                    missing fields.
                  </span>
                )}
              </div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Rule ID</th>
                      <th>Finding</th>
                      <th>Category</th>
                      <th>Affected Resource</th>
                      <th>Confidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.map((f) => (
                      <tr
                        key={f.finding_id}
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
                        <td style={{ color: 'var(--text-muted)' }}>{f.category}</td>
                        <td>
                          <div className="mono" style={{ fontSize: 12 }}>
                            {f.resource_name}
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-subtle)' }}>
                            {f.region}
                          </div>
                        </td>
                        <td>
                          <span className="badge badge-info">{f.confidence}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : audit.evaluation_notes.length === 0 ? (
          <div className="empty-state">
            <span>All applicable rules had sufficient evidence to evaluate cleanly.</span>
          </div>
        ) : (
          <div className="table-wrap">
            <p style={{ margin: '0 0 12px', fontSize: 12.5, color: 'var(--text-muted)' }}>
              Missing configuration fields are never silently treated as secure. Each entry below
              was explicitly marked <code>not_evaluated</code> or <code>error</code>.
            </p>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>Resource</th>
                  <th>Outcome</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {audit.evaluation_notes.map((n, i) => (
                  <tr key={`${n.rule_id}-${n.resource_id}-${i}`}>
                    <td>
                      <span className="rule-code">{n.rule_id}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {n.resource_name}
                    </td>
                    <td>
                      <span
                        className={`badge ${n.outcome === 'error' ? 'badge-critical' : 'badge-warn'}`}
                      >
                        {n.outcome}
                      </span>
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>{n.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <FindingModal finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}

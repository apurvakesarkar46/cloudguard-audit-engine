import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Database,
  Play,
  ShieldAlert,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { SeverityBadge } from '../components/SeverityBadge';
import { ApiError, api } from '../services/api';
import type { DashboardMetrics, Severity } from '../types/api';

interface OverviewPageProps {
  onNavigate: (page: string, auditId?: string) => void;
}

const SEV_COLOR_MAP: Record<Severity, string> = {
  CRITICAL: '#fb7185',
  HIGH: '#fb923c',
  MEDIUM: '#facc15',
  LOW: '#38bdf8',
  INFO: '#94a3b8',
};

export function OverviewPage({ onNavigate }: OverviewPageProps) {
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .dashboardMetrics()
      .then((data) => {
        if (active) setMetrics(data);
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof ApiError ? err.message : 'Failed to load dashboard metrics.');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="empty-state">
        <div className="spinner" />
        <span>Loading audit metrics from API...</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="alert alert-error" role="alert">
        <AlertTriangle size={18} />
        <span>{error}</span>
      </div>
    );
  }

  if (!metrics) return null;

  const chartData = (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as Severity[]).map((sev) => ({
    name: sev,
    count: metrics.severity_distribution[sev] || 0,
    color: SEV_COLOR_MAP[sev],
  }));

  const providerEntries = Object.entries(metrics.provider_breakdown);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Overview</h1>
          <p>Aggregated posture metrics computed strictly from your persisted audit runs.</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => onNavigate('run')}>
          <Play size={15} />
          Run New Audit
        </button>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Total Audits</span>
            <Activity size={16} color="var(--accent-sky)" />
          </div>
          <div className="kpi-value">{metrics.total_audits}</div>
          <div className="kpi-foot">Snapshot &amp; demo scans saved</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Resources Scanned</span>
            <Database size={16} color="var(--accent-teal)" />
          </div>
          <div className="kpi-value">{metrics.total_resources_scanned}</div>
          <div className="kpi-foot">Normalized resources evaluated</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Open Findings</span>
            <AlertTriangle size={16} color="var(--sev-medium)" />
          </div>
          <div className="kpi-value">{metrics.total_open_findings}</div>
          <div className="kpi-foot">Across all recorded scans</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top">
            <span>Critical &amp; High</span>
            <ShieldAlert size={16} color="var(--sev-critical)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--sev-critical)' }}>
            {metrics.critical_high_findings}
          </div>
          <div className="kpi-foot">Highest-priority items</div>
        </div>
      </div>

      {!metrics.has_data ? (
        <div className="card">
          <div className="empty-state">
            <ShieldAlert size={40} color="var(--accent-sky)" />
            <h2 style={{ margin: '4px 0 0', fontSize: 18, color: 'var(--text-primary)' }}>
              No audits recorded yet
            </h2>
            <p style={{ maxWidth: 460, margin: 0 }}>
              Upload a JSON/YAML cloud configuration snapshot or run one of the bundled synthetic
              demo fixtures to populate real findings, charts, and scan history.
            </p>
            <button
              type="button"
              className="btn btn-primary"
              style={{ marginTop: 8 }}
              onClick={() => onNavigate('run')}
            >
              <Play size={15} />
              Start First Audit
            </button>
          </div>
        </div>
      ) : (
        <div className="grid-asymmetric">
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Findings by Severity</h2>
                <p className="card-subtitle">Distribution across all saved audit runs</p>
              </div>
            </div>
            <div style={{ width: '100%', height: 260 }}>
              <ResponsiveContainer>
                <BarChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} tickLine={false} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} tickLine={false} />
                  <Tooltip
                    cursor={{ fill: 'rgba(148,163,184,0.08)' }}
                    contentStyle={{
                      background: '#0f172a',
                      border: '1px solid rgba(148,163,184,0.25)',
                      borderRadius: 8,
                      color: '#f1f5f9',
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {chartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Provider Coverage</h2>
                <p className="card-subtitle">Audits executed per cloud provider</p>
              </div>
            </div>
            <div className="stack-sm">
              {providerEntries.map(([provider, count]) => (
                <div
                  key={provider}
                  className="row-between"
                  style={{
                    padding: '10px 12px',
                    background: 'var(--bg-input)',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <span className="badge-provider">{provider}</span>
                  <strong>
                    {count} {count === 1 ? 'audit' : 'audits'}
                  </strong>
                </div>
              ))}
            </div>
            <div style={{ marginTop: 18 }}>
              <h3 className="card-title" style={{ marginBottom: 8 }}>
                Severity Breakdown
              </h3>
              <div className="stack-sm">
                {chartData.map((item) => (
                  <div key={item.name} className="row-between">
                    <SeverityBadge severity={item.name} />
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {item.count}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="card" style={{ gridColumn: '1 / -1' }}>
            <div className="card-header">
              <div>
                <h2 className="card-title">Recent Audits</h2>
                <p className="card-subtitle">Select an audit to inspect findings and exports</p>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onNavigate('history')}
              >
                View All History
                <ArrowRight size={14} />
              </button>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Audit Name</th>
                    <th>Provider</th>
                    <th>Source</th>
                    <th>Resources</th>
                    <th>Findings</th>
                    <th>Critical / High</th>
                    <th>Completed</th>
                  </tr>
                </thead>
                <tbody>
                  {metrics.recent_audits.map((audit) => (
                    <tr
                      key={audit.id}
                      className="clickable"
                      onClick={() => onNavigate('results', audit.id)}
                    >
                      <td style={{ fontWeight: 600 }}>{audit.name}</td>
                      <td>
                        <span className="badge-provider">{audit.provider}</span>
                      </td>
                      <td>
                        <span className="badge badge-info">
                          {audit.source_type === 'demo_fixture' ? 'Demo Fixture' : 'Upload'}
                        </span>
                      </td>
                      <td className="mono">{audit.resources_evaluated}</td>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {audit.findings_count}
                      </td>
                      <td className="mono" style={{ color: 'var(--sev-critical)' }}>
                        {(audit.severity_counts.CRITICAL || 0) + (audit.severity_counts.HIGH || 0)}
                      </td>
                      <td style={{ color: 'var(--text-muted)', fontSize: 12 }}>
                        {new Date(audit.completed_at).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

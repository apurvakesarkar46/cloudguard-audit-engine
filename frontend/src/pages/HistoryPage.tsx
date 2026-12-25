import { AlertTriangle, ChevronLeft, ChevronRight, GitCompareArrows, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { ApiError, api } from '../services/api';
import type { PaginatedAudits } from '../types/api';

interface HistoryPageProps {
  onOpenAudit: (auditId: string) => void;
  onCompareAudit: (auditId: string) => void;
}

export function HistoryPage({ onOpenAudit, onCompareAudit }: HistoryPageProps) {
  const [data, setData] = useState<PaginatedAudits | null>(null);
  const [page, setPage] = useState(1);
  const [provider, setProvider] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.listAudits(page, 10, provider);
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load audit history.');
    } finally {
      setLoading(false);
    }
  }, [page, provider]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDelete = async (id: string) => {
    setDeletingId(id);
    setError('');
    try {
      await api.deleteAudit(id);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete audit.');
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Audit History</h1>
          <p>Review, export, compare, or remove your previously executed scans.</p>
        </div>
        <select
          className="select"
          style={{ width: 180 }}
          value={provider}
          onChange={(e) => {
            setProvider(e.target.value);
            setPage(1);
          }}
          aria-label="Filter history by provider"
        >
          <option value="all">All Providers</option>
          <option value="aws">AWS</option>
          <option value="azure">Azure</option>
          <option value="gcp">GCP</option>
          <option value="generic">Generic</option>
        </select>
      </div>

      {error && (
        <div className="alert alert-error" role="alert" style={{ marginBottom: 16 }}>
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      <div className="card">
        {loading ? (
          <div className="empty-state">
            <div className="spinner" />
            <span>Loading audit history...</span>
          </div>
        ) : !data || data.items.length === 0 ? (
          <div className="empty-state">
            <span>No audits found for this filter.</span>
          </div>
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Audit Name</th>
                    <th>Provider</th>
                    <th>Source</th>
                    <th>Resources</th>
                    <th>Findings</th>
                    <th>Not Evaluated</th>
                    <th>Completed</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          style={{ padding: 0, color: 'var(--text-primary)', fontWeight: 600 }}
                          onClick={() => onOpenAudit(a.id)}
                        >
                          {a.name}
                        </button>
                      </td>
                      <td>
                        <span className="badge-provider">{a.provider}</span>
                      </td>
                      <td>
                        <span className="badge badge-info">
                          {a.source_type === 'demo_fixture' ? 'Demo' : 'Upload'}
                        </span>
                      </td>
                      <td className="mono">{a.resources_evaluated}</td>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {a.findings_count}
                      </td>
                      <td className="mono" style={{ color: 'var(--status-warn)' }}>
                        {a.not_evaluated_count}
                      </td>
                      <td style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        {new Date(a.completed_at).toLocaleString()}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => onCompareAudit(a.id)}
                            title="Use in comparison"
                          >
                            <GitCompareArrows size={13} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={deletingId === a.id}
                            onClick={() => handleDelete(a.id)}
                            aria-label={`Delete audit ${a.name}`}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="row-between" style={{ marginTop: 16 }}>
              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                Page {data.page} of {data.total_pages} ({data.total} total)
              </span>
              <div className="row">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => p - 1)}
                >
                  <ChevronLeft size={14} /> Prev
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={page >= data.total_pages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

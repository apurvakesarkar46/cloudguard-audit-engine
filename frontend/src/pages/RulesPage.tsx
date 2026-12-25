import { AlertTriangle, Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { SeverityBadge } from '../components/SeverityBadge';
import { ApiError, api } from '../services/api';
import type { RuleInfo } from '../types/api';

export function RulesPage() {
  const [rules, setRules] = useState<RuleInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState('all');

  useEffect(() => {
    api
      .rules()
      .then(setRules)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Failed to load rules.'))
      .finally(() => setLoading(false));
  }, []);

  const categories = useMemo(
    () => Array.from(new Set(rules.map((r) => r.category))).sort(),
    [rules]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter((r) => {
      if (category !== 'all' && r.category !== category) return false;
      if (
        q &&
        !(
          r.rule_id.toLowerCase().includes(q) ||
          r.title.toLowerCase().includes(q) ||
          r.description.toLowerCase().includes(q)
        )
      ) {
        return false;
      }
      return true;
    });
  }, [rules, search, category]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Detection Rules Catalogue</h1>
          <p>
            All {rules.length} deterministic rules, severity rationales, and required evidence
            fields.
          </p>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert" style={{ marginBottom: 16 }}>
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      <div className="card">
        <div className="row" style={{ marginBottom: 16 }}>
          <div className="input-wrap" style={{ flex: '1 1 260px' }}>
            <span className="input-icon">
              <Search size={15} />
            </span>
            <input
              type="search"
              className="input with-icon"
              placeholder="Search rule ID, title, or description..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            className="select"
            style={{ width: 200 }}
            value={category}
            onChange={(e) => setCategory(e.target.value)}
          >
            <option value="all">All Categories</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>

        {loading ? (
          <div className="empty-state">
            <div className="spinner" />
            <span>Loading rule catalogue...</span>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>Severity</th>
                  <th>Category</th>
                  <th>Title &amp; Rationale</th>
                  <th>Resource Types</th>
                  <th>Required Evidence Fields</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((r) => (
                  <tr key={r.rule_id}>
                    <td>
                      <span className="rule-code">{r.rule_id}</span>
                    </td>
                    <td>
                      <SeverityBadge severity={r.severity} />
                    </td>
                    <td style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {r.category}
                    </td>
                    <td style={{ maxWidth: 360 }}>
                      <div style={{ fontWeight: 600, marginBottom: 2 }}>{r.title}</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        {r.severity_rationale}
                      </div>
                    </td>
                    <td>
                      <div className="row" style={{ gap: 4 }}>
                        {r.applicable_resource_types.map((rt) => (
                          <span key={rt} className="badge-provider">
                            {rt}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <div className="stack-sm" style={{ gap: 4 }}>
                        {r.required_fields.map((f) => (
                          <code key={f} style={{ fontSize: 11, color: 'var(--accent-teal)' }}>
                            {f}
                          </code>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

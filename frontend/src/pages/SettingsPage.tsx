import { AlertCircle, CheckCircle2, Cloud, KeyRound, Lock } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import { useAuth } from '../hooks/AuthContext';
import { ApiError, api } from '../services/api';
import type { ProviderStatus } from '../types/api';

export function SettingsPage() {
  const { user } = useAuth();
  const [providers, setProviders] = useState<ProviderStatus[]>([]);
  const [loading, setLoading] = useState(true);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwError, setPwError] = useState('');
  const [pwSuccess, setPwSuccess] = useState('');
  const [savingPw, setSavingPw] = useState(false);

  useEffect(() => {
    api
      .providers()
      .then(setProviders)
      .finally(() => setLoading(false));
  }, []);

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setPwError('');
    setPwSuccess('');
    if (!currentPassword || !newPassword || !confirmPassword) {
      setPwError('All password fields are required.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError('New password and confirmation do not match.');
      return;
    }
    setSavingPw(true);
    try {
      const res = await api.changePassword(currentPassword, newPassword, confirmPassword);
      setPwSuccess(res.message);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setPwError(err instanceof ApiError ? err.message : 'Password update failed.');
    } finally {
      setSavingPw(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Settings &amp; Provider Status</h1>
          <p>
            Truthful status of Snapshot Mode and optional read-only cloud provider connectors.
          </p>
        </div>
      </div>

      <div className="stack-md">
        <div className="card">
          <div className="card-header">
            <div className="row">
              <Cloud size={18} color="var(--accent-sky)" />
              <div>
                <h2 className="card-title">Cloud Provider Connectors</h2>
                <p className="card-subtitle">
                  Live connectors are strictly read-only and disabled until configured with
                  standard credential chains.
                </p>
              </div>
            </div>
          </div>

          {loading ? (
            <div className="empty-state">
              <div className="spinner" />
              <span>Checking provider status...</span>
            </div>
          ) : (
            <div className="grid-2">
              {providers.map((p) => (
                <div key={p.provider} className="fixture-card" style={{ padding: 16 }}>
                  <div className="row-between">
                    <strong style={{ fontSize: 14 }}>{p.display_name}</strong>
                    <span className={`badge ${p.available ? 'badge-ok' : 'badge-warn'}`}>
                      {p.status_label}
                    </span>
                  </div>
                  <div className="row" style={{ gap: 6 }}>
                    <span className="badge-provider">{p.mode}</span>
                    {p.read_only && (
                      <span className="badge badge-info">
                        <Lock size={10} /> Read-Only
                      </span>
                    )}
                  </div>
                  <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-muted)' }}>{p.notes}</p>
                  <details style={{ marginTop: 4 }}>
                    <summary
                      style={{
                        cursor: 'pointer',
                        fontSize: 12,
                        color: 'var(--accent-sky)',
                        fontWeight: 500,
                      }}
                    >
                      Required least-privilege permissions ({p.required_permissions.length})
                    </summary>
                    <ul
                      className="mono"
                      style={{
                        margin: '8px 0 0',
                        paddingLeft: 18,
                        fontSize: 11,
                        color: 'var(--text-secondary)',
                      }}
                    >
                      {p.required_permissions.map((perm) => (
                        <li key={perm}>{perm}</li>
                      ))}
                    </ul>
                  </details>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div className="row">
              <KeyRound size={18} color="var(--accent-teal)" />
              <div>
                <h2 className="card-title">Account Security</h2>
                <p className="card-subtitle">
                  Signed in as <strong className="mono">{user?.email}</strong> ({user?.role})
                  {user?.is_demo ? ' — Local Demo Account' : ''}
                </p>
              </div>
            </div>
          </div>

          {pwError && (
            <div className="alert alert-error" role="alert" style={{ marginBottom: 14 }}>
              <AlertCircle size={16} />
              <span>{pwError}</span>
            </div>
          )}
          {pwSuccess && (
            <div className="alert alert-success" role="status" style={{ marginBottom: 14 }}>
              <CheckCircle2 size={16} />
              <span>{pwSuccess}</span>
            </div>
          )}

          <form onSubmit={handlePasswordChange} className="grid-3" style={{ alignItems: 'end' }}>
            <div className="form-group">
              <label className="form-label" htmlFor="cur-pw">
                Current Password
              </label>
              <input
                id="cur-pw"
                type="password"
                className="input"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="new-pw">
                New Password
              </label>
              <input
                id="new-pw"
                type="password"
                className="input"
                placeholder="8+ chars, mixed case, digit, symbol"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="cfm-pw">
                Confirm New Password
              </label>
              <input
                id="cfm-pw"
                type="password"
                className="input"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={savingPw}>
                {savingPw ? 'Updating...' : 'Update Password'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}

import {
  AlertCircle,
  Check,
  Eye,
  EyeOff,
  FileSearch,
  GitCompareArrows,
  Lock,
  Mail,
  Shield,
  User as UserIcon,
} from 'lucide-react';
import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { BrandMark } from '../components/BrandMark';
import { useAuth } from '../hooks/AuthContext';
import { ApiError, api } from '../services/api';
import type { DemoStatus } from '../types/api';

type AuthMode = 'login' | 'register';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

interface PasswordChecks {
  length: boolean;
  upper: boolean;
  lower: boolean;
  digit: boolean;
  special: boolean;
  noSpace: boolean;
}

function evaluatePassword(pw: string): { checks: PasswordChecks; score: number; label: string } {
  const checks: PasswordChecks = {
    length: pw.length >= 8,
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    digit: /\d/.test(pw),
    special: /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]/.test(pw),
    noSpace: pw.length > 0 && !/\s/.test(pw),
  };
  const passed = [checks.length, checks.upper, checks.lower, checks.digit, checks.special].filter(
    Boolean
  ).length;
  if (!pw) return { checks, score: 0, label: '' };
  if (passed <= 2) return { checks, score: 1, label: 'Weak' };
  if (passed === 3) return { checks, score: 2, label: 'Fair' };
  if (passed === 4) return { checks, score: 3, label: 'Good' };
  return { checks, score: checks.noSpace ? 4 : 3, label: checks.noSpace ? 'Strong' : 'Good' };
}

export function LoginPage() {
  const { login, register } = useAuth();
  const [mode, setMode] = useState<AuthMode>('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [serverError, setServerError] = useState('');
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [demoStatus, setDemoStatus] = useState<DemoStatus | null>(null);

  useEffect(() => {
    let active = true;
    api
      .demoStatus()
      .then((res) => {
        if (active) setDemoStatus(res);
      })
      .catch(() => {
        // Silently omit demo box if backend unreachable
      });
    return () => {
      active = false;
    };
  }, []);

  const pwStrength = useMemo(() => evaluatePassword(password), [password]);

  const switchMode = (next: AuthMode) => {
    setMode(next);
    setServerError('');
    setFieldErrors({});
    setTouched({});
    setConfirmPassword('');
  };

  const validate = (): Record<string, string> => {
    const errors: Record<string, string> = {};
    if (mode === 'register') {
      const cleaned = fullName.trim();
      if (!cleaned) {
        errors.fullName = 'Full name is required.';
      } else if (cleaned.length < 2) {
        errors.fullName = 'Full name must be at least 2 characters.';
      }
    }

    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      errors.email = 'Email address is required.';
    } else if (!EMAIL_RE.test(trimmedEmail)) {
      errors.email = 'Enter a valid email address (e.g., analyst@company.com).';
    }

    if (!password) {
      errors.password = 'Password is required.';
    } else if (mode === 'register') {
      const { checks } = evaluatePassword(password);
      if (!checks.length || !checks.upper || !checks.lower || !checks.digit || !checks.special || !checks.noSpace) {
        errors.password =
          'Use 8+ chars with uppercase, lowercase, digit, special character, and no spaces.';
      }
    }

    if (mode === 'register') {
      if (!confirmPassword) {
        errors.confirmPassword = 'Please confirm your password.';
      } else if (confirmPassword !== password) {
        errors.confirmPassword = 'Passwords do not match.';
      }
    }
    return errors;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError('');
    setTouched({ fullName: true, email: true, password: true, confirmPassword: true });

    const errors = validate();
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(email.trim().toLowerCase(), password, rememberMe);
      } else {
        await register(fullName.trim(), email.trim().toLowerCase(), password, confirmPassword);
      }
    } catch (err) {
      setServerError(
        err instanceof ApiError ? err.message : 'Authentication failed. Please try again.'
      );
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemoCredentials = () => {
    if (!demoStatus?.demo_email || !demoStatus.demo_password_hint) return;
    setMode('login');
    setEmail(demoStatus.demo_email);
    setPassword(demoStatus.demo_password_hint);
    setServerError('');
    setFieldErrors({});
  };

  const barClass = (idx: number) => {
    if (pwStrength.score < idx) return 'strength-bar';
    if (pwStrength.score === 1) return 'strength-bar weak';
    if (pwStrength.score === 2) return 'strength-bar fair';
    if (pwStrength.score === 3) return 'strength-bar good';
    return 'strength-bar strong';
  };

  return (
    <div className="auth-page">
      <aside className="auth-hero" aria-label="Product overview">
        <div className="row">
          <BrandMark size={40} />
          <div>
            <div className="brand-title" style={{ fontSize: 17 }}>
              CloudGuard Audit
            </div>
            <div className="brand-sub">Cloud Security Audit Engine</div>
          </div>
        </div>

        <div className="auth-hero-body">
          <h1>Deterministic security audits for AWS, Azure, and GCP snapshots.</h1>
          <p className="lead">
            Inspect cloud configuration snapshots safely offline, trace every finding back to
            concrete evidence, and compare posture across scans — without ever granting write
            access or uploading secrets.
          </p>

          <div className="auth-features">
            <div className="auth-feature">
              <div className="auth-feature-icon">
                <FileSearch size={18} />
              </div>
              <div>
                <h3>18 Deterministic Detection Rules</h3>
                <span>Storage, IAM, network, data, compute, and logging checks with clear rationale.</span>
              </div>
            </div>
            <div className="auth-feature">
              <div className="auth-feature-icon">
                <GitCompareArrows size={18} />
              </div>
              <div>
                <h3>Stable Fingerprint Diffing</h3>
                <span>Compare scans to track new, resolved, and unchanged findings reliably.</span>
              </div>
            </div>
            <div className="auth-feature">
              <div className="auth-feature-icon">
                <Shield size={18} />
              </div>
              <div>
                <h3>Defensive &amp; Read-Only by Design</h3>
                <span>Untrusted snapshots are validated strictly; missing fields are never assumed safe.</span>
              </div>
            </div>
          </div>
        </div>

        <p style={{ margin: 0, fontSize: 12, color: 'var(--text-subtle)' }}>
          Advisory review aid — not a guarantee of security or compliance certification.
        </p>
      </aside>

      <main className="auth-panel">
        <div className="auth-card">
          <div style={{ marginBottom: 22 }}>
            <h2 style={{ margin: '0 0 6px', fontSize: 22, letterSpacing: '-0.02em' }}>
              {mode === 'login' ? 'Sign in to your workspace' : 'Create an analyst account'}
            </h2>
            <p style={{ margin: 0, color: 'var(--text-muted)', fontSize: 13 }}>
              {mode === 'login'
                ? 'Authenticate to manage your cloud configuration audits and reports.'
                : 'Register with a strong password to isolate and track your audit history.'}
            </p>
          </div>

          <div className="auth-tabs" role="tablist" aria-label="Authentication mode">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'login'}
              className={`auth-tab ${mode === 'login' ? 'active' : ''}`}
              onClick={() => switchMode('login')}
              id="tab-signin"
            >
              Sign In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'register'}
              className={`auth-tab ${mode === 'register' ? 'active' : ''}`}
              onClick={() => switchMode('register')}
              id="tab-register"
            >
              Create Account
            </button>
          </div>

          {serverError && (
            <div className="alert alert-error" role="alert" style={{ marginBottom: 16 }}>
              <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>{serverError}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate className="stack-md">
            {mode === 'register' && (
              <div className="form-group">
                <label className="form-label" htmlFor="auth-fullname">
                  Full Name
                </label>
                <div className="input-wrap">
                  <span className="input-icon">
                    <UserIcon size={16} />
                  </span>
                  <input
                    id="auth-fullname"
                    type="text"
                    autoComplete="name"
                    placeholder="e.g. Apurva Kesarkar"
                    value={fullName}
                    onChange={(e) => {
                      setFullName(e.target.value);
                      if (fieldErrors.fullName) setFieldErrors((p) => ({ ...p, fullName: '' }));
                    }}
                    onBlur={() => setTouched((p) => ({ ...p, fullName: true }))}
                    className={`input with-icon ${touched.fullName && fieldErrors.fullName ? 'invalid' : ''}`}
                    aria-invalid={Boolean(touched.fullName && fieldErrors.fullName)}
                    aria-describedby={fieldErrors.fullName ? 'err-fullname' : undefined}
                  />
                </div>
                {touched.fullName && fieldErrors.fullName && (
                  <span id="err-fullname" className="field-error" role="alert">
                    {fieldErrors.fullName}
                  </span>
                )}
              </div>
            )}

            <div className="form-group">
              <label className="form-label" htmlFor="auth-email">
                Work Email
              </label>
              <div className="input-wrap">
                <span className="input-icon">
                  <Mail size={16} />
                </span>
                <input
                  id="auth-email"
                  type="email"
                  autoComplete="email"
                  placeholder="analyst@company.com"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (fieldErrors.email) setFieldErrors((p) => ({ ...p, email: '' }));
                  }}
                  onBlur={() => setTouched((p) => ({ ...p, email: true }))}
                  className={`input with-icon ${touched.email && fieldErrors.email ? 'invalid' : ''}`}
                  aria-invalid={Boolean(touched.email && fieldErrors.email)}
                  aria-describedby={fieldErrors.email ? 'err-email' : undefined}
                />
              </div>
              {touched.email && fieldErrors.email && (
                <span id="err-email" className="field-error" role="alert">
                  {fieldErrors.email}
                </span>
              )}
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="auth-password">
                Password
              </label>
              <div className="input-wrap">
                <span className="input-icon">
                  <Lock size={16} />
                </span>
                <input
                  id="auth-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  placeholder={mode === 'login' ? 'Enter your password' : 'Create a strong password'}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (fieldErrors.password) setFieldErrors((p) => ({ ...p, password: '' }));
                  }}
                  onBlur={() => setTouched((p) => ({ ...p, password: true }))}
                  className={`input with-icon with-trailing ${touched.password && fieldErrors.password ? 'invalid' : ''}`}
                  aria-invalid={Boolean(touched.password && fieldErrors.password)}
                  aria-describedby={fieldErrors.password ? 'err-password' : undefined}
                />
                <button
                  type="button"
                  className="input-trailing"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
              {touched.password && fieldErrors.password && (
                <span id="err-password" className="field-error" role="alert">
                  {fieldErrors.password}
                </span>
              )}

              {mode === 'register' && password.length > 0 && (
                <div className="strength-meter" aria-live="polite">
                  <div className="row-between" style={{ marginBottom: 4, fontSize: 11.5 }}>
                    <span style={{ color: 'var(--text-muted)' }}>Password strength</span>
                    <span style={{ fontWeight: 600 }}>{pwStrength.label}</span>
                  </div>
                  <div className="strength-bars">
                    {[1, 2, 3, 4].map((i) => (
                      <div key={i} className={barClass(i)} />
                    ))}
                  </div>
                  <ul className="pw-checklist">
                    <li className={pwStrength.checks.length ? 'met' : ''}>
                      <Check size={12} /> 8+ characters
                    </li>
                    <li className={pwStrength.checks.upper ? 'met' : ''}>
                      <Check size={12} /> Uppercase letter
                    </li>
                    <li className={pwStrength.checks.lower ? 'met' : ''}>
                      <Check size={12} /> Lowercase letter
                    </li>
                    <li className={pwStrength.checks.digit ? 'met' : ''}>
                      <Check size={12} /> Number (0–9)
                    </li>
                    <li className={pwStrength.checks.special ? 'met' : ''}>
                      <Check size={12} /> Special character
                    </li>
                    <li className={pwStrength.checks.noSpace ? 'met' : ''}>
                      <Check size={12} /> No spaces
                    </li>
                  </ul>
                </div>
              )}
            </div>

            {mode === 'register' && (
              <div className="form-group">
                <label className="form-label" htmlFor="auth-confirm">
                  Confirm Password
                </label>
                <div className="input-wrap">
                  <span className="input-icon">
                    <Lock size={16} />
                  </span>
                  <input
                    id="auth-confirm"
                    type={showConfirm ? 'text' : 'password'}
                    autoComplete="new-password"
                    placeholder="Re-enter your password"
                    value={confirmPassword}
                    onChange={(e) => {
                      setConfirmPassword(e.target.value);
                      if (fieldErrors.confirmPassword) {
                        setFieldErrors((p) => ({ ...p, confirmPassword: '' }));
                      }
                    }}
                    onBlur={() => setTouched((p) => ({ ...p, confirmPassword: true }))}
                    className={`input with-icon with-trailing ${touched.confirmPassword && fieldErrors.confirmPassword ? 'invalid' : ''}`}
                    aria-invalid={Boolean(touched.confirmPassword && fieldErrors.confirmPassword)}
                    aria-describedby={fieldErrors.confirmPassword ? 'err-confirm' : undefined}
                  />
                  <button
                    type="button"
                    className="input-trailing"
                    onClick={() => setShowConfirm((v) => !v)}
                    aria-label={showConfirm ? 'Hide confirm password' : 'Show confirm password'}
                  >
                    {showConfirm ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
                {touched.confirmPassword && fieldErrors.confirmPassword && (
                  <span id="err-confirm" className="field-error" role="alert">
                    {fieldErrors.confirmPassword}
                  </span>
                )}
              </div>
            )}

            {mode === 'login' && (
              <label
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 8,
                  fontSize: 13,
                  color: 'var(--text-secondary)',
                  cursor: 'pointer',
                  userSelect: 'none',
                }}
              >
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                />
                Keep me signed in for 7 days
              </label>
            )}

            <button
              type="submit"
              className="btn btn-primary btn-full"
              disabled={submitting}
              id="auth-submit-btn"
            >
              {submitting && <span className="spinner" aria-hidden="true" />}
              {mode === 'login'
                ? submitting
                  ? 'Signing in...'
                  : 'Sign In'
                : submitting
                  ? 'Creating account...'
                  : 'Create Account'}
            </button>
          </form>

          {mode === 'login' && demoStatus?.demo_mode && demoStatus.demo_email && (
            <div className="demo-box">
              <div className="demo-box-header">
                <strong style={{ color: 'var(--accent-teal)' }}>Local Demo Account</strong>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={fillDemoCredentials}
                  id="fill-demo-btn"
                >
                  Use Demo Credentials
                </button>
              </div>
              <div className="demo-creds">
                Email: {demoStatus.demo_email}
                <br />
                Password: {demoStatus.demo_password_hint}
              </div>
              <div style={{ color: 'var(--text-muted)', fontSize: 11, marginTop: 6 }}>
                {demoStatus.notice}
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

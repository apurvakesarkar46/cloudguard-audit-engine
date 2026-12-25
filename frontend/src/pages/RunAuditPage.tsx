import {
  AlertCircle,
  CheckCircle2,
  FileJson,
  Play,
  UploadCloud,
} from 'lucide-react';
import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { ApiError, api } from '../services/api';
import type { FixtureInfo } from '../types/api';

interface RunAuditPageProps {
  onAuditCompleted: (auditId: string) => void;
}

const MAX_BYTES = 5 * 1024 * 1024;
const ALLOWED_EXT = ['.json', '.yaml', '.yml'];

export function RunAuditPage({ onAuditCompleted }: RunAuditPageProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [provider, setProvider] = useState('auto');
  const [auditName, setAuditName] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [validationError, setValidationError] = useState('');
  const [apiError, setApiError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [fixtures, setFixtures] = useState<FixtureInfo[]>([]);
  const [runningFixtureId, setRunningFixtureId] = useState<string | null>(null);

  useEffect(() => {
    api
      .fixtures()
      .then(setFixtures)
      .catch(() => setFixtures([]));
  }, []);

  const validateFile = (file: File): string => {
    const lower = file.name.toLowerCase();
    const okExt = ALLOWED_EXT.some((ext) => lower.endsWith(ext));
    if (!okExt) {
      return 'Unsupported file extension. Please upload a .json, .yaml, or .yml snapshot.';
    }
    if (file.size === 0) {
      return 'Selected file is empty.';
    }
    if (file.size > MAX_BYTES) {
      return 'File exceeds the 5 MB upload limit.';
    }
    return '';
  };

  const handleFileSelect = (file: File | null) => {
    setApiError('');
    setSuccessMsg('');
    if (!file) {
      setSelectedFile(null);
      setValidationError('');
      return;
    }
    const err = validateFile(file);
    if (err) {
      setSelectedFile(null);
      setValidationError(err);
      return;
    }
    setValidationError('');
    setSelectedFile(file);
    if (!auditName.trim()) {
      setAuditName(`Audit — ${file.name}`);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0] || null;
    handleFileSelect(file);
  };

  const handleUploadSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setApiError('');
    setSuccessMsg('');
    if (!selectedFile) {
      setValidationError('Please select a JSON or YAML snapshot file to audit.');
      return;
    }
    setSubmitting(true);
    try {
      const result = await api.uploadAudit(selectedFile, provider, auditName.trim());
      setSuccessMsg(`Audit completed with ${result.findings_count} findings.`);
      onAuditCompleted(result.id);
    } catch (err) {
      setApiError(err instanceof ApiError ? err.message : 'Failed to run snapshot audit.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRunFixture = async (fixture: FixtureInfo) => {
    setApiError('');
    setSuccessMsg('');
    setRunningFixtureId(fixture.fixture_id);
    try {
      const result = await api.runDemoFixture(fixture.fixture_id);
      setSuccessMsg(`Demo audit "${fixture.title}" completed (${result.findings_count} findings).`);
      onAuditCompleted(result.id);
    } catch (err) {
      setApiError(err instanceof ApiError ? err.message : 'Failed to execute demo fixture.');
    } finally {
      setRunningFixtureId(null);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Run Configuration Audit</h1>
          <p>
            Upload an untrusted JSON/YAML cloud snapshot or run a safe synthetic demo fixture.
          </p>
        </div>
      </div>

      {apiError && (
        <div className="alert alert-error" role="alert" style={{ marginBottom: 16 }}>
          <AlertCircle size={17} style={{ flexShrink: 0 }} />
          <span>{apiError}</span>
        </div>
      )}

      {successMsg && (
        <div className="alert alert-success" role="status" style={{ marginBottom: 16 }}>
          <CheckCircle2 size={17} style={{ flexShrink: 0 }} />
          <span>{successMsg}</span>
        </div>
      )}

      <div className="grid-asymmetric">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Upload Snapshot File</h2>
              <p className="card-subtitle">
                Accepts .json, .yaml, and .yml snapshots up to 5 MB (never executes file contents).
              </p>
            </div>
          </div>

          <form onSubmit={handleUploadSubmit} className="stack-md">
            <div
              className={`dropzone ${dragActive ? 'drag-active' : ''}`}
              role="button"
              tabIndex={0}
              aria-label="Drop JSON or YAML snapshot file or click to browse"
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') fileInputRef.current?.click();
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={handleDrop}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.yaml,.yml"
                style={{ display: 'none' }}
                onChange={(e) => handleFileSelect(e.target.files?.[0] || null)}
                id="snapshot-file-input"
              />
              <div className="dropzone-icon">
                {selectedFile ? <FileJson size={24} /> : <UploadCloud size={24} />}
              </div>
              {selectedFile ? (
                <>
                  <div style={{ fontWeight: 600, fontSize: 15 }}>{selectedFile.name}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                    {(selectedFile.size / 1024).toFixed(1)} KB &bull; Click to replace file
                  </div>
                </>
              ) : (
                <>
                  <div style={{ fontWeight: 600, fontSize: 15 }}>
                    Drag &amp; drop a snapshot file here, or click to browse
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                    Supports normalized, AWS, Azure, and GCP snapshot schemas (.json, .yaml, .yml)
                  </div>
                </>
              )}
            </div>

            {validationError && (
              <div className="alert alert-error" role="alert">
                <AlertCircle size={16} />
                <span>{validationError}</span>
              </div>
            )}

            <div className="grid-2">
              <div className="form-group">
                <label className="form-label" htmlFor="provider-select">
                  Cloud Provider
                </label>
                <select
                  id="provider-select"
                  className="select"
                  value={provider}
                  onChange={(e) => setProvider(e.target.value)}
                >
                  <option value="auto">Auto-detect from snapshot</option>
                  <option value="aws">Amazon Web Services (AWS)</option>
                  <option value="azure">Microsoft Azure</option>
                  <option value="gcp">Google Cloud (GCP)</option>
                  <option value="generic">Generic / Provider-Neutral</option>
                </select>
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="audit-name-input">
                  Audit Label (Optional)
                </label>
                <input
                  id="audit-name-input"
                  className="input"
                  type="text"
                  maxLength={200}
                  placeholder="e.g. Prod Pre-Release Review"
                  value={auditName}
                  onChange={(e) => setAuditName(e.target.value)}
                />
              </div>
            </div>

            <button
              type="submit"
              className="btn btn-primary btn-full"
              disabled={submitting || !selectedFile}
              id="run-upload-audit-btn"
            >
              {submitting ? <span className="spinner" /> : <Play size={15} />}
              {submitting ? 'Validating & Running Rules...' : 'Run Security Audit'}
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Bundled Demo Fixtures</h2>
              <p className="card-subtitle">
                Synthetic offline snapshots — clearly labeled as demo data.
              </p>
            </div>
          </div>

          <div className="stack-sm">
            {fixtures.map((fx) => (
              <div key={fx.fixture_id} className="fixture-card">
                <div className="row-between">
                  <div className="row">
                    <span className="badge-provider">{fx.provider}</span>
                    <span className="badge badge-warn">Demo Data</span>
                  </div>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    {fx.resource_count} resources
                  </span>
                </div>
                <div style={{ fontWeight: 600, fontSize: 13.5 }}>{fx.title}</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{fx.description}</div>
                <div className="row-between" style={{ marginTop: 4 }}>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-subtle)' }}>
                    {fx.filename}
                  </span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={runningFixtureId !== null || submitting}
                    onClick={() => handleRunFixture(fx)}
                  >
                    {runningFixtureId === fx.fixture_id ? (
                      <span className="spinner" />
                    ) : (
                      <Play size={12} />
                    )}
                    Run Fixture
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

import {
  BookOpen,
  FileSearch,
  GitCompareArrows,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Play,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { BrandMark } from './components/BrandMark';
import { AuthProvider, useAuth } from './hooks/AuthContext';
import { AuditResultsPage } from './pages/AuditResultsPage';
import { ComparePage } from './pages/ComparePage';
import { HistoryPage } from './pages/HistoryPage';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { RulesPage } from './pages/RulesPage';
import { RunAuditPage } from './pages/RunAuditPage';
import { SettingsPage } from './pages/SettingsPage';

type PageId = 'overview' | 'run' | 'results' | 'history' | 'compare' | 'rules' | 'settings';

const NAV_ITEMS: Array<{ id: PageId; label: string; icon: typeof LayoutDashboard; section: string }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, section: 'Workspace' },
  { id: 'run', label: 'Run Audit', icon: Play, section: 'Workspace' },
  { id: 'results', label: 'Audit Results', icon: FileSearch, section: 'Workspace' },
  { id: 'history', label: 'Audit History', icon: History, section: 'Workspace' },
  { id: 'compare', label: 'Compare Scans', icon: GitCompareArrows, section: 'Analysis' },
  { id: 'rules', label: 'Rules Catalogue', icon: BookOpen, section: 'Analysis' },
  { id: 'settings', label: 'Settings & Status', icon: Settings, section: 'System' },
];

const PAGE_TITLES: Record<PageId, string> = {
  overview: 'Overview Dashboard',
  run: 'Run Audit',
  results: 'Audit Results',
  history: 'Audit History',
  compare: 'Scan Comparison',
  rules: 'Rules Catalogue',
  settings: 'Settings & Provider Status',
};

function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('');
}

function DashboardShell() {
  const { user, logout } = useAuth();
  const [page, setPage] = useState<PageId>('overview');
  const [activeAuditId, setActiveAuditId] = useState<string | null>(null);
  const [compareBaselineId, setCompareBaselineId] = useState<string | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);

  const navigate = (nextPage: string, auditId?: string) => {
    setPage(nextPage as PageId);
    if (auditId) setActiveAuditId(auditId);
    setMobileOpen(false);
  };

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileOpen ? 'open' : ''}`} aria-label="Main navigation">
        <div className="sidebar-brand">
          <BrandMark size={36} />
          <div style={{ minWidth: 0 }}>
            <div className="brand-title">CloudGuard Audit</div>
            <div className="brand-sub">Security Engine</div>
          </div>
          <button
            type="button"
            className="mobile-menu-btn"
            style={{ marginLeft: 'auto' }}
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X size={16} />
          </button>
        </div>

        <nav className="sidebar-nav">
          {['Workspace', 'Analysis', 'System'].map((section) => (
            <div key={section}>
              <div className="nav-section-label">{section}</div>
              {NAV_ITEMS.filter((item) => item.section === section).map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item ${page === item.id ? 'active' : ''}`}
                    onClick={() => navigate(item.id)}
                  >
                    <Icon size={17} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          {user && (
            <div className="user-chip">
              <div className="user-avatar" aria-hidden="true">
                {initials(user.full_name)}
              </div>
              <div className="user-meta">
                <div className="user-name">{user.full_name}</div>
                <div className="user-email">{user.email}</div>
              </div>
            </div>
          )}
          <button
            type="button"
            className="btn btn-secondary btn-full btn-sm"
            onClick={() => void logout()}
            id="logout-btn"
          >
            <LogOut size={14} />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={18} />
            </button>
            <h1 className="topbar-title">{PAGE_TITLES[page]}</h1>
          </div>
          <div className="topbar-right">
            <span className="status-indicator">Snapshot Mode Active</span>
          </div>
        </header>

        <main className="page-content">
          {page === 'overview' && <OverviewPage onNavigate={navigate} />}
          {page === 'run' && (
            <RunAuditPage
              onAuditCompleted={(id) => {
                setActiveAuditId(id);
                setPage('results');
              }}
            />
          )}
          {page === 'results' && <AuditResultsPage auditId={activeAuditId} onNavigate={navigate} />}
          {page === 'history' && (
            <HistoryPage
              onOpenAudit={(id) => {
                setActiveAuditId(id);
                setPage('results');
              }}
              onCompareAudit={(id) => {
                setCompareBaselineId(id);
                setPage('compare');
              }}
            />
          )}
          {page === 'compare' && <ComparePage initialBaselineId={compareBaselineId} />}
          {page === 'rules' && <RulesPage />}
          {page === 'settings' && <SettingsPage />}
        </main>

        <footer className="disclaimer-bar">
          <ShieldAlert size={15} color="var(--accent-sky)" style={{ flexShrink: 0 }} />
          <span>
            CloudGuard Audit is an automated security review aid — not a guarantee of security or
            compliance. Live cloud connectors are disabled by default and strictly read-only.
          </span>
        </footer>
      </div>
    </div>
  );
}

function AppGate() {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="empty-state" style={{ minHeight: '100vh', justifyContent: 'center' }}>
        <BrandMark size={44} />
        <div className="spinner" />
        <span>Initializing CloudGuard Audit...</span>
      </div>
    );
  }
  return user ? <DashboardShell /> : <LoginPage />;
}

export default function App() {
  return (
    <AuthProvider>
      <AppGate />
    </AuthProvider>
  );
}

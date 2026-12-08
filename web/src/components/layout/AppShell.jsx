import { useState } from 'react';
import {
  Activity,
  FileBarChart2,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  PlusCircle,
  Settings,
  Shield,
  Sun,
  User,
  X,
} from 'lucide-react';
import { useAuth, useTheme } from '../../context/hooks';

const NAV_ITEMS = [
  { id: 'dashboard', path: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'analyze', path: '/analyze', label: 'New Analysis', icon: PlusCircle },
  { id: 'scans', path: '/scans', label: 'Recent Scans', icon: History },
  { id: 'reports', path: '/reports', label: 'Reports', icon: FileBarChart2 },
  { id: 'profile', path: '/profile', label: 'Profile', icon: User },
  { id: 'settings', path: '/settings', label: 'Settings', icon: Settings },
];

function initialsOf(name) {
  const parts = String(name || 'U').trim().split(/\s+/).filter(Boolean);
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

export default function AppShell({ activePage, pageTitle, health, onNavigate, children }) {
  const { user, logout, saveProfile } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [drawerOpen, setDrawerOpen] = useState(false);

  async function handleToggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    toggleTheme();
    if (user) {
      try {
        await saveProfile({ theme_preference: next });
      } catch {
        // local preference remains applied
      }
    }
  }

  async function handleSignOut() {
    await logout();
    onNavigate('/login', { replace: true });
  }

  function go(path) {
    setDrawerOpen(false);
    onNavigate(path);
  }

  return (
    <div className="saas-shell">
      <div
        className={`sidebar-backdrop ${drawerOpen ? 'open' : ''}`}
        onClick={() => setDrawerOpen(false)}
        aria-hidden="true"
      />

      <aside className={`sidebar ${drawerOpen ? 'open' : ''}`} aria-label="Primary Navigation">
        <div className="sidebar-brand">
          <div className="brand-mark">
            <Shield size={19} aria-hidden="true" />
          </div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="sidebar-brand-title">DepGuard AI</div>
            <div className="sidebar-brand-sub">5-Agent Verification</div>
          </div>
          <button
            type="button"
            className="mobile-menu-btn"
            aria-label="Close navigation menu"
            onClick={() => setDrawerOpen(false)}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <nav className="sidebar-nav">
          {NAV_ITEMS.map(({ id, path, label, icon: Icon }) => {
            const isCurrent =
              activePage === id ||
              (id === 'scans' && (activePage === 'scan-detail' || activePage === 'live')) ||
              (id === 'reports' && activePage === 'report-detail');
            return (
              <button
                key={id}
                type="button"
                className="nav-item"
                aria-current={isCurrent ? 'page' : undefined}
                onClick={() => go(path)}
              >
                <Icon size={17} aria-hidden="true" />
                <span>{label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <button type="button" className="nav-item" onClick={handleSignOut}>
            <LogOut size={17} aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="app-header">
          <div className="header-left">
            <button
              type="button"
              className="mobile-menu-btn"
              aria-label="Open navigation menu"
              aria-expanded={drawerOpen}
              onClick={() => setDrawerOpen(true)}
            >
              <Menu size={18} aria-hidden="true" />
            </button>
            <h1 className="header-page-title">{pageTitle}</h1>
          </div>

          <div className="header-right">
            {health ? (
              <span className="pill ok">
                <Activity size={13} aria-hidden="true" />
                API Online · {health.evidence_store?.records_indexed?.toLocaleString() ?? 0} records
              </span>
            ) : (
              <span className="pill warn">Connecting API...</span>
            )}

            <button
              type="button"
              className="btn btn-secondary"
              style={{ padding: '0.35rem 0.65rem', fontSize: '0.8rem' }}
              onClick={handleToggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            >
              {theme === 'dark' ? <Sun size={15} aria-hidden="true" /> : <Moon size={15} aria-hidden="true" />}
              <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
            </button>

            <button
              type="button"
              className="avatar-pill"
              onClick={() => go('/profile')}
              title={`${user?.full_name} (${user?.email})`}
            >
              <span className="avatar-circle">{initialsOf(user?.full_name)}</span>
              <span>{user?.full_name || 'Account'}</span>
            </button>
          </div>
        </header>

        <main className="page-content">{children}</main>
      </div>
    </div>
  );
}

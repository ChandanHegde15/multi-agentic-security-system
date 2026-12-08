import { useEffect, useState } from 'react';
import { fetchHealth } from './api';
import AppShell from './components/layout/AppShell';
import { useAuth } from './context/hooks';
import DashboardPage from './pages/DashboardPage';
import LandingPage from './pages/LandingPage';
import LiveAnalysisPage from './pages/LiveAnalysisPage';
import LoginPage from './pages/LoginPage';
import NewAnalysisPage from './pages/NewAnalysisPage';
import ProfilePage from './pages/ProfilePage';
import RecentScansPage from './pages/RecentScansPage';
import ReportsPage from './pages/ReportsPage';
import ScanResultsPage from './pages/ScanResultsPage';
import SettingsPage from './pages/SettingsPage';
import SignupPage from './pages/SignupPage';
import { matchRoute, useRouter } from './router';

const PAGE_TITLES = {
  dashboard: 'Security Dashboard',
  analyze: 'New Dependency Analysis',
  live: 'Live Five-Agent Analysis',
  scans: 'Recent Scans',
  'scan-detail': 'Scan Results & Analysis',
  reports: 'Security Reports',
  'report-detail': 'Executive Security Report',
  profile: 'User Profile',
  settings: 'Workspace Settings',
};

export default function App() {
  const { user, authLoading } = useAuth();
  const { pathname, navigate } = useRouter();
  const route = matchRoute(pathname);
  const [health, setHealth] = useState(null);

  useEffect(() => {
    let cancelled = false;
    fetchHealth()
      .then((data) => {
        if (!cancelled) setHealth(data);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const isPublicRoute = route.page === 'landing' || route.page === 'login' || route.page === 'signup';

  useEffect(() => {
    if (!authLoading && !user && !isPublicRoute) {
      navigate('/login', { replace: true });
    }
  }, [authLoading, user, isPublicRoute, navigate]);

  if (authLoading) {
    return (
      <div className="auth-container">
        <div className="panel" style={{ maxWidth: 360, textAlign: 'center' }}>
          Restoring session...
        </div>
      </div>
    );
  }

  if (route.page === 'landing') {
    return <LandingPage health={health} user={user} onNavigate={navigate} />;
  }
  if (route.page === 'login') {
    if (user) {
      navigate('/dashboard', { replace: true });
      return null;
    }
    return <LoginPage onNavigate={navigate} />;
  }
  if (route.page === 'signup') {
    if (user) {
      navigate('/dashboard', { replace: true });
      return null;
    }
    return <SignupPage onNavigate={navigate} />;
  }

  if (!user) return null;

  const title = PAGE_TITLES[route.page] || 'Security Workspace';

  return (
    <AppShell activePage={route.page} pageTitle={title} health={health} onNavigate={navigate}>
      {route.page === 'dashboard' && <DashboardPage onNavigate={navigate} />}
      {route.page === 'analyze' && <NewAnalysisPage health={health} onNavigate={navigate} />}
      {route.page === 'live' && <LiveAnalysisPage scanId={route.scanId} health={health} onNavigate={navigate} />}
      {route.page === 'scans' && <RecentScansPage onNavigate={navigate} />}
      {route.page === 'scan-detail' && <ScanResultsPage scanId={route.scanId} health={health} onNavigate={navigate} />}
      {route.page === 'reports' && <ReportsPage health={health} onNavigate={navigate} />}
      {route.page === 'report-detail' && <ReportsPage scanId={route.scanId} health={health} onNavigate={navigate} />}
      {route.page === 'profile' && <ProfilePage />}
      {route.page === 'settings' && <SettingsPage health={health} />}
      {route.page === 'not-found' && (
        <section className="panel">
          <h2 className="panel-title">Page Not Found</h2>
          <p className="hint" style={{ margin: '0.5rem 0 1rem' }}>
            The requested route does not exist.
          </p>
          <button type="button" className="btn btn-primary" onClick={() => navigate('/dashboard')}>
            Return to Dashboard
          </button>
        </section>
      )}
    </AppShell>
  );
}

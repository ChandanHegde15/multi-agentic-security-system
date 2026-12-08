import { useState } from 'react';
import { AlertCircle, Eye, EyeOff, LogIn } from 'lucide-react';
import PublicHeader from '../components/layout/PublicHeader';
import { useAuth } from '../context/hooks';

export default function LoginPage({ onNavigate }) {
  const { login, sessionNotice, clearSessionNotice, user } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    clearSessionNotice();

    if (!email.trim() || !password) {
      setError('Enter both your email address and password.');
      return;
    }

    setBusy(true);
    try {
      await login({ email: email.trim(), password, remember_me: rememberMe });
      onNavigate('/dashboard', { replace: true });
    } catch (err) {
      setError(err.message || 'Sign in failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="public-shell">
      <PublicHeader user={user} onNavigate={onNavigate} />

      <main className="auth-container">
        <section className="auth-card" aria-labelledby="login-title">
          <h1 id="login-title" style={{ margin: '0 0 0.3rem', fontSize: '1.35rem' }}>Sign in</h1>
          <p style={{ margin: '0 0 1.25rem', fontSize: '0.86rem', color: 'var(--text-secondary)' }}>
            Access your dependency security scans, analytics, and reports.
          </p>

          {sessionNotice && !error && (
            <div className="alert alert-warn" role="status">
              <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
              <span>{sessionNotice}</span>
            </div>
          )}

          {error && (
            <div className="alert alert-error" role="alert">
              <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate>
            <div className="form-group">
              <label htmlFor="login-email">Email Address</label>
              <input
                id="login-email"
                name="email"
                type="email"
                autoComplete="email"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label htmlFor="login-password">Password</label>
              <div className="input-with-toggle">
                <input
                  id="login-password"
                  name="password"
                  type={showPw ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="pw-toggle-btn"
                  onClick={() => setShowPw((s) => !s)}
                  aria-label={showPw ? 'Hide password' : 'Show password'}
                >
                  {showPw ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
                </button>
              </div>
            </div>

            <div className="checkbox-row">
              <input
                id="remember-me"
                type="checkbox"
                checked={rememberMe}
                onChange={(e) => setRememberMe(e.target.checked)}
              />
              <label htmlFor="remember-me" style={{ margin: 0, color: 'var(--text-primary)' }}>
                Keep me signed in for 30 days
              </label>
            </div>

            <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
              <LogIn size={16} aria-hidden="true" />
              {busy ? 'Signing in...' : 'Sign In'}
            </button>
          </form>

          <p className="hint" style={{ marginTop: '1.1rem', textAlign: 'center', fontSize: '0.84rem' }}>
            New to DepGuard AI?{' '}
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '0 0.25rem', color: 'var(--accent-text)' }}
              onClick={() => onNavigate('/signup')}
            >
              Create an account
            </button>
          </p>
        </section>
      </main>
    </div>
  );
}

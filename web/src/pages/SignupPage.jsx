import { useState } from 'react';
import { AlertCircle, Check, Eye, EyeOff, UserPlus } from 'lucide-react';
import PublicHeader from '../components/layout/PublicHeader';
import { useAuth } from '../context/hooks';

export default function SignupPage({ onNavigate }) {
  const { signup, user } = useAuth();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [showConfirmPw, setShowConfirmPw] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const checks = [
    { label: 'At least 8 characters', ok: password.length >= 8 },
    { label: 'Uppercase & lowercase letter', ok: /[A-Z]/.test(password) && /[a-z]/.test(password) },
    { label: 'At least one number', ok: /\d/.test(password) },
    { label: 'Passwords match', ok: Boolean(password) && password === confirmPassword },
  ];

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    if (fullName.trim().length < 2) {
      setError('Full name must be at least 2 characters.');
      return;
    }
    if (!email.includes('@')) {
      setError('Enter a valid email address.');
      return;
    }
    if (!checks.every((c) => c.ok)) {
      setError('Please meet all password requirements before creating your account.');
      return;
    }

    setBusy(true);
    try {
      await signup({
        full_name: fullName.trim(),
        email: email.trim(),
        organization: organization.trim(),
        password,
        confirm_password: confirmPassword,
        remember_me: rememberMe,
      });
      onNavigate('/dashboard', { replace: true });
    } catch (err) {
      setError(err.message || 'Could not create account.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="public-shell">
      <PublicHeader user={user} onNavigate={onNavigate} />

      <main className="auth-container">
        <section className="auth-card" style={{ maxWidth: 480 }} aria-labelledby="signup-title">
          <h1 id="signup-title" style={{ margin: '0 0 0.3rem', fontSize: '1.35rem' }}>Create account</h1>
          <p style={{ margin: '0 0 1.2rem', fontSize: '0.86rem', color: 'var(--text-secondary)' }}>
            Create a local workspace account with isolated scan history and reports.
          </p>

          {error && (
            <div className="alert alert-error" role="alert">
              <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate>
            <div className="form-group">
              <label htmlFor="signup-name">Full Name</label>
              <input
                id="signup-name"
                name="full_name"
                type="text"
                autoComplete="name"
                placeholder="e.g. Gaargi Hegde"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label htmlFor="signup-email">Email Address</label>
              <input
                id="signup-email"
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
              <label htmlFor="signup-org">Organization / Department (optional)</label>
              <input
                id="signup-org"
                name="organization"
                type="text"
                autoComplete="organization"
                placeholder="e.g. Dept. of Computer Science"
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
              />
            </div>

            <div className="form-group">
              <label htmlFor="signup-password">Password</label>
              <div className="input-with-toggle">
                <input
                  id="signup-password"
                  name="password"
                  type={showPw ? 'text' : 'password'}
                  autoComplete="new-password"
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

            <div className="form-group">
              <label htmlFor="signup-confirm">Confirm Password</label>
              <div className="input-with-toggle">
                <input
                  id="signup-confirm"
                  name="confirm_password"
                  type={showConfirmPw ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="pw-toggle-btn"
                  onClick={() => setShowConfirmPw((s) => !s)}
                  aria-label={showConfirmPw ? 'Hide confirmation password' : 'Show confirmation password'}
                >
                  {showConfirmPw ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
                </button>
              </div>
            </div>

            <ul
              style={{
                listStyle: 'none',
                padding: '0.6rem 0.75rem',
                margin: '0 0 0.85rem',
                background: 'var(--bg-elevated)',
                borderRadius: 8,
                border: '1px solid var(--border-subtle)',
                display: 'grid',
                gap: '0.28rem',
              }}
              aria-label="Password strength guidance"
            >
              {checks.map((c) => (
                <li
                  key={c.label}
                  style={{
                    fontSize: '0.78rem',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    color: c.ok ? 'var(--status-ok-text)' : 'var(--text-muted)',
                  }}
                >
                  <Check size={13} aria-hidden="true" />
                  <span>{c.label}</span>
                </li>
              ))}
            </ul>

            <div className="checkbox-row">
              <input
                id="signup-remember"
                type="checkbox"
                checked={rememberMe}
                onChange={(e) => setRememberMe(e.target.checked)}
              />
              <label htmlFor="signup-remember" style={{ margin: 0, color: 'var(--text-primary)' }}>
                Keep me signed in for 30 days
              </label>
            </div>

            <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
              <UserPlus size={16} aria-hidden="true" />
              {busy ? 'Creating account...' : 'Create Account'}
            </button>
          </form>

          <p className="hint" style={{ marginTop: '1.1rem', textAlign: 'center', fontSize: '0.84rem' }}>
            Already have an account?{' '}
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '0 0.25rem', color: 'var(--accent-text)' }}
              onClick={() => onNavigate('/login')}
            >
              Sign in
            </button>
          </p>
        </section>
      </main>
    </div>
  );
}

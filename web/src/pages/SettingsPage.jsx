import { useState } from 'react';
import { AlertCircle, CheckCircle2, KeyRound, Moon, Palette, Server, Sun } from 'lucide-react';
import { updateUserPassword } from '../api';
import { useAuth, useTheme } from '../context/hooks';

export default function SettingsPage({ health }) {
  const { user, saveProfile } = useAuth();
  const { theme, setTheme } = useTheme();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwError, setPwError] = useState('');
  const [pwSuccess, setPwSuccess] = useState('');
  const [savingPw, setSavingPw] = useState(false);

  async function chooseTheme(next) {
    setTheme(next);
    if (user) {
      try {
        await saveProfile({ theme_preference: next });
      } catch {
        // local preference stays applied
      }
    }
  }

  async function handleChangePassword(e) {
    e.preventDefault();
    setPwError('');
    setPwSuccess('');
    if (!currentPassword || !newPassword) {
      setPwError('Enter your current password and a new password.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError('New password and confirmation do not match.');
      return;
    }
    setSavingPw(true);
    try {
      await updateUserPassword({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPwSuccess('Password updated successfully.');
    } catch (err) {
      setPwError(err.message || 'Could not change password.');
    } finally {
      setSavingPw(false);
    }
  }

  return (
    <div className="grid-2">
      <div>
        <section className="panel" aria-labelledby="theme-settings-title">
          <div className="panel-header">
            <h2 id="theme-settings-title" className="panel-title">
              <Palette size={18} aria-hidden="true" />
              Appearance &amp; Theme
            </h2>
          </div>
          <p className="hint" style={{ marginTop: 0 }}>
            Choose your preferred workspace color theme. Preference is saved to your browser and account profile.
          </p>
          <div className="panel-actions">
            <button
              type="button"
              className={`btn ${theme === 'dark' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => chooseTheme('dark')}
            >
              <Moon size={15} aria-hidden="true" />
              Dark Mode (Default)
            </button>
            <button
              type="button"
              className={`btn ${theme === 'light' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => chooseTheme('light')}
            >
              <Sun size={15} aria-hidden="true" />
              Light Mode
            </button>
          </div>
        </section>

        <section className="panel" aria-labelledby="engine-status-title">
          <div className="panel-header">
            <h2 id="engine-status-title" className="panel-title">
              <Server size={18} aria-hidden="true" />
              Local Verification Runtime
            </h2>
          </div>
          <ul className="reason-list">
            <li className="reason-item">
              Evidence Store: <strong className="mono">{health?.evidence_store?.source || '—'}</strong> ·{' '}
              <strong>{health?.evidence_store?.records_indexed?.toLocaleString() ?? 0}</strong> indexed records
            </li>
            <li className="reason-item">
              Local Ollama Model:{' '}
              <strong className="mono">{health?.llm?.local_model || '—'}</strong> (
              {health?.llm?.local_model_ready ? 'Ready' : 'Start Ollama to enable LLM-U / LLM-G'})
            </li>
            <li className="reason-item">
              Agent 5 Gate: <strong>Always Enforced</strong> (mandatory server-side verification)
            </li>
            <li className="reason-item">
              Local Auth Note: Accounts, scrypt credentials, and sessions run entirely offline in SQLite without an
              external SMTP verification or email password-reset server.
            </li>
          </ul>
        </section>
      </div>

      <section className="panel" aria-labelledby="pw-settings-title">
        <div className="panel-header">
          <h2 id="pw-settings-title" className="panel-title">
            <KeyRound size={18} aria-hidden="true" />
            Change Password
          </h2>
        </div>

        {pwError && (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{pwError}</span>
          </div>
        )}
        {pwSuccess && (
          <div className="alert alert-success" role="status">
            <CheckCircle2 size={16} aria-hidden="true" />
            <span>{pwSuccess}</span>
          </div>
        )}

        <form onSubmit={handleChangePassword}>
          <div className="form-group">
            <label htmlFor="cur-pw">Current Password</label>
            <input
              id="cur-pw"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
            />
          </div>
          <div className="form-group">
            <label htmlFor="new-pw">New Password</label>
            <input
              id="new-pw"
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
            />
            <span className="hint">At least 8 characters with uppercase, lowercase, and a number.</span>
          </div>
          <div className="form-group">
            <label htmlFor="cfm-pw">Confirm New Password</label>
            <input
              id="cfm-pw"
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={savingPw}>
            {savingPw ? 'Updating Password...' : 'Update Password'}
          </button>
        </form>
      </section>
    </div>
  );
}

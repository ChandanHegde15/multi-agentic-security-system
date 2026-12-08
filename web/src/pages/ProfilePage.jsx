import { useState } from 'react';
import { AlertCircle, CheckCircle2, Save, User } from 'lucide-react';
import { useAuth } from '../context/hooks';

export default function ProfilePage() {
  const { user, saveProfile } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [organization, setOrganization] = useState(user?.organization || '');
  const [role, setRole] = useState(user?.role || 'Security Engineer');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [savedMsg, setSavedMsg] = useState('');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setSavedMsg('');
    if (fullName.trim().length < 2) {
      setError('Full name must be at least 2 characters.');
      return;
    }
    setSaving(true);
    try {
      await saveProfile({
        full_name: fullName.trim(),
        organization: organization.trim(),
        role: role.trim() || 'Security Engineer',
      });
      setSavedMsg('Profile updated.');
    } catch (err) {
      setError(err.message || 'Could not update profile.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid-2">
      <section className="panel" aria-labelledby="profile-form-title">
        <div className="panel-header">
          <h2 id="profile-form-title" className="panel-title">
            <User size={18} aria-hidden="true" />
            Profile Details
          </h2>
        </div>

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={16} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}
        {savedMsg && (
          <div className="alert alert-success" role="status">
            <CheckCircle2 size={16} aria-hidden="true" />
            <span>{savedMsg}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="profile-email">Email Address</label>
            <input id="profile-email" type="email" value={user?.email || ''} disabled />
            <span className="hint">Email serves as your unique local account identifier.</span>
          </div>

          <div className="form-group">
            <label htmlFor="profile-name">Full Name</label>
            <input
              id="profile-name"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              required
            />
          </div>

          <div className="form-row">
            <div className="form-group">
              <label htmlFor="profile-org">Organization / Lab</label>
              <input
                id="profile-org"
                type="text"
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
                placeholder="e.g. AppSec Group"
              />
            </div>

            <div className="form-group">
              <label htmlFor="profile-role">Role</label>
              <input
                id="profile-role"
                type="text"
                value={role}
                onChange={(e) => setRole(e.target.value)}
              />
            </div>
          </div>

          <button type="submit" className="btn btn-primary" disabled={saving}>
            <Save size={15} aria-hidden="true" />
            {saving ? 'Saving...' : 'Save Profile'}
          </button>
        </form>
      </section>

      <section className="panel" aria-labelledby="account-meta-title">
        <div className="panel-header">
          <h2 id="account-meta-title" className="panel-title">Account Summary</h2>
        </div>
        <ul className="reason-list">
          <li className="reason-item">
            Account ID: <code className="mono">{user?.user_id}</code>
          </li>
          <li className="reason-item">
            Created: <strong>{user?.created_at ? new Date(user.created_at).toLocaleString() : '—'}</strong>
          </li>
          <li className="reason-item">
            Session Isolation: Every scan, report, and analytics aggregate is strictly scoped to your account in SQLite.
          </li>
          <li className="reason-item">
            Verification Gate: Mandatory Agent 5 deterministic checks are enforced on all scans you initiate.
          </li>
        </ul>
      </section>
    </div>
  );
}

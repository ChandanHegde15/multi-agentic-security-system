import { Moon, Shield, Sun } from 'lucide-react';
import { useTheme } from '../../context/hooks';

export default function PublicHeader({ onNavigate, user }) {
  const { theme, toggleTheme } = useTheme();

  return (
    <header className="public-nav">
      <button
        type="button"
        className="btn btn-ghost"
        style={{ padding: 0, gap: '0.65rem', color: 'var(--text-primary)' }}
        onClick={() => onNavigate('/')}
      >
        <span className="brand-mark">
          <Shield size={18} aria-hidden="true" />
        </span>
        <span style={{ fontWeight: 700, fontSize: '1rem' }}>DepGuard AI</span>
      </button>

      <div className="panel-actions">
        <button
          type="button"
          className="btn btn-secondary"
          style={{ padding: '0.4rem 0.7rem', fontSize: '0.82rem' }}
          onClick={toggleTheme}
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
        >
          {theme === 'dark' ? <Sun size={15} aria-hidden="true" /> : <Moon size={15} aria-hidden="true" />}
          <span>{theme === 'dark' ? 'Light Mode' : 'Dark Mode'}</span>
        </button>

        {user ? (
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/dashboard')}>
            Open Dashboard
          </button>
        ) : (
          <>
            <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/login')}>
              Sign In
            </button>
            <button type="button" className="btn btn-primary" onClick={() => onNavigate('/signup')}>
              Create Account
            </button>
          </>
        )}
      </div>
    </header>
  );
}

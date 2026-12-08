import { useCallback, useEffect, useState } from 'react';
import { FileBarChart2, History, PlusCircle, RefreshCw, Search, Trash2 } from 'lucide-react';
import { deleteScanRecord, fetchScans } from '../api';

export default function RecentScansPage({ onNavigate }) {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('all');
  const [variant, setVariant] = useState('all');
  const [registryMode, setRegistryMode] = useState('all');
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);

  const loadScans = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchScans({ limit: 100, status, variant, registryMode, search });
      setScans(res.scans || []);
      setError('');
    } catch (err) {
      setError(err.message || 'Could not retrieve scan history.');
    } finally {
      setLoading(false);
    }
  }, [status, variant, registryMode, search]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadScans();
    }, 150);
    return () => clearTimeout(timer);
  }, [loadScans]);

  async function handleDelete(scanId) {
    try {
      await deleteScanRecord(scanId);
      setConfirmDeleteId(null);
      await loadScans();
    } catch (err) {
      setError(err.message || 'Could not delete scan.');
    }
  }

  return (
    <section className="panel" aria-labelledby="recent-scans-title">
      <div className="panel-header">
        <h2 id="recent-scans-title" className="panel-title">
          <History size={18} aria-hidden="true" />
          Persistent Scan History ({scans.length})
        </h2>
        <div className="panel-actions">
          <button type="button" className="btn btn-secondary" onClick={loadScans}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/analyze')}>
            <PlusCircle size={15} aria-hidden="true" />
            New Analysis
          </button>
        </div>
      </div>

      <div className="toolbar">
        <search>
          <div className="input-with-toggle">
            <input
              type="search"
              aria-label="Search scans by ID, project name, or file"
              placeholder="Search by project name, scan ID, or input..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <Search size={15} className="pw-toggle-btn" style={{ pointerEvents: 'none' }} aria-hidden="true" />
          </div>
        </search>

        <div className="panel-actions">
          <select aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value)} style={{ width: 'auto' }}>
            <option value="all">All Statuses</option>
            <option value="done">Done</option>
            <option value="running">Running</option>
            <option value="failed">Failed</option>
          </select>

          <select aria-label="Filter by recommender" value={variant} onChange={(e) => setVariant(e.target.value)} style={{ width: 'auto' }}>
            <option value="all">All Modes</option>
            <option value="R0">R0</option>
            <option value="LLM-U">LLM-U</option>
            <option value="LLM-G">LLM-G</option>
          </select>

          <select aria-label="Filter by registry mode" value={registryMode} onChange={(e) => setRegistryMode(e.target.value)} style={{ width: 'auto' }}>
            <option value="all">All Registries</option>
            <option value="snapshot">Snapshot</option>
            <option value="live">Live</option>
            <option value="off">Off</option>
          </select>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">{error}</div>
      )}

      {loading ? (
        <p className="hint">Loading persisted scans...</p>
      ) : scans.length === 0 ? (
        <div className="empty-state">
          <p style={{ margin: '0 0 0.75rem' }}>No scans match the selected filters.</p>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/analyze')}>
            Start New Analysis
          </button>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Scan ID</th>
                <th>Project &amp; Input</th>
                <th>Date &amp; Time</th>
                <th>Mode / Registry</th>
                <th>Dependencies</th>
                <th>Risk Summary</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr
                  key={s.scan_id}
                  tabIndex={0}
                  onClick={() => onNavigate(s.status === 'running' ? `/scans/${s.scan_id}/live` : `/scans/${s.scan_id}`)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onNavigate(s.status === 'running' ? `/scans/${s.scan_id}/live` : `/scans/${s.scan_id}`);
                    }
                  }}
                >
                  <td className="mono">{s.scan_id}</td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{s.project_name}</div>
                    <div className="hint mono">{s.input_kind}: {s.input_summary}</div>
                  </td>
                  <td>{new Date(s.created_at).toLocaleString()}</td>
                  <td className="mono">{s.variant} · {s.registry_mode}</td>
                  <td className="mono">{s.metrics?.packages_analyzed ?? '—'}</td>
                  <td>
                    {s.metrics ? (
                      <span className="hint">
                        {s.metrics.verified} verified · {s.metrics.suspicious} suspicious · {s.metrics.rejected} rejected
                      </span>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        s.status === 'done'
                          ? 'badge-verified'
                          : s.status === 'failed'
                          ? 'badge-rejected'
                          : 'badge-review'
                      }`}
                    >
                      {s.status}
                    </span>
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div className="panel-actions">
                      {s.status === 'done' && (
                        <button
                          type="button"
                          className="btn btn-secondary"
                          style={{ padding: '0.28rem 0.55rem', fontSize: '0.78rem' }}
                          onClick={() => onNavigate(`/reports/${s.scan_id}`)}
                        >
                          <FileBarChart2 size={13} aria-hidden="true" />
                          Report
                        </button>
                      )}
                      {confirmDeleteId === s.scan_id ? (
                        <>
                          <button
                            type="button"
                            className="btn btn-danger"
                            style={{ padding: '0.28rem 0.55rem', fontSize: '0.78rem' }}
                            onClick={() => handleDelete(s.scan_id)}
                          >
                            Confirm
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '0.28rem 0.45rem', fontSize: '0.78rem' }}
                            onClick={() => setConfirmDeleteId(null)}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-ghost"
                          aria-label={`Delete scan ${s.scan_id}`}
                          onClick={() => setConfirmDeleteId(s.scan_id)}
                        >
                          <Trash2 size={14} aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

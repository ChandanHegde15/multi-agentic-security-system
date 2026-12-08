import { useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  FolderSearch,
  PlusCircle,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { fetchScans } from '../api';
import {
  InteractiveActivityBarChart,
  InteractiveDonutChart,
  InteractiveHorizontalBars,
} from '../components/charts/InteractiveCharts';
import { useAuth } from '../context/hooks';

export default function DashboardPage({ onNavigate }) {
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    fetchScans({ limit: 8 })
      .then((res) => {
        if (!cancelled) {
          setData(res);
          setError('');
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err.message || 'Could not load dashboard metrics.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const stats = data?.stats || {};
  const analytics = data?.analytics || {};
  const scans = data?.scans || [];

  const outcomeSegments = [
    { label: 'Verified', value: stats.verified || 0, color: 'var(--chart-1)' },
    { label: 'Suspicious', value: stats.suspicious || 0, color: 'var(--chart-2)' },
    { label: 'Rejected Recs', value: stats.rejected || 0, color: 'var(--chart-3)' },
    { label: 'Needs Review', value: stats.needs_review || 0, color: 'var(--chart-4)' },
    { label: 'Not Found', value: stats.not_found || 0, color: 'var(--chart-5)' },
  ];

  const findingBars = Object.entries(analytics.finding_counts || {})
    .slice(0, 7)
    .map(([label, value]) => ({
      label,
      value,
      color:
        label.includes('malicious') || label.includes('compromised') || label.includes('security')
          ? 'var(--chart-3)'
          : label.includes('typosquat') || label.includes('vulnerable') || label.includes('similar')
          ? 'var(--chart-2)'
          : 'var(--chart-4)',
    }));

  const verdictBars = [
    { label: 'Agent 5 Accept', value: analytics.verdict_counts?.accept || 0, color: 'var(--chart-1)' },
    { label: 'Agent 5 Reject', value: analytics.verdict_counts?.reject || 0, color: 'var(--chart-3)' },
    { label: 'Agent 5 Abstain', value: analytics.verdict_counts?.abstain || 0, color: 'var(--chart-4)' },
    ...Object.entries(analytics.variant_counts || {}).map(([mode, count]) => ({
      label: `Mode: ${mode}`,
      value: count,
      color: 'var(--chart-5)',
    })),
  ];

  return (
    <div>
      {/* Welcome Banner */}
      <section className="panel" aria-labelledby="welcome-title">
        <div className="panel-header" style={{ marginBottom: 0 }}>
          <div>
            <h2 id="welcome-title" style={{ margin: '0 0 0.25rem', fontSize: '1.15rem' }}>
              Welcome back, {user?.full_name}
            </h2>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
              {stats.latest_scan_at
                ? `Latest activity: ${stats.latest_scan_project} (${new Date(stats.latest_scan_at).toLocaleString()})`
                : 'No dependency scans recorded under your account yet. Start a new analysis to verify packages.'}
            </p>
          </div>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/analyze')}>
            <PlusCircle size={16} aria-hidden="true" />
            New Analysis
          </button>
        </div>
      </section>

      {error && (
        <div className="alert alert-error" role="alert" style={{ marginTop: '1rem' }}>
          {error}
        </div>
      )}

      {/* Summary Cards */}
      <section className="stats-grid stats-grid-balanced" style={{ marginTop: '1.1rem' }} aria-label="User security metrics">
        <div className="stat-card">
          <div className="stat-label">
            <span>Total Scans</span>
            <FolderSearch size={15} aria-hidden="true" />
          </div>
          <div className="stat-value">{loading ? '…' : stats.total_scans ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">
            <span>Dependencies Analyzed</span>
            <Activity size={15} aria-hidden="true" />
          </div>
          <div className="stat-value">{loading ? '…' : stats.packages_analyzed ?? 0}</div>
        </div>
        <div className="stat-card verified">
          <div className="stat-label">
            <span>Verified Packages</span>
            <CheckCircle2 size={15} color="var(--chart-1)" aria-hidden="true" />
          </div>
          <div className="stat-value">{loading ? '…' : stats.verified ?? 0}</div>
        </div>
        <div className="stat-card suspicious">
          <div className="stat-label">
            <span>Suspicious Packages</span>
            <ShieldAlert size={15} color="var(--chart-2)" aria-hidden="true" />
          </div>
          <div className="stat-value">{loading ? '…' : stats.suspicious ?? 0}</div>
        </div>
        <div className="stat-card rejected">
          <div className="stat-label">
            <span>Rejected Recs</span>
            <XCircle size={15} color="var(--chart-3)" aria-hidden="true" />
          </div>
          <div className="stat-value">{loading ? '…' : stats.rejected ?? 0}</div>
        </div>
        <div className="stat-card review">
          <div className="stat-label">
            <span>Latest Scan</span>
            <Clock size={15} color="var(--chart-4)" aria-hidden="true" />
          </div>
          <div style={{ fontSize: '0.88rem', fontWeight: 600, color: 'var(--text-primary)', marginTop: '0.2rem' }}>
            {loading ? '…' : stats.latest_scan_project || 'None yet'}
          </div>
        </div>
      </section>

      {/* Interactive Analytics */}
      <section className="grid-2" aria-label="Interactive scan analytics">
        <InteractiveActivityBarChart
          title="Scan Activity Over Time"
          subtitle="Packages (blue) & suspicious (amber)"
          series={analytics.activity_by_day}
        />
        <InteractiveDonutChart
          title="Dependency Outcome Breakdown"
          subtitle="Hover slices or legend"
          segments={outcomeSegments}
        />
        <InteractiveHorizontalBars
          title="Package Risk Distribution"
          subtitle="Agent 3 findings across your scans"
          items={findingBars}
          emptyText="No risk findings recorded across completed scans yet."
        />
        <InteractiveHorizontalBars
          title="Verification Verdicts & Recommender Modes"
          subtitle="Agent 5 & Agent 4 activity"
          items={verdictBars}
          emptyText="Run an analysis to populate Agent 4 & Agent 5 distributions."
        />
      </section>

      {/* Recent Scans */}
      <section className="panel" style={{ marginTop: '1.15rem' }} aria-labelledby="dash-recent-title">
        <div className="panel-header">
          <h2 id="dash-recent-title" className="panel-title">
            <Clock size={17} aria-hidden="true" />
            Recent Scans
          </h2>
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/scans')}>
            View All Scans
          </button>
        </div>

        {loading ? (
          <p className="hint">Loading recent scans...</p>
        ) : scans.length === 0 ? (
          <div className="empty-state">
            <p style={{ margin: '0 0 0.75rem' }}>You have not run any scans yet.</p>
            <button type="button" className="btn btn-primary" onClick={() => onNavigate('/analyze')}>
              Start Your First Analysis
            </button>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scan ID</th>
                  <th>Project</th>
                  <th>Date</th>
                  <th>Input Type</th>
                  <th>Recommender</th>
                  <th>Dependencies</th>
                  <th>Outcome Summary</th>
                  <th>Status</th>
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
                    <td style={{ fontWeight: 600 }}>{s.project_name}</td>
                    <td>{new Date(s.created_at).toLocaleString()}</td>
                    <td className="mono">{s.input_kind}</td>
                    <td className="mono">{s.variant}</td>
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
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  CheckCircle2,
  FileBarChart2,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { fetchScanDetail } from '../api';
import AgentTabsView from '../components/AgentTabsView';
import { InteractiveDonutChart, InteractiveHorizontalBars } from '../components/charts/InteractiveCharts';
import PackageDetailView from '../components/PackageDetailView';
import ScanDetails from '../components/ScanDetails';
import { indexReportRows } from '../reportUtils';

export default function ScanResultsPage({ scanId, health, onNavigate }) {
  const [scan, setScan] = useState(null);
  const [selectedDepId, setSelectedDepId] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    fetchScanDetail(scanId)
      .then((detail) => {
        if (cancelled) return;
        if (detail.status === 'running' || detail.status === 'queued') {
          onNavigate(`/scans/${scanId}/live`, { replace: true });
          return;
        }
        setScan(detail);
        setError('');
      })
      .catch((err) => {
        if (!cancelled) setError(err.message || 'Could not load scan results.');
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, onNavigate]);

  const rows = useMemo(() => {
    if (!scan?.report) return [];
    return indexReportRows(scan.report, true);
  }, [scan]);

  const selectedRow = useMemo(
    () => rows.find((r) => r.dependency_id === selectedDepId) || null,
    [rows, selectedDepId]
  );

  if (error) {
    return (
      <section className="panel">
        <div className="alert alert-error" role="alert">{error}</div>
        <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/scans')}>
          <ArrowLeft size={15} aria-hidden="true" />
          Back to Recent Scans
        </button>
      </section>
    );
  }

  if (!scan) {
    return (
      <section className="panel">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <RefreshCw size={16} className="spin" aria-hidden="true" />
          <span>Loading scan results...</span>
        </div>
      </section>
    );
  }

  const metrics = scan.metrics || {};
  const summary = scan.report?.summary || {};

  const statusSegments = [
    { label: 'Verified', value: metrics.verified || 0, color: 'var(--chart-1)' },
    { label: 'Suspicious', value: metrics.suspicious || 0, color: 'var(--chart-2)' },
    { label: 'Rejected', value: metrics.rejected || 0, color: 'var(--chart-3)' },
    { label: 'Needs Review', value: metrics.needs_review || 0, color: 'var(--chart-4)' },
    { label: 'Not Found', value: metrics.not_found || 0, color: 'var(--chart-5)' },
  ];

  const verdictSegments = [
    { label: 'Accept', value: summary.verdict_counts?.accept || 0, color: 'var(--chart-1)' },
    { label: 'Reject', value: summary.verdict_counts?.reject || 0, color: 'var(--chart-3)' },
    { label: 'Abstain', value: summary.verdict_counts?.abstain || 0, color: 'var(--chart-4)' },
  ];

  const riskBars = Object.entries(summary.finding_counts || {}).map(([label, value]) => ({
    label,
    value,
    color:
      label.includes('malicious') || label.includes('compromised') || label.includes('security')
        ? 'var(--chart-3)'
        : label.includes('typosquat') || label.includes('vulnerable') || label.includes('similar')
        ? 'var(--chart-2)'
        : 'var(--chart-4)',
  }));

  const actionBars = Object.entries(summary.action_counts || {}).map(([label, value]) => ({
    label,
    value,
    color: label === 'remove' || label === 'replace' ? 'var(--chart-2)' : label === 'keep' ? 'var(--chart-1)' : 'var(--chart-4)',
  }));

  return (
    <div>
      {/* Top Action Bar & Summary Header */}
      <div className="toolbar no-print">
        <div className="panel-actions">
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/scans')}>
            <ArrowLeft size={15} aria-hidden="true" />
            Recent Scans
          </button>
          <span className={`badge ${scan.status === 'done' ? 'badge-verified' : 'badge-rejected'}`}>
            {scan.status.toUpperCase()}
          </span>
          <strong className="mono">{scan.project_name}</strong>
        </div>

        <button type="button" className="btn btn-primary" onClick={() => onNavigate(`/reports/${scan.scan_id}`)}>
          <FileBarChart2 size={15} aria-hidden="true" />
          Open Full Report Page
        </button>
      </div>

      {/* Top Scan Summary Cards */}
      <section className="stats-grid no-print" aria-label="Scan summary metrics">
        <div className="stat-card">
          <div className="stat-label">
            <span>Total Dependencies</span>
            <Activity size={15} aria-hidden="true" />
          </div>
          <div className="stat-value">{summary.total_dependencies ?? metrics.packages_analyzed ?? 0}</div>
        </div>
        <div className="stat-card verified">
          <div className="stat-label">
            <span>Verified</span>
            <CheckCircle2 size={15} color="var(--chart-1)" aria-hidden="true" />
          </div>
          <div className="stat-value">{metrics.verified ?? 0}</div>
        </div>
        <div className="stat-card suspicious">
          <div className="stat-label">
            <span>Suspicious</span>
            <ShieldAlert size={15} color="var(--chart-2)" aria-hidden="true" />
          </div>
          <div className="stat-value">{metrics.suspicious ?? 0}</div>
        </div>
        <div className="stat-card rejected">
          <div className="stat-label">
            <span>Rejected Recs</span>
            <XCircle size={15} color="var(--chart-3)" aria-hidden="true" />
          </div>
          <div className="stat-value">{metrics.rejected ?? 0}</div>
        </div>
      </section>

      <ScanDetails scan={scan} health={health} />

      {scan.status === 'failed' && (
        <section className="panel" style={{ marginTop: '1rem' }}>
          <div className="alert alert-error" role="alert" style={{ marginBottom: 0 }}>
            <strong>Scan Failed:</strong> {scan.error_message || 'Pipeline stopped with an error.'}
          </div>
        </section>
      )}

      {scan.report && (
        <>
          <section className="grid-2 no-print" style={{ marginTop: '1.1rem' }} aria-label="Scan visualizations">
            <InteractiveDonutChart
              title="Verified vs Suspicious / Unresolved"
              subtitle="Per-dependency status"
              segments={statusSegments}
            />
            <InteractiveDonutChart
              title="Agent 5 Verification Verdicts"
              subtitle="Mandatory deterministic gate"
              segments={verdictSegments}
            />
            <InteractiveHorizontalBars
              title="Dependency Risk Findings"
              subtitle="Agent 3 risk distribution"
              items={riskBars}
              emptyText="No risk findings reported."
            />
            <InteractiveHorizontalBars
              title="Recommendation Outcomes"
              subtitle={`Agent 4 actions (${scan.variant})`}
              items={actionBars}
              emptyText="No recommendations generated."
            />
          </section>

          <div style={{ marginTop: '1.1rem' }}>
            {selectedRow && (
              <PackageDetailView
                row={selectedRow}
                onClose={() => setSelectedDepId(null)}
              />
            )}
            <AgentTabsView
              scan={scan}
              rows={rows}
              selectedId={selectedDepId}
              onSelect={setSelectedDepId}
              onViewReport={() => onNavigate(`/reports/${scan.scan_id}`)}
            />
          </div>
        </>
      )}
    </div>
  );
}

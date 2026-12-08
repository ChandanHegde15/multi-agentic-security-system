import { useEffect, useMemo, useState } from 'react';
import { ArrowLeft, Download, FileBarChart2, FileText, Printer, RefreshCw } from 'lucide-react';
import { fetchScanDetail, fetchScans, getExportUrl } from '../api';
import ScanDetails from '../components/ScanDetails';
import { useAuth } from '../context/hooks';
import { indexReportRows, verdictBadge } from '../reportUtils';

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function downloadStandaloneHtmlReport(scan, rows, ownerName, health) {
  const report = scan.report;
  const summary = report?.summary || {};
  const isLlm = scan.variant === 'LLM-U' || scan.variant === 'LLM-G';
  const modelName = isLlm ? health?.llm?.local_model || 'Configured local model' : 'Not applicable (Deterministic Rules)';
  const rowsHtml = rows
    .map((r) => {
      const findings = (r.risk?.findings || []).map((f) => f.finding).join(', ') || 'none';
      const target = r.rec?.target
        ? ` -> ${r.rec.target.package.name_normalized}${r.rec.target.version ? `@${r.rec.target.version}` : ''}`
        : '';
      const checks = (r.ver?.checks || []).map((c) => `${c.check}=${c.result}`).join(', ');
      return `<tr>
        <td><code>${escapeHtml(r.name)}</code> (${escapeHtml(r.ecosystem)})</td>
        <td><code>${escapeHtml(r.version)}</code></td>
        <td>${escapeHtml(r.reg?.status || '—')}</td>
        <td>${escapeHtml(findings)}</td>
        <td>${escapeHtml((r.rec?.action || '—') + target)}</td>
        <td>${escapeHtml(r.ver?.verdict || r.statusInfo.label)}</td>
        <td style="font-size:12px;">${escapeHtml(checks)}</td>
      </tr>`;
    })
    .join('');

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>DepGuard AI Security Report — ${escapeHtml(scan.project_name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
  h1, h2 { margin-bottom: 8px; }
  .meta { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px 16px; margin-bottom: 18px; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; word-break: break-word; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>Dependency Security Verification Report</h1>
  <p>Project: <strong>${escapeHtml(scan.project_name)}</strong> · Scan ID: <code>${escapeHtml(scan.scan_id)}</code> · Prepared for: ${escapeHtml(ownerName)}</p>
  <div class="meta">
    <strong>Scan Configuration:</strong> Recommender: <code>${escapeHtml(scan.variant)}</code> · Model: <code>${escapeHtml(modelName)}</code> · Registry: <code>${escapeHtml(scan.registry_mode)}</code> · Started: ${escapeHtml(scan.created_at)} · Finished: ${escapeHtml(scan.finished_at || '—')}<br/>
    <strong>Summary:</strong> Total Dependencies: ${escapeHtml(summary.total_dependencies ?? 0)} · Findings: <code>${escapeHtml(JSON.stringify(summary.finding_counts || {}))}</code> · Agent 5 Verdicts: <code>${escapeHtml(JSON.stringify(summary.verdict_counts || {}))}</code>
  </div>
  <h2>Package Results &amp; Agent 5 Checks</h2>
  <table>
    <thead><tr><th>Package</th><th>Version</th><th>Registry</th><th>Risk Findings</th><th>Recommendation</th><th>Verdict</th><th>Agent 5 Checks</th></tr></thead>
    <tbody>${rowsHtml}</tbody>
  </table>
</body>
</html>`;

  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `security-report-${scan.scan_id}.html`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function ReportHub({ onNavigate }) {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    fetchScans({ limit: 100, status: 'done' })
      .then((res) => {
        if (!cancelled) {
          setScans(res.scans || []);
          setError('');
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err.message || 'Could not load reports.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <section className="panel" aria-labelledby="reports-hub-title">
      <div className="panel-header">
        <h2 id="reports-hub-title" className="panel-title">
          <FileBarChart2 size={18} aria-hidden="true" />
          Completed Security Reports ({scans.length})
        </h2>
      </div>

      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {loading ? (
        <p className="hint">Loading completed reports...</p>
      ) : scans.length === 0 ? (
        <div className="empty-state">
          <p style={{ margin: '0 0 0.75rem' }}>No completed reports are available yet.</p>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/analyze')}>
            Run New Analysis
          </button>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Project</th>
                <th>Scan ID</th>
                <th>Completed At</th>
                <th>Configuration</th>
                <th>Dependencies</th>
                <th>Outcomes</th>
                <th>Export / View</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.scan_id} onClick={() => onNavigate(`/reports/${s.scan_id}`)}>
                  <td style={{ fontWeight: 600 }}>{s.project_name}</td>
                  <td className="mono">{s.scan_id}</td>
                  <td>{new Date(s.finished_at || s.created_at).toLocaleString()}</td>
                  <td className="mono">{s.variant} · {s.registry_mode}</td>
                  <td className="mono">{s.metrics?.packages_analyzed ?? 0}</td>
                  <td>
                    <span className="hint">
                      {s.metrics?.verified ?? 0} verified · {s.metrics?.suspicious ?? 0} suspicious · {s.metrics?.rejected ?? 0} rejected
                    </span>
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div className="panel-actions">
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{ padding: '0.3rem 0.65rem', fontSize: '0.8rem' }}
                        onClick={() => onNavigate(`/reports/${s.scan_id}`)}
                      >
                        Open Report
                      </button>
                      <a
                        className="btn btn-secondary"
                        style={{ padding: '0.3rem 0.65rem', fontSize: '0.8rem' }}
                        href={getExportUrl(s.scan_id)}
                        download={`security-report-${s.scan_id}.json`}
                      >
                        JSON
                      </a>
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

export default function ReportsPage({ scanId, health, onNavigate }) {
  const { user } = useAuth();
  const [scan, setScan] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!scanId) return undefined;
    let cancelled = false;
    fetchScanDetail(scanId)
      .then((detail) => {
        if (!cancelled) {
          setScan(detail);
          setError('');
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err.message || 'Could not load report.');
      });
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  const rows = useMemo(() => {
    if (!scan?.report) return [];
    return indexReportRows(scan.report, true);
  }, [scan]);

  if (!scanId) {
    return <ReportHub onNavigate={onNavigate} />;
  }

  if (error) {
    return (
      <section className="panel">
        <div className="alert alert-error" role="alert">{error}</div>
        <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/reports')}>
          <ArrowLeft size={15} aria-hidden="true" />
          Back to Reports
        </button>
      </section>
    );
  }

  if (!scan) {
    return (
      <section className="panel">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <RefreshCw size={16} className="spin" aria-hidden="true" />
          <span>Loading security report...</span>
        </div>
      </section>
    );
  }

  const report = scan.report;
  const summary = report?.summary || {};
  const allFailures = [
    ...(report?.extraction?.failures || []),
    ...(report?.registry?.failures || []),
    ...(report?.risk?.failures || []),
    ...(report?.recommendations?.failures || []),
    ...(report?.verification?.failures || []),
  ];

  return (
    <div>
      <div className="toolbar no-print">
        <div className="panel-actions">
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate(`/scans/${scan.scan_id}`)}>
            <ArrowLeft size={15} aria-hidden="true" />
            Back to Scan Results
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/reports')}>
            All Reports
          </button>
        </div>

        <div className="panel-actions">
          <button type="button" className="btn btn-primary" onClick={() => window.print()}>
            <Printer size={15} aria-hidden="true" />
            Print / Save PDF
          </button>
          {report && (
            <>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => downloadStandaloneHtmlReport(scan, rows, user?.full_name || 'User', health)}
              >
                <FileText size={15} aria-hidden="true" />
                Download HTML
              </button>
              <a
                className="btn btn-secondary"
                href={getExportUrl(scan.scan_id)}
                download={`security-report-${scan.scan_id}.json`}
              >
                <Download size={15} aria-hidden="true" />
                Download JSON
              </a>
            </>
          )}
        </div>
      </div>

      {/* Report Cover & Executive Summary */}
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 style={{ margin: '0 0 0.2rem', fontSize: '1.2rem' }}>
              Dependency Verification Executive Report — <span className="mono">{scan.project_name}</span>
            </h2>
            <p className="hint" style={{ margin: 0 }}>
              Account Owner: <strong>{user?.full_name}</strong> ({user?.email}) · Input: <code className="mono">{scan.input_summary}</code>
            </p>
          </div>
          <span className={`badge ${scan.status === 'done' ? 'badge-verified' : 'badge-rejected'}`}>
            {scan.status.toUpperCase()}
          </span>
        </div>

        {report && (
          <div className="detail-grid">
            <div className="subcard">
              <h3>Executive Summary</h3>
              <ul className="reason-list">
                <li className="reason-item">
                  Total Dependencies Scanned: <strong>{summary.total_dependencies ?? 0}</strong>
                </li>
                <li className="reason-item">
                  Ecosystems: <code className="mono">{JSON.stringify(summary.by_ecosystem || {})}</code>
                </li>
                <li className="reason-item">
                  Registry Lookup Statuses: <code className="mono">{JSON.stringify(summary.registry_status_counts || {})}</code>
                </li>
                <li className="reason-item">
                  Risk Findings (Agent 3): <code className="mono">{JSON.stringify(summary.finding_counts || {})}</code>
                </li>
                <li className="reason-item">
                  Recommendations (Agent 4): <code className="mono">{JSON.stringify(summary.action_counts || {})}</code>
                </li>
                <li className="reason-item">
                  Final Verdicts (Agent 5): <code className="mono">{JSON.stringify(summary.verdict_counts || {})}</code>
                </li>
              </ul>
            </div>

            <div className="subcard">
              <h3>Stage Notices &amp; Integrity ({allFailures.length})</h3>
              {allFailures.length === 0 ? (
                <p className="hint">All five pipeline stages completed with zero stage failures.</p>
              ) : (
                <ul className="reason-list">
                  {allFailures.map((f, i) => (
                    <li key={`${f.code}-${i}`} className="reason-item">
                      <div className="reason-meta">
                        <span>[{f.stage}]</span>
                        <span className="mono">{f.code}</span>
                      </div>
                      <div>{f.detail}</div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </section>

      <ScanDetails scan={scan} health={health} />

      {report && (
        <section className="panel" style={{ marginTop: '1.1rem' }}>
          <h3 style={{ margin: '0 0 0.75rem', fontSize: '0.98rem' }}>Dependency Analysis &amp; Verification Outcomes</h3>
          {rows.length === 0 ? (
            <p className="hint">No dependencies were extracted in this scan.</p>
          ) : (
            <>
              <div className="table-wrap" style={{ marginBottom: '1.1rem' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Version</th>
                      <th>Registry</th>
                      <th>Risk Findings</th>
                      <th>Recommendation</th>
                      <th>Agent 5 Verdict</th>
                      <th>Final Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => {
                      const findings = (r.risk?.findings || []).map((f) => f.finding).join(', ') || 'none';
                      const target = r.rec?.target
                        ? ` → ${r.rec.target.package.name_normalized}${r.rec.target.version ? `@${r.rec.target.version}` : ''}`
                        : '';
                      const vb = r.ver ? verdictBadge(r.ver.verdict) : null;
                      return (
                        <tr key={r.dependency_id}>
                          <td className="mono">
                            <strong>{r.name}</strong> ({r.ecosystem})
                          </td>
                          <td className="mono">{r.version}</td>
                          <td className="mono">{r.reg?.status || '—'}</td>
                          <td className="mono">{findings}</td>
                          <td className="mono">
                            {r.rec?.action || '—'}
                            {target}
                          </td>
                          <td>{vb ? vb.label : '—'}</td>
                          <td>{r.statusInfo.label}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <h3 style={{ margin: '0 0 0.75rem', fontSize: '0.98rem' }}>
                Per-Package Reasons, Evidence &amp; Agent 5 Verification Checks
              </h3>
              {rows.map((r) => {
                const vb = r.ver ? verdictBadge(r.ver.verdict) : null;
                return (
                  <article key={r.dependency_id} className="subcard print-pkg-card" style={{ marginBottom: '0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.4rem' }}>
                      <strong className="mono">
                        {r.name} ({r.ecosystem}, {r.version})
                      </strong>
                      <span className={`badge badge-${r.statusInfo.tone}`}>
                        {r.statusInfo.label}{vb ? ` · ${vb.label}` : ''}
                      </span>
                    </div>
                    <div className="hint" style={{ marginBottom: '0.35rem' }}>
                      Source: <code className="mono">{r.dep?.source_path}</code> · Evidence IDs:{' '}
                      <strong>{r.reg?.evidence_ids?.length || 0}</strong>
                    </div>
                    {r.risk?.reasons?.length > 0 && (
                      <div style={{ marginBottom: '0.35rem', fontSize: '0.84rem' }}>
                        <strong>Risk Analysis (Agent 3):</strong>{' '}
                        {r.risk.reasons.map((x) => `${x.rule_id}: ${x.explanation}`).join(' | ')}
                      </div>
                    )}
                    {r.rec && (
                      <div style={{ marginBottom: '0.35rem', fontSize: '0.84rem' }}>
                        <strong>Recommendation (Agent 4 — {r.rec.backend}):</strong>{' '}
                        <code className="mono">{r.rec.action}</code>
                        {r.rec.target
                          ? ` → ${r.rec.target.package.name_normalized}${r.rec.target.version ? `@${r.rec.target.version}` : ''}`
                          : ''}
                        {r.rec.rationale ? ` — ${r.rec.rationale}` : ''}
                      </div>
                    )}
                    {r.ver?.checks?.length > 0 && (
                      <div style={{ fontSize: '0.82rem' }}>
                        <strong>Agent 5 Checks:</strong>{' '}
                        <span className="mono">
                          {r.ver.checks.map((c) => `${c.check}=${c.result}`).join(', ')}
                        </span>
                      </div>
                    )}
                  </article>
                );
              })}
            </>
          )}
        </section>
      )}
    </div>
  );
}

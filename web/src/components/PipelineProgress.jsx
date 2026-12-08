import { AlertTriangle, CheckCircle2, Circle, Loader2, XCircle } from 'lucide-react';

const STAGE_LABELS = [
  {
    key: 'extract',
    label: 'Agent 1 — Dependency Extraction',
    desc: 'Parses manifests, AST imports, and $-prefixed commands without installing code.',
  },
  {
    key: 'registry',
    label: 'Agent 2 — Evidence Collection',
    desc: 'Queries PyPI/npm metadata and local threat evidence datasets.',
  },
  {
    key: 'risk',
    label: 'Agent 3 — Risk Assessment',
    desc: 'Evaluates typosquatting, malware, compromised versions, and nonexistent names.',
  },
  {
    key: 'recommend',
    label: 'Agent 4 — Recommendation & Remediation',
    desc: 'Generates remediation actions via R0 rules or local Ollama qwen2.5:7b.',
  },
  {
    key: 'verify',
    label: 'Agent 5 — Verification',
    desc: 'Mandatory 10-check deterministic gate verifying package and evidence claims.',
  },
  {
    key: 'report',
    label: 'Final Report Assembly',
    desc: 'Compiles validated multi-agent report and persists scan history.',
  },
];

function StageIcon({ state }) {
  if (state === 'done') return <CheckCircle2 size={16} color="var(--status-ok)" aria-hidden="true" />;
  if (state === 'running') return <Loader2 size={16} className="spin" color="var(--accent)" aria-hidden="true" />;
  if (state === 'failed') return <XCircle size={16} color="var(--status-danger)" aria-hidden="true" />;
  return <Circle size={16} color="var(--text-muted)" aria-hidden="true" />;
}

export default function PipelineProgress({ scan }) {
  if (!scan) return null;
  const stages = scan.stages || {};

  return (
    <section className="panel" aria-labelledby="progress-title">
      <div className="panel-header">
        <div>
          <h2 id="progress-title" className="panel-title">
            Pipeline Execution Progress — <span className="mono">{scan.project_name}</span>
          </h2>
          <p className="hint" style={{ margin: '0.2rem 0 0' }}>
            Scan ID: <code className="mono">{scan.scan_id}</code> · Started:{' '}
            {scan.created_at ? new Date(scan.created_at).toLocaleString() : '—'}
            {scan.metrics?.packages_analyzed !== undefined
              ? ` · Dependencies discovered: ${scan.metrics.packages_analyzed}`
              : ''}
          </p>
        </div>
        <span
          className={`badge ${
            scan.status === 'done'
              ? 'badge-verified'
              : scan.status === 'failed'
              ? 'badge-rejected'
              : 'badge-review'
          }`}
        >
          {scan.status.toUpperCase()}
        </span>
      </div>

      <div className="stage-track" aria-live="polite">
        {STAGE_LABELS.map(({ key, label, desc }) => {
          const state = stages[key] || 'pending';
          return (
            <div key={key} className={`stage-step ${state}`}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.4rem' }}>
                <span className="stage-step-name">{label}</span>
                <StageIcon state={state} />
              </div>
              <span className="stage-step-desc">{desc}</span>
              <span className="stage-step-state">Status: {state}</span>
            </div>
          );
        })}
      </div>

      {scan.status === 'failed' && (
        <div className="alert alert-error" role="alert">
          <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <div>
            <strong>Scan failed:</strong>{' '}
            {scan.error_message || 'Pipeline stopped with a stage failure. Inspect notices below.'}
          </div>
        </div>
      )}

      {Array.isArray(scan.failures) && scan.failures.length > 0 && (
        <div className="alert alert-warn" role="status" style={{ marginBottom: 0 }}>
          <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <div>
            <strong>Recorded Pipeline Notices ({scan.failures.length}):</strong>
            <ul style={{ margin: '0.35rem 0 0', paddingLeft: '1.1rem' }}>
              {scan.failures.slice(0, 6).map((f, idx) => (
                <li key={`${f.code}-${idx}`}>
                  <code className="mono">{f.code}</code>: {f.detail}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </section>
  );
}

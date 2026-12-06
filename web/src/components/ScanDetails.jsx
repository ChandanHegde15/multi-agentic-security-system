import { SlidersHorizontal } from 'lucide-react';

function formatTimestamp(iso) {
  if (!iso) return null;
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

function formatCutoff(raw) {
  if (!raw) return null;
  const match = String(raw).match(/^(\d{4}-\d{2}-\d{2})/);
  return match ? match[1] : String(raw);
}

export default function ScanDetails({ scan, health }) {
  if (!scan) return null;

  const isLlm = scan.variant === 'LLM-U' || scan.variant === 'LLM-G';
  const localModel = isLlm ? health?.llm?.local_model || null : null;
  const cutoff = formatCutoff(scan.evidence_cutoff);

  const reportStore = scan.report?.registry?.evidence_store;
  const healthStore = health?.evidence_store;
  const evidenceSource = healthStore?.source || null;
  const evidenceCount =
    typeof reportStore?.records_indexed === 'number'
      ? reportStore.records_indexed
      : typeof healthStore?.records_indexed === 'number'
      ? healthStore.records_indexed
      : null;

  const startedAt = formatTimestamp(scan.created_at);
  const finishedAt = formatTimestamp(scan.finished_at);

  const items = [];
  if (scan.variant) {
    items.push({ label: 'Recommender Mode', value: scan.variant, mono: true });
  }
  if (localModel) {
    items.push({ label: 'Local Model (Ollama)', value: localModel, mono: true });
  }
  if (scan.registry_mode) {
    items.push({ label: 'Registry Mode', value: scan.registry_mode, mono: true });
  }
  if (cutoff) {
    items.push({ label: 'Evidence Cut-off Date', value: cutoff, mono: true });
  }
  if (evidenceSource || evidenceCount !== null) {
    const parts = [];
    if (evidenceSource) parts.push(evidenceSource);
    if (evidenceCount !== null) parts.push(`${evidenceCount.toLocaleString()} records`);
    items.push({ label: 'Evidence Store', value: parts.join(' · '), mono: false });
  }
  if (startedAt || finishedAt) {
    items.push({
      label: 'Scan Time',
      value: finishedAt ? `${startedAt || '—'} → ${finishedAt}` : `Started ${startedAt} (in progress)`,
      mono: false,
    });
  }

  if (items.length === 0) return null;

  return (
    <section className="panel scan-config-panel" aria-labelledby="scan-config-title">
      <div className="panel-header" style={{ marginBottom: '0.7rem' }}>
        <h2 id="scan-config-title" className="panel-title">
          <SlidersHorizontal size={17} aria-hidden="true" />
          Scan Configuration &amp; Details
        </h2>
        <span className="hint mono">Scan ID: {scan.scan_id}</span>
      </div>

      <dl className="scan-config-grid">
        {items.map((item) => (
          <div key={item.label} className="scan-config-item">
            <dt className="scan-config-label">{item.label}</dt>
            <dd className={`scan-config-value${item.mono ? ' mono' : ''}`}>{item.value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

import { useEffect, useState } from 'react';
import { ArrowLeft, ArrowRight, RefreshCw } from 'lucide-react';
import { fetchScanDetail } from '../api';
import PipelineProgress from '../components/PipelineProgress';
import ScanDetails from '../components/ScanDetails';

export default function LiveAnalysisPage({ scanId, health, onNavigate }) {
  const [scan, setScan] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    let timer = null;

    async function load() {
      try {
        const detail = await fetchScanDetail(scanId);
        if (cancelled) return;
        setScan(detail);
        setError('');
        if (detail.status === 'done') {
          onNavigate(`/scans/${scanId}`, { replace: true });
          return;
        }
        if (detail.status === 'running' || detail.status === 'queued') {
          timer = setTimeout(load, 450);
        }
      } catch (err) {
        if (!cancelled) setError(err.message || 'Could not load scan status.');
      }
    }

    load();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [scanId, onNavigate]);

  if (error) {
    return (
      <section className="panel">
        <div className="alert alert-error" role="alert">{error}</div>
        <div className="panel-actions">
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/scans')}>
            <ArrowLeft size={15} aria-hidden="true" />
            Recent Scans
          </button>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/analyze')}>
            New Analysis
          </button>
        </div>
      </section>
    );
  }

  if (!scan) {
    return (
      <section className="panel">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <RefreshCw size={16} className="spin" aria-hidden="true" />
          <span>Loading live five-agent execution status...</span>
        </div>
      </section>
    );
  }

  return (
    <div>
      <PipelineProgress scan={scan} />
      <ScanDetails scan={scan} health={health} />
      <div className="panel-actions" style={{ marginTop: '1rem' }}>
        <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/scans')}>
          <ArrowLeft size={15} aria-hidden="true" />
          Recent Scans
        </button>
        {scan.status === 'done' && (
          <button type="button" className="btn btn-primary" onClick={() => onNavigate(`/scans/${scanId}`)}>
            View Full Results
            <ArrowRight size={15} aria-hidden="true" />
          </button>
        )}
        {scan.status === 'failed' && (
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/analyze')}>
            Start Another Analysis
          </button>
        )}
      </div>
    </div>
  );
}

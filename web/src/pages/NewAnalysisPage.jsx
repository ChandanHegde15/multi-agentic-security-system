import { useState } from 'react';
import { submitScan } from '../api';
import ScanInputPanel from '../components/ScanInputPanel';

export default function NewAnalysisPage({ health, onNavigate }) {
  const [submitting, setSubmitting] = useState(false);

  async function handleStartScan(payload) {
    setSubmitting(true);
    try {
      const created = await submitScan(payload);
      if (created.status === 'done') {
        onNavigate(`/scans/${created.scan_id}`);
      } else {
        onNavigate(`/scans/${created.scan_id}/live`);
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div style={{ maxWidth: 880 }}>
      <ScanInputPanel health={health} onSubmit={handleStartScan} submitting={submitting} />
    </div>
  );
}

import { useMemo, useState } from 'react';
import { ArrowUpDown, ChevronLeft, ChevronRight, Info } from 'lucide-react';
import { findingTone } from '../reportUtils';

const STATUS_RANK = { rejected: 0, suspicious: 1, not_found: 2, needs_review: 3, verified: 4 };

export default function PackageResultsTable({ rows, selectedId, onSelect, inputKind }) {
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sortBy, setSortBy] = useState('default');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = rows.filter((row) => {
      if (statusFilter !== 'all' && row.statusInfo.key !== statusFilter) return false;
      if (!q) return true;
      return (
        row.name.toLowerCase().includes(q) ||
        row.ecosystem.toLowerCase().includes(q) ||
        (row.reg?.status || '').toLowerCase().includes(q) ||
        (row.rec?.action || '').toLowerCase().includes(q)
      );
    });

    if (sortBy === 'name') {
      return [...list].sort((a, b) => a.name.localeCompare(b.name));
    }
    if (sortBy === 'severity') {
      return [...list].sort(
        (a, b) => (STATUS_RANK[a.statusInfo.key] ?? 9) - (STATUS_RANK[b.statusInfo.key] ?? 9)
      );
    }
    if (sortBy === 'evidence') {
      return [...list].sort(
        (a, b) => (b.reg?.evidence_ids?.length || 0) - (a.reg?.evidence_ids?.length || 0)
      );
    }
    return list;
  }, [rows, query, statusFilter, sortBy]);

  const effectiveSize = pageSize === 'all' ? Math.max(1, filtered.length) : pageSize;
  const totalPages = Math.max(1, Math.ceil(filtered.length / effectiveSize));
  const currentPage = Math.min(page, totalPages);
  const visibleRows = filtered.slice((currentPage - 1) * effectiveSize, currentPage * effectiveSize);

  if (rows.length === 0) {
    return (
      <div className="empty-state" role="status">
        <p style={{ margin: 0, color: 'var(--text-primary)', fontWeight: 500 }}>
          No dependencies were extracted from the submitted input.
        </p>
        {inputKind === 'text' && (
          <div className="alert alert-info" style={{ marginTop: '0.85rem', textAlign: 'left', marginBottom: 0 }}>
            <Info size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <div>
              Each pasted command must start with <code className="mono">$ </code> so plain prose is not mistaken
              for package names, for example <code className="mono">$ pip install requests</code>.
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div>
      <div className="toolbar">
        <search>
          <input
            type="search"
            aria-label="Filter packages by name, ecosystem, or action"
            placeholder="Filter packages (name, ecosystem, action)..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(1);
            }}
          />
        </search>

        <div className="panel-actions">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <label htmlFor="status-filter" style={{ margin: 0 }}>Status:</label>
            <select
              id="status-filter"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
              style={{ width: 'auto' }}
            >
              <option value="all">All ({rows.length})</option>
              <option value="verified">Verified</option>
              <option value="suspicious">Suspicious</option>
              <option value="not_found">Not Found</option>
              <option value="needs_review">Needs Review</option>
              <option value="rejected">Rejected</option>
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <ArrowUpDown size={14} aria-hidden="true" />
            <label htmlFor="sort-select" style={{ margin: 0 }}>Sort:</label>
            <select
              id="sort-select"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              style={{ width: 'auto' }}
            >
              <option value="default">Manifest Order</option>
              <option value="severity">Risk Severity</option>
              <option value="name">Package Name</option>
              <option value="evidence">Evidence Count</option>
            </select>
          </div>
        </div>
      </div>

      <div className="alert alert-info" style={{ marginBottom: '0.8rem' }}>
        <Info size={15} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
        <span>
          Click any package row to inspect full evidence, Agent 4 remediation details, and all 10 Agent 5 deterministic
          checks. Packages marked <strong>Not Found</strong> are absent from registry lookup and are not labeled
          confirmed malicious without malware evidence.
        </span>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Package</th>
              <th>Version</th>
              <th>Registry</th>
              <th>Risk Findings</th>
              <th>Evidence</th>
              <th>Recommendation</th>
              <th>Final Status</th>
            </tr>
          </thead>
          <tbody>
            {visibleRows.map((row) => {
              const findings = row.risk?.findings || [];
              const targetLabel = row.rec?.target
                ? `${row.rec.target.package.name_normalized}${row.rec.target.version ? `@${row.rec.target.version}` : ''}`
                : null;
              const isSelected = row.dependency_id === selectedId;
              return (
                <tr
                  key={row.dependency_id}
                  className={isSelected ? 'selected' : ''}
                  onClick={() => onSelect(row.dependency_id)}
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelect(row.dependency_id);
                    }
                  }}
                >
                  <td>
                    <div style={{ fontWeight: 600 }} className="mono">{row.name}</div>
                    <span className="badge badge-neutral" style={{ marginTop: 4 }}>{row.ecosystem}</span>
                  </td>
                  <td className="mono">{row.version}</td>
                  <td>
                    <span className="mono">{row.reg?.status || '—'}</span>
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem' }}>
                      {findings.map((f, idx) => (
                        <span key={`${f.finding}-${idx}`} className={`badge badge-${findingTone(f.finding)}`}>
                          {f.finding}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="mono">
                    {row.reg?.evidence_ids?.length || 0} record(s)
                  </td>
                  <td>
                    <span className="mono" style={{ fontWeight: 600 }}>{row.rec?.action || '—'}</span>
                    {targetLabel && (
                      <div className="hint mono">→ {targetLabel}</div>
                    )}
                  </td>
                  <td>
                    <span className={`badge badge-${row.statusInfo.tone}`}>
                      {row.statusInfo.label}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {filtered.length > 25 && (
        <div className="toolbar" style={{ marginTop: '0.8rem', marginBottom: 0 }}>
          <span className="hint">
            Showing {(currentPage - 1) * effectiveSize + 1}–{Math.min(currentPage * effectiveSize, filtered.length)} of{' '}
            {filtered.length} dependencies
          </span>
          <div className="panel-actions">
            <select
              aria-label="Rows per page"
              value={String(pageSize)}
              onChange={(e) => {
                const v = e.target.value;
                setPageSize(v === 'all' ? 'all' : Number(v));
                setPage(1);
              }}
              style={{ width: 'auto' }}
            >
              <option value="25">25 / page</option>
              <option value="50">50 / page</option>
              <option value="all">Show All</option>
            </select>
            {pageSize !== 'all' && totalPages > 1 && (
              <>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={currentPage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft size={14} aria-hidden="true" />
                  Prev
                </button>
                <span className="hint mono">
                  {currentPage} / {totalPages}
                </span>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={currentPage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  Next
                  <ChevronRight size={14} aria-hidden="true" />
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

import { useState } from 'react';

const PALETTE = [
  'var(--chart-1)',
  'var(--chart-2)',
  'var(--chart-3)',
  'var(--chart-4)',
  'var(--chart-5)',
  'var(--text-muted)',
];

export function InteractiveDonutChart({ title, subtitle, segments, emptyText = 'No scan data recorded yet.' }) {
  const [hovered, setHovered] = useState(null);
  const items = (segments || []).filter((s) => s.value > 0);
  const total = items.reduce((acc, s) => acc + s.value, 0);

  if (total === 0) {
    return (
      <div className="chart-card">
        <div className="chart-header">
          <h3 className="chart-title">{title}</h3>
          {subtitle && <span className="hint">{subtitle}</span>}
        </div>
        <div className="empty-state" style={{ padding: '1.5rem 0.5rem' }}>{emptyText}</div>
      </div>
    );
  }

  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const slices = items.reduce((acc, seg, idx) => {
    const start = acc.length > 0 ? acc[acc.length - 1].end : 0;
    const frac = seg.value / total;
    acc.push({ seg, idx, frac, start, end: start + frac });
    return acc;
  }, []);

  const activeItem = hovered !== null ? items[hovered] : null;

  return (
    <div className="chart-card">
      <div className="chart-header">
        <h3 className="chart-title">{title}</h3>
        {activeItem ? (
          <span className="chart-tooltip" role="status">
            <strong>{activeItem.label}:</strong> {activeItem.value} ({Math.round((activeItem.value / total) * 100)}%)
          </span>
        ) : (
          subtitle && <span className="hint">{subtitle}</span>
        )}
      </div>

      <div className="donut-wrap">
        <svg
          width="148"
          height="148"
          viewBox="0 0 148 148"
          role="img"
          aria-label={`${title}: ${items.map((i) => `${i.label} ${i.value}`).join(', ')}`}
          style={{ flexShrink: 0 }}
        >
          <circle
            cx="74"
            cy="74"
            r={radius}
            fill="none"
            stroke="var(--chart-grid)"
            strokeWidth="18"
          />
          {slices.map(({ seg, idx, frac, start }) => {
            const dash = frac * circumference;
            const gap = circumference - dash;
            const offset = -start * circumference;
            const color = seg.color || PALETTE[idx % PALETTE.length];
            const isActive = hovered === idx;
            return (
              <circle
                key={seg.label}
                cx="74"
                cy="74"
                r={radius}
                fill="none"
                stroke={color}
                strokeWidth={isActive ? 22 : 18}
                strokeDasharray={`${dash} ${gap}`}
                strokeDashoffset={offset}
                transform="rotate(-90 74 74)"
                style={{ cursor: 'pointer', transition: 'stroke-width 0.15s ease' }}
                tabIndex={0}
                onMouseEnter={() => setHovered(idx)}
                onMouseLeave={() => setHovered(null)}
                onFocus={() => setHovered(idx)}
                onBlur={() => setHovered(null)}
              />
            );
          })}
          <text
            x="74"
            y="70"
            textAnchor="middle"
            fill="var(--text-primary)"
            fontSize="20"
            fontWeight="700"
          >
            {activeItem ? activeItem.value : total}
          </text>
          <text
            x="74"
            y="88"
            textAnchor="middle"
            fill="var(--text-secondary)"
            fontSize="11"
          >
            {activeItem ? activeItem.label.slice(0, 14) : 'Total'}
          </text>
        </svg>

        <ul className="chart-legend">
          {items.map((seg, idx) => {
            const color = seg.color || PALETTE[idx % PALETTE.length];
            const pct = Math.round((seg.value / total) * 100);
            return (
              <li
                key={seg.label}
                className={`chart-legend-item ${hovered === idx ? 'active' : ''}`}
                onMouseEnter={() => setHovered(idx)}
                onMouseLeave={() => setHovered(null)}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem', minWidth: 0 }}>
                  <span className="legend-dot" style={{ background: color }} />
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{seg.label}</span>
                </span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {seg.value} <span className="hint">({pct}%)</span>
                </span>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

export function InteractiveHorizontalBars({ title, subtitle, items, emptyText = 'No metrics available yet.' }) {
  const [hovered, setHovered] = useState(null);
  const rows = (items || []).filter((x) => x.value > 0);
  const maxVal = rows.reduce((m, x) => Math.max(m, x.value), 0);

  if (rows.length === 0 || maxVal === 0) {
    return (
      <div className="chart-card">
        <div className="chart-header">
          <h3 className="chart-title">{title}</h3>
          {subtitle && <span className="hint">{subtitle}</span>}
        </div>
        <div className="empty-state" style={{ padding: '1.5rem 0.5rem' }}>{emptyText}</div>
      </div>
    );
  }

  const active = hovered !== null ? rows[hovered] : null;

  return (
    <div className="chart-card">
      <div className="chart-header">
        <h3 className="chart-title">{title}</h3>
        {active ? (
          <span className="chart-tooltip" role="status">
            <strong>{active.label}:</strong> {active.value}
          </span>
        ) : (
          subtitle && <span className="hint">{subtitle}</span>
        )}
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
        {rows.map((item, idx) => {
          const widthPct = Math.max(4, Math.round((item.value / maxVal) * 100));
          const color = item.color || PALETTE[idx % PALETTE.length];
          return (
            <div
              key={item.label}
              tabIndex={0}
              onMouseEnter={() => setHovered(idx)}
              onMouseLeave={() => setHovered(null)}
              onFocus={() => setHovered(idx)}
              onBlur={() => setHovered(null)}
              style={{ cursor: 'pointer' }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', marginBottom: '0.22rem', gap: '0.5rem' }}>
                <span className="mono" style={{ color: 'var(--text-primary)' }}>{item.label}</span>
                <span className="mono" style={{ fontWeight: 600 }}>{item.value}</span>
              </div>
              <div style={{ height: 9, borderRadius: 999, background: 'var(--chart-grid)', overflow: 'hidden' }}>
                <div
                  style={{
                    width: `${widthPct}%`,
                    height: '100%',
                    borderRadius: 999,
                    background: color,
                    opacity: hovered === null || hovered === idx ? 1 : 0.6,
                    transition: 'opacity 0.15s ease, width 0.2s ease',
                  }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function InteractiveActivityBarChart({ title, subtitle, series, emptyText = 'Run your first scan to see scan activity over time.' }) {
  const [hovered, setHovered] = useState(null);
  const data = series || [];

  if (data.length === 0) {
    return (
      <div className="chart-card">
        <div className="chart-header">
          <h3 className="chart-title">{title}</h3>
          {subtitle && <span className="hint">{subtitle}</span>}
        </div>
        <div className="empty-state" style={{ padding: '1.5rem 0.5rem' }}>{emptyText}</div>
      </div>
    );
  }

  const maxPackages = Math.max(1, ...data.map((d) => d.packages || d.scans || 0));
  const chartW = Math.max(320, data.length * 46);
  const chartH = 155;
  const active = hovered !== null ? data[hovered] : null;

  return (
    <div className="chart-card">
      <div className="chart-header">
        <h3 className="chart-title">{title}</h3>
        {active ? (
          <span className="chart-tooltip" role="status">
            <strong>{active.date}:</strong> {active.scans} scan(s), {active.packages} pkg(s),{' '}
            {active.suspicious} suspicious, {active.rejected} rejected
          </span>
        ) : (
          subtitle && <span className="hint">{subtitle}</span>
        )}
      </div>

      <div style={{ width: '100%', overflowX: 'auto' }}>
        <svg
          viewBox={`0 0 ${chartW} ${chartH}`}
          style={{ width: '100%', minWidth: Math.min(chartW, 320), height: 'auto', maxHeight: 190 }}
          role="img"
          aria-label={title}
        >
          {[0.25, 0.5, 0.75, 1].map((frac) => {
            const y = 118 - frac * 98;
            return (
              <line
                key={frac}
                x1="8"
                x2={chartW - 8}
                y1={y}
                y2={y}
                stroke="var(--chart-grid)"
                strokeWidth="1"
              />
            );
          })}
          {data.map((pt, idx) => {
            const val = pt.packages || pt.scans || 0;
            const barH = Math.max(6, Math.round((val / maxPackages) * 98));
            const slot = (chartW - 16) / data.length;
            const barW = Math.min(28, Math.max(12, slot * 0.56));
            const x = 8 + idx * slot + (slot - barW) / 2;
            const y = 118 - barH;
            const suspH = pt.packages > 0 ? Math.min(barH, Math.round(((pt.suspicious || 0) / pt.packages) * barH)) : 0;

            return (
              <g
                key={pt.date}
                tabIndex={0}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHovered(idx)}
                onMouseLeave={() => setHovered(null)}
                onFocus={() => setHovered(idx)}
                onBlur={() => setHovered(null)}
              >
                <rect
                  x={x}
                  y={y}
                  width={barW}
                  height={barH}
                  rx="4"
                  fill="var(--chart-4)"
                  opacity={hovered === null || hovered === idx ? 0.92 : 0.5}
                />
                {suspH > 0 && (
                  <rect
                    x={x}
                    y={118 - suspH}
                    width={barW}
                    height={suspH}
                    rx="3"
                    fill="var(--chart-2)"
                  />
                )}
                <text
                  x={x + barW / 2}
                  y="138"
                  textAnchor="middle"
                  fill="var(--text-muted)"
                  fontSize="10"
                >
                  {pt.date.slice(5)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

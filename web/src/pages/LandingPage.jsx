import { ArrowRight, CheckCircle2, Cpu, Database, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import PublicHeader from '../components/layout/PublicHeader';

const AGENTS = [
  { num: 'Agent 1', title: 'Dependency Extraction', desc: 'Parses manifests, code imports, and $-prefixed install commands without executing code.' },
  { num: 'Agent 2', title: 'Evidence Collection', desc: 'Queries local verified threat datasets and registry metadata across PyPI and npm.' },
  { num: 'Agent 3', title: 'Risk Assessment', desc: 'Evaluates typosquatting, malware advisories, compromised releases, and nonexistent packages.' },
  { num: 'Agent 4', title: 'Recommendation & Remediation', desc: 'Generates structured fixes via deterministic rules (R0) or local Ollama qwen2.5:7b.' },
  { num: 'Agent 5', title: 'Verification', desc: 'Mandatory deterministic 10-check gate validating existence, versions, and cited evidence.' },
];

export default function LandingPage({ health, user, onNavigate }) {
  return (
    <div className="public-shell">
      <PublicHeader user={user} onNavigate={onNavigate} />

      <main className="landing-hero">
        <div style={{ maxWidth: 760 }}>
          <span className="badge badge-review" style={{ marginBottom: '0.85rem' }}>
            <ShieldCheck size={13} aria-hidden="true" />
            Multi-Agent Supply-Chain Defense
          </span>
          <h1 style={{ fontSize: 'clamp(1.75rem, 3.2vw, 2.55rem)', lineHeight: 1.18, margin: '0 0 0.9rem' }}>
            Agentic Defense Against AI-Hallucinated Package Poisoning
          </h1>
          <p style={{ fontSize: '1.02rem', color: 'var(--text-secondary)', margin: '0 0 1.45rem', maxWidth: 660 }}>
            Verify software dependencies across five deterministic and local-AI agents before installation.
            Every remediation recommendation passes through mandatory deterministic verification with full
            evidence provenance.
          </p>

          <div className="panel-actions" style={{ marginBottom: '1.6rem' }}>
            {user ? (
              <button type="button" className="btn btn-primary" onClick={() => onNavigate('/dashboard')}>
                Go to Security Dashboard
                <ArrowRight size={16} aria-hidden="true" />
              </button>
            ) : (
              <>
                <button type="button" className="btn btn-primary" onClick={() => onNavigate('/signup')}>
                  Get Started
                  <ArrowRight size={16} aria-hidden="true" />
                </button>
                <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/login')}>
                  Sign In to Workspace
                </button>
              </>
            )}
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.55rem', marginBottom: '2.25rem' }}>
            <span className={`pill ${health ? 'ok' : 'warn'}`}>
              <Database size={13} aria-hidden="true" />
              {health
                ? `Evidence Store (${health.evidence_store?.source}): ${health.evidence_store?.records_indexed?.toLocaleString() ?? 0} records`
                : 'Backend connecting...'}
            </span>
            <span className={`pill ${health?.llm?.local_model_ready ? 'ok' : ''}`}>
              <Cpu size={13} aria-hidden="true" />
              {health?.llm?.local_model_ready
                ? `Local Ollama Ready (${health.llm.local_model})`
                : 'Deterministic Rules (R0) + Local Ollama'}
            </span>
            <span className="pill">
              <Lock size={13} aria-hidden="true" />
              Zero Package Execution · Mandatory Agent 5 Gate
            </span>
          </div>
        </div>

        <section aria-label="Five-agent pipeline architecture">
          <h2 style={{ fontSize: '1.05rem', margin: '0 0 0.9rem', color: 'var(--text-primary)' }}>
            Five-Agent Verification Pipeline
          </h2>
          <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(min(200px, 100%), 1fr))' }}>
            {AGENTS.map((a) => (
              <article key={a.num} className="panel" style={{ padding: '1rem' }}>
                <div className="badge badge-neutral" style={{ marginBottom: '0.45rem' }}>{a.num}</div>
                <h3 style={{ margin: '0 0 0.35rem', fontSize: '0.92rem' }}>{a.title}</h3>
                <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-secondary)' }}>{a.desc}</p>
              </article>
            ))}
          </div>
        </section>

        <section className="grid-2" style={{ marginTop: '1.4rem' }}>
          <div className="panel">
            <h2 className="panel-title" style={{ marginBottom: '0.55rem' }}>
              <ShieldAlert size={17} aria-hidden="true" />
              Why Mandatory Verification Matters
            </h2>
            <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--text-secondary)' }}>
              Language models can invent nonexistent packages or propose unsafe replacements. Agent 5 independently
              re-checks every recommendation against registry metadata, semantic version ranges, and verified threat
              records before marking an action <code className="mono">accept</code>, <code className="mono">reject</code>, or <code className="mono">abstain</code>.
            </p>
          </div>
          <div className="panel">
            <h2 className="panel-title" style={{ marginBottom: '0.55rem' }}>
              <CheckCircle2 size={17} aria-hidden="true" />
              Self-Contained &amp; Auditable
            </h2>
            <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--text-secondary)' }}>
              Scan manifests, public GitHub repositories, or pasted install commands locally. Every user gets isolated
              persistent scan history, interactive analytics, printable executive reports, and JSON/HTML exports.
            </p>
          </div>
        </section>
      </main>
    </div>
  );
}

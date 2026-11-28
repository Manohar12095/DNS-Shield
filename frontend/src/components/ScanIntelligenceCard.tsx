import { useState } from 'react'
import {
  ShieldAlert, ShieldCheck, Globe, Server, Lock, ExternalLink,
  ChevronDown, ChevronUp, Cpu, AlertTriangle
} from 'lucide-react'

function getVerdictColor(verdict: string) {
  if (verdict === 'High') return 'var(--color-danger)'
  if (verdict === 'Medium') return 'var(--color-warning)'
  return 'var(--color-success)'
}

export default function ScanIntelligenceCard({ data, compact = false }: { data: any; compact?: boolean }) {
  const [expanded, setExpanded] = useState(!compact)

  // Support new scan format (`data.scan`) and legacy 5-field format
  const scan = data?.scan
  const links = Array.isArray(data?.research_links) ? data.research_links : []

  if (!scan && !data?.summary && links.length === 0) return null

  // Legacy format fallback
  if (!scan && data?.summary) {
    const verdictColor = getVerdictColor(data.verdict)
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', marginBottom: '0.75rem' }}>
        <div style={{ padding: '0.75rem', background: 'var(--color-surface)', border: '1px solid var(--color-border)', borderRadius: '0.5rem' }}>
          <div style={{ fontSize: '0.7rem', textTransform: 'uppercase', color: 'var(--color-text-muted)', fontWeight: 600, marginBottom: '0.25rem' }}>
            Summary
          </div>
          <div style={{ fontSize: '0.85rem', color: 'var(--color-text)', lineHeight: 1.5 }}>{data.summary}</div>
        </div>
        <div style={{ padding: '0.75rem', background: `${verdictColor}15`, border: `1px solid ${verdictColor}44`, borderRadius: '0.5rem', display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <ShieldAlert size={18} color={verdictColor} />
          <div>
            <div style={{ fontWeight: 700, color: verdictColor, fontSize: '0.9rem' }}>{data.verdict} Risk</div>
            <div style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>{data.verdict_justification}</div>
          </div>
        </div>
      </div>
    )
  }

  const verdictColor = scan ? getVerdictColor(scan.verdict) : 'var(--color-primary)'

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', marginBottom: '0.75rem' }}>
      {scan && (
        <div style={{
          background: 'var(--color-surface)',
          border: `1px solid ${verdictColor}55`,
          borderRadius: '0.625rem',
          overflow: 'hidden',
        }}>
          {/* Top Verdict Header */}
          <div style={{
            padding: '0.75rem 0.9rem',
            background: `${verdictColor}14`,
            display: 'flex',
            alignItems: 'center',
            gap: '0.75rem',
            flexWrap: 'wrap',
          }}>
            {scan.verdict === 'Low'
              ? <ShieldCheck size={20} color={verdictColor} />
              : scan.verdict === 'Medium'
              ? <AlertTriangle size={20} color={verdictColor} />
              : <ShieldAlert size={20} color={verdictColor} />}
            <div style={{ flex: 1, minWidth: '160px' }}>
              <div style={{ fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--color-text-muted)', fontWeight: 600 }}>
                URL & DNS Scan · {scan.domain}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                <span style={{ fontWeight: 700, color: verdictColor, fontSize: '0.95rem' }}>
                  {scan.verdict} Risk ({scan.risk_score}/100)
                </span>
                <span style={{
                  fontSize: '0.7rem',
                  padding: '0.1rem 0.45rem',
                  borderRadius: '9999px',
                  background: 'var(--color-surface-2)',
                  border: '1px solid var(--color-border)',
                  color: 'var(--color-text-muted)',
                }}>
                  ML: {scan.is_tunneling ? 'Tunneling' : 'Clean'} ({scan.ml_confidence}%)
                </span>
              </div>
            </div>
            <button
              onClick={() => setExpanded(e => !e)}
              className="btn-secondary"
              style={{ padding: '0.25rem 0.6rem', fontSize: '0.72rem' }}
            >
              {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
              {expanded ? 'Hide Scan Card' : 'Inspect Scan Data'}
            </button>
          </div>

          {/* Risk Bar */}
          <div style={{ height: '3px', background: 'var(--color-border)' }}>
            <div style={{ height: '100%', width: `${Math.min(100, scan.risk_score)}%`, background: verdictColor, transition: 'width 0.4s ease' }} />
          </div>

          {/* Expanded Details */}
          {expanded && (
            <div style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: '0.7rem', fontSize: '0.78rem' }}>
              {/* Key Metrics Grid */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(115px, 1fr))', gap: '0.5rem' }}>
                <div style={{ padding: '0.5rem', background: 'var(--color-surface-2)', borderRadius: '0.4rem', border: '1px solid var(--color-border)' }}>
                  <div style={{ color: 'var(--color-text-muted)', fontSize: '0.68rem' }}>Entropy</div>
                  <div style={{ fontWeight: 700, color: 'var(--color-text)', fontFamily: 'monospace' }}>
                    {scan.raw_features?.entropy ?? 0} bits
                  </div>
                </div>
                <div style={{ padding: '0.5rem', background: 'var(--color-surface-2)', borderRadius: '0.4rem', border: '1px solid var(--color-border)' }}>
                  <div style={{ color: 'var(--color-text-muted)', fontSize: '0.68rem' }}>Length / Labels</div>
                  <div style={{ fontWeight: 700, color: 'var(--color-text)', fontFamily: 'monospace' }}>
                    {scan.raw_features?.query_length ?? 0}c / {scan.raw_features?.label_count ?? 0}
                  </div>
                </div>
                <div style={{ padding: '0.5rem', background: 'var(--color-surface-2)', borderRadius: '0.4rem', border: '1px solid var(--color-border)' }}>
                  <div style={{ color: 'var(--color-text-muted)', fontSize: '0.68rem' }}>Encoding Pattern</div>
                  <div style={{ fontWeight: 700, color: scan.raw_features?.contains_base64_pattern ? 'var(--color-danger)' : 'var(--color-success)' }}>
                    {scan.raw_features?.contains_base64_pattern ? 'Base64/Hex' : 'None'}
                  </div>
                </div>
                <div style={{ padding: '0.5rem', background: 'var(--color-surface-2)', borderRadius: '0.4rem', border: '1px solid var(--color-border)' }}>
                  <div style={{ color: 'var(--color-text-muted)', fontSize: '0.68rem' }}>Domain Age</div>
                  <div style={{ fontWeight: 700, color: 'var(--color-text)' }}>
                    {scan.whois?.age_days != null ? `${scan.whois.age_days} days` : 'Unknown'}
                  </div>
                </div>
              </div>

              {/* HTTP & DNS Quick Pills */}
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', alignItems: 'center' }}>
                {scan.http_info?.reachable ? (
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', padding: '0.2rem 0.5rem', borderRadius: '0.35rem', background: 'var(--color-surface-2)', border: '1px solid var(--color-border)', color: 'var(--color-text)' }}>
                    <Lock size={11} color={scan.http_info.uses_https ? 'var(--color-success)' : 'var(--color-warning)'} />
                    HTTP {scan.http_info.status_code} {scan.http_info.uses_https ? '(HTTPS)' : '(HTTP)'}
                  </span>
                ) : (
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', padding: '0.2rem 0.5rem', borderRadius: '0.35rem', background: 'var(--color-surface-2)', border: '1px solid var(--color-border)', color: 'var(--color-text-muted)' }}>
                    <Server size={11} /> HTTP Unreachable
                  </span>
                )}
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', padding: '0.2rem 0.5rem', borderRadius: '0.35rem', background: 'var(--color-surface-2)', border: '1px solid var(--color-border)', color: 'var(--color-text)' }}>
                  <Globe size={11} color="var(--color-accent)" />
                  {scan.dns_records?.length || 0} DNS records
                </span>
                {scan.whois?.registrar && (
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', padding: '0.2rem 0.5rem', borderRadius: '0.35rem', background: 'var(--color-surface-2)', border: '1px solid var(--color-border)', color: 'var(--color-text-muted)' }}>
                    Registrar: {scan.whois.registrar}
                  </span>
                )}
              </div>

              {/* Top SHAP Drivers */}
              {Array.isArray(scan.top_features) && scan.top_features.length > 0 && (
                <div>
                  <div style={{ fontSize: '0.68rem', textTransform: 'uppercase', color: 'var(--color-text-muted)', fontWeight: 600, marginBottom: '0.35rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                    <Cpu size={11} color="var(--color-primary)" /> Top SHAP Drivers
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                    {scan.top_features.slice(0, 4).map((f: any) => (
                      <span key={f.feature} style={{
                        padding: '0.2rem 0.45rem',
                        borderRadius: '0.3rem',
                        background: 'var(--color-surface-2)',
                        border: '1px solid var(--color-border)',
                        fontFamily: 'monospace',
                        fontSize: '0.72rem',
                        color: f.impact > 0 ? 'var(--color-danger)' : 'var(--color-success)',
                      }}>
                        {f.feature}: {f.impact > 0 ? '+' : ''}{Number(f.impact).toFixed(2)}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Web Research Citations */}
      {links.length > 0 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
          {links.slice(0, 4).map((l: any, idx: number) => (
            <a
              key={idx}
              href={l.url}
              target="_blank"
              rel="noopener noreferrer"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.3rem',
                padding: '0.22rem 0.55rem',
                borderRadius: '9999px',
                background: 'var(--color-surface)',
                border: '1px solid var(--color-border)',
                color: 'var(--color-text-muted)',
                fontSize: '0.7rem',
                textDecoration: 'none',
                maxWidth: '240px',
              }}
              title={l.snippet}
            >
              <ExternalLink size={10} color="var(--color-primary)" style={{ flexShrink: 0 }} />
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{l.title}</span>
            </a>
          ))}
        </div>
      )}
    </div>
  )
}


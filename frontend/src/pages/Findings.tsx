import React, { useState, useMemo, useCallback } from 'react'
import type { Finding, TrafficEntry } from '../types'
import { ConfidenceBadge } from '../components/Badge'
import { ChevronDown, ChevronRight, AlertTriangle } from 'lucide-react'
import { api } from '../hooks/useApi'

// ── XSS detail panel ────────────────────────────────────────────────────────

interface XssDets {
  param: string
  value: string
  context: string
  score: number
  csp: { present: boolean; report_only: boolean; issues: string[]; header: string; eval_url: string }
  waf: { detected: boolean; name: string }
  security_headers: { x_xss_protection: string; x_content_type_options: string; x_frame_options: string }
  cookie_flags: { httponly: boolean }
  attack_vectors: string[]
}

const CONTEXT_STYLE: Record<string, string> = {
  html_body:     'text-red-400 bg-red-900/30 border-red-800',
  js_context:    'text-orange-400 bg-orange-900/30 border-orange-800',
  attribute:     'text-yellow-400 bg-yellow-900/30 border-yellow-800',
  url_attribute: 'text-purple-400 bg-purple-900/30 border-purple-800',
  unknown:       'text-gray-400 bg-gray-900/30 border-gray-700',
}
const CONTEXT_LABEL: Record<string, string> = {
  html_body: 'HTML Body', js_context: 'JS Context',
  attribute: 'HTML Attribute', url_attribute: 'URL Attribute', unknown: 'Unknown',
}

function Row({ label, ok, detail, extra }: {
  label: string; ok: boolean; detail?: string; extra?: React.ReactNode
}) {
  return (
    <div className="flex items-center gap-2 px-3 py-1.5 text-xs border-b border-border/40 last:border-0">
      <span className={`shrink-0 font-bold w-3 ${ok ? 'text-green-400' : 'text-red-400'}`}>
        {ok ? '✓' : '✗'}
      </span>
      <span className="text-muted w-36 shrink-0">{label}</span>
      <span className="text-gray-300 font-mono text-[10px] truncate flex-1">{detail ?? (ok ? 'Present' : 'Not set')}</span>
      {extra}
    </div>
  )
}

function XssPanel({ details: d }: { details: XssDets }) {
  const scoreBg  = d.score >= 65 ? 'bg-red-500'    : d.score >= 40 ? 'bg-yellow-500'  : 'bg-green-500'
  const scoreTxt = d.score >= 65 ? 'text-red-400'  : d.score >= 40 ? 'text-yellow-400': 'text-green-400'
  const ctxStyle = CONTEXT_STYLE[d.context] ?? CONTEXT_STYLE.unknown
  const ctxLabel = CONTEXT_LABEL[d.context] ?? d.context

  // CSP is "strict" if present, not report-only, and has no real weaknesses
  const realIssues = d.csp.issues.filter(i => !i.includes('Report-Only'))
  const cspStrict  = d.csp.present && !d.csp.report_only && realIssues.length === 0
  const cspDetail  = !d.csp.present
    ? 'Not set'
    : d.csp.report_only && realIssues.length === 0
      ? 'Report-Only (no block)'
      : realIssues.length > 0
        ? realIssues[0]
        : 'Strict (no known bypass)'

  return (
    <div className="space-y-3">
      {/* Score + context + param row */}
      <div className="flex items-start gap-4 flex-wrap">
        <div>
          <p className="text-[10px] text-muted uppercase tracking-wide mb-1">Exploitability</p>
          <div className="flex items-center gap-2">
            <div className="w-28 h-2 bg-black/50 rounded-full overflow-hidden border border-border">
              <div className={`h-full rounded-full ${scoreBg}`} style={{ width: `${d.score}%` }} />
            </div>
            <span className={`text-xs font-bold ${scoreTxt}`}>{d.score}/100</span>
          </div>
        </div>
        <div>
          <p className="text-[10px] text-muted uppercase tracking-wide mb-1">Context</p>
          <span className={`text-xs px-2 py-0.5 rounded border font-mono ${ctxStyle}`}>{ctxLabel}</span>
        </div>
        <div>
          <p className="text-[10px] text-muted uppercase tracking-wide mb-1">Parameter</p>
          <span className="text-xs text-cyan-400 font-mono">{d.param}</span>
        </div>
      </div>

      {/* Compensating controls checklist */}
      <div>
        <p className="text-[10px] text-muted uppercase tracking-wide mb-1">Compensating Controls</p>
        <div className="bg-black/30 rounded border border-border divide-y divide-border/40">
          <Row
            label="CSP"
            ok={cspStrict}
            detail={cspDetail}
            extra={d.csp.eval_url
              ? <a href={d.csp.eval_url} target="_blank" rel="noreferrer"
                   className="shrink-0 text-[10px] text-accent hover:underline ml-1">evaluate →</a>
              : undefined}
          />
          {d.csp.present && d.csp.issues.length > 1 && (
            <div className="px-3 py-1.5 space-y-0.5 bg-amber-950/20">
              {d.csp.issues.map((iss, i) => (
                <p key={i} className="text-[10px] text-amber-400 font-mono">⚠ {iss}</p>
              ))}
            </div>
          )}
          <Row
            label="WAF"
            ok={d.waf.detected}
            detail={d.waf.detected ? d.waf.name : 'Not detected'}
          />
          <Row
            label="X-Frame-Options"
            ok={d.security_headers.x_frame_options !== 'not set'}
            detail={d.security_headers.x_frame_options}
          />
          <Row
            label="X-XSS-Protection"
            ok={d.security_headers.x_xss_protection !== 'not set'}
            detail={d.security_headers.x_xss_protection}
          />
          <Row
            label="Cookie HttpOnly"
            ok={d.cookie_flags.httponly}
            detail={d.cookie_flags.httponly
              ? 'Set (cookie theft harder)'
              : 'Not set (cookie theft viable)'}
          />
        </div>
      </div>

      {/* Suggested payloads */}
      <div>
        <p className="text-[10px] text-muted uppercase tracking-wide mb-1">
          Suggested Payloads — {ctxLabel}
        </p>
        <div className="bg-black/30 rounded border border-border p-2 space-y-1">
          {d.attack_vectors.map((v, i) => (
            <p key={i} className="text-[11px] font-mono text-red-300 break-all">{v}</p>
          ))}
        </div>
      </div>
    </div>
  )
}

interface Props {
  findings: Finding[]
  traffic:  TrafficEntry[]
}

// ── Dedup key: group findings by (attack, param) so the same param doesn't
//    appear N times for different traffic entries.
function dedupKey(f: Finding): string {
  const param = (f.details?.param as string) ?? ''
  return `${f.attack}||${param}`
}

const INFO_DISCLOSURE_ATTACKS = new Set([
  'Stack Trace Disclosure',
  'Internal IP Disclosure',
  'AWS Resource Disclosure',
  'Debug Information Disclosure',
  'OAuth Missing State Parameter',
])

export default function Findings({ findings, traffic }: Props) {
  const [expanded,  setExpanded]  = useState<string | null>(null)
  const [filter,    setFilter]    = useState('')
  const [conf,      setConf]      = useState('')
  const [hostFilter, setHostFilter] = useState('')
  const [hideFP,    setHideFP]    = useState(true)
  const [infoOnly,  setInfoOnly]  = useState(false)
  // Local FP overrides so UI updates immediately without waiting for a reload
  const [fpOverride, setFpOverride] = useState<Record<string, boolean>>({})

  const trafficMap = useMemo(() => {
    const m: Record<string, TrafficEntry> = {}
    traffic.forEach(e => { m[e.id] = e })
    return m
  }, [traffic])

  // Deduplicated view: keep first occurrence of each (attack, param) group,
  // accumulate all matching findings for the detail panel.
  const deduped = useMemo(() => {
    const groups: Record<string, { representative: Finding; all: Finding[] }> = {}
    for (const f of findings) {
      const isFP = fpOverride[f.id] ?? f.false_positive
      if (hideFP && isFP) continue
      if (infoOnly && !INFO_DISCLOSURE_ATTACKS.has(f.attack)) continue

      const text = `${f.attack} ${f.reason}`.toLowerCase()
      if (filter && !text.includes(filter.toLowerCase())) continue
      if (conf && f.confidence !== conf) continue
      if (hostFilter) {
        const entryHost = f.host ?? trafficMap[f.traffic_id]?.host ?? ''
        if (!entryHost.toLowerCase().includes(hostFilter.toLowerCase())) continue
      }

      const key = dedupKey(f)
      if (!groups[key]) {
        groups[key] = { representative: f, all: [] }
      }
      groups[key].all.push(f)
    }

    // Sort: high → medium → low
    const ord: Record<string, number> = { high: 0, medium: 1, low: 2 }
    return Object.values(groups).sort((a, b) =>
      (ord[a.representative.confidence] ?? 9) - (ord[b.representative.confidence] ?? 9)
    )
  }, [findings, filter, conf, hideFP, fpOverride, infoOnly, hostFilter])

  const toggle = (id: string) => setExpanded(prev => prev === id ? null : id)

  const markFP = useCallback(async (findingId: string, isFP: boolean) => {
    // Optimistic update
    setFpOverride(prev => ({ ...prev, [findingId]: isFP }))
    try {
      await api.patch(`/findings/${findingId}/fp?is_fp=${isFP}`, {})
    } catch {
      // Roll back on failure
      setFpOverride(prev => { const n = { ...prev }; delete n[findingId]; return n })
    }
  }, [])

  const fpCount  = findings.filter(f => f.false_positive || fpOverride[f.id]).length

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Filter bar */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-border shrink-0 flex-wrap">
        <input value={filter} onChange={e => setFilter(e.target.value)}
               placeholder="Search attack / reason…" className="filter-input flex-1" />
        <input value={hostFilter} onChange={e => setHostFilter(e.target.value)}
               placeholder="Host…" className="filter-input w-36" />
        <select value={conf} onChange={e => setConf(e.target.value)}
                className="filter-input w-32">
          <option value="">All confidence</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <button
          onClick={() => setInfoOnly(p => !p)}
          className={`text-xs px-2.5 py-1 rounded border transition-colors ${
            infoOnly
              ? 'border-yellow-600 text-yellow-300 bg-yellow-900/20'
              : 'border-border text-muted hover:text-white'
          }`}
          title="Show only Info Disclosure findings"
        >
          Info Disclosure
        </button>
        <label className="flex items-center gap-1.5 text-xs text-muted cursor-pointer select-none">
          <input type="checkbox" checked={hideFP} onChange={e => setHideFP(e.target.checked)}
                 className="accent-accent" />
          Hide FPs{fpCount > 0 && <span className="text-muted">({fpCount})</span>}
        </label>
        <span className="text-xs text-muted ml-auto">
          {deduped.length} finding{deduped.length !== 1 ? 's' : ''}
          {' '}(deduped by param)
        </span>
      </div>

      {/* List */}
      <div className="flex-1 overflow-auto divide-y divide-border">
        {deduped.map(({ representative: f, all }) => {
          const entry  = trafficMap[f.traffic_id]
          const open   = expanded === f.id
          const isFP   = fpOverride[f.id] ?? f.false_positive
          const count  = all.length

          return (
            <div key={f.id} className={`transition-colors ${isFP ? 'opacity-50' : 'hover:bg-panel/60'}`}>
              <div className="flex items-start gap-3 px-4 py-3">
                {/* Expand toggle */}
                <button onClick={() => toggle(f.id)} className="mt-0.5 text-muted shrink-0">
                  {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                </button>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <ConfidenceBadge value={f.confidence} />
                    <span className="font-semibold text-sm text-white">{f.attack}</span>
                    {count > 1 && (
                      <span className="text-xs bg-surface border border-border px-1.5 py-0.5 rounded text-muted font-mono">
                        ×{count}
                      </span>
                    )}
                    {isFP && (
                      <span className="text-xs text-amber-400 border border-amber-700 bg-amber-900/20 px-1.5 py-0.5 rounded">
                        FP
                      </span>
                    )}
                    {(f.host || entry?.host) && (
                      <span className="text-[10px] font-mono text-cyan-400 border border-cyan-800 bg-cyan-900/20 px-1.5 py-0.5 rounded truncate max-w-[200px]">
                        {f.host ?? entry?.host}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-muted mt-0.5 truncate">{f.reason}</p>
                  {entry && (
                    <p className="text-xs text-gray-500 font-mono truncate mt-0.5">
                      {entry.method} {entry.url}
                    </p>
                  )}
                </div>

                {/* FP toggle button */}
                <button
                  onClick={() => markFP(f.id, !isFP)}
                  title={isFP ? 'Unmark false positive' : 'Mark as false positive'}
                  className={`shrink-0 text-xs px-2 py-1 rounded border transition-colors ${
                    isFP
                      ? 'border-amber-700 text-amber-400 bg-amber-900/20 hover:bg-amber-900/40'
                      : 'border-border text-muted hover:border-amber-700 hover:text-amber-400'
                  }`}
                >
                  <AlertTriangle size={11} className="inline mr-0.5" />
                  {isFP ? 'FP ✓' : 'FP'}
                </button>
              </div>

              {open && (
                <div className="px-4 pb-4 pl-10 space-y-3">
                  {Object.keys(f.details).length > 0 && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">Details</p>
                      {f.attack === 'XSS' && (f.details as any).context
                        ? <XssPanel details={f.details as unknown as XssDets} />
                        : <pre className="text-xs bg-surface rounded p-3 text-gray-300 overflow-auto">
                            {JSON.stringify(f.details, null, 2)}
                          </pre>
                      }
                    </div>
                  )}
                  {entry && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">Request</p>
                      <div className="text-xs bg-surface rounded p-3 font-mono text-gray-400 space-y-1">
                        <p><span className="text-accent">{entry.method}</span> {entry.url}</p>
                        <p>Status: <span className="text-white">{entry.status}</span></p>
                        <p>Host: <span className="text-white">{entry.host}</span></p>
                      </div>
                    </div>
                  )}
                  {/* Show all traffic entries if there are duplicates */}
                  {count > 1 && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">All occurrences ({count})</p>
                      <div className="space-y-1">
                        {all.map(dup => {
                          const dupEntry = trafficMap[dup.traffic_id]
                          return dupEntry ? (
                            <p key={dup.id} className="text-xs font-mono text-gray-400 truncate">
                              {dupEntry.method} {dupEntry.url}
                            </p>
                          ) : null
                        })}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )
        })}

        {deduped.length === 0 && (
          <div className="flex items-center justify-center h-48 text-muted text-sm">
            {findings.length === 0
              ? 'No findings yet. Traffic is analysed automatically.'
              : 'No findings match your filters.'}
          </div>
        )}
      </div>
    </div>
  )
}

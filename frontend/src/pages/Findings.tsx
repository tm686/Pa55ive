import React, { useState, useMemo, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import type { Finding, TrafficEntry, AttackTestResult } from '../types'
import { ConfidenceBadge } from '../components/Badge'
import { ChevronDown, ChevronRight, AlertTriangle, Copy, Check, Send, ScanLine, FlaskConical, ExternalLink } from 'lucide-react'
import { api } from '../hooks/useApi'

// ── Shared action buttons ────────────────────────────────────────────────────

function CopyUrlBtn({ url }: { url: string }) {
  const [copied, setCopied] = useState(false)
  const copy = (e: React.MouseEvent) => {
    e.stopPropagation()
    navigator.clipboard.writeText(url).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    })
  }
  return (
    <button
      onClick={copy}
      title={`Copy URL: ${url}`}
      className={`shrink-0 flex items-center gap-1 text-xs px-2 py-1 rounded border transition-colors ${
        copied
          ? 'border-green-700 text-green-400 bg-green-900/20'
          : 'border-border text-muted hover:border-cyan-700 hover:text-cyan-400'
      }`}
    >
      {copied ? <Check size={11} /> : <Copy size={11} />}
    </button>
  )
}

function RepeaterBtn({ entry }: { entry: TrafficEntry }) {
  const [state, setState] = useState<'idle' | 'sending' | 'ok' | 'err'>('idle')
  const send = async (e: React.MouseEvent) => {
    e.stopPropagation()
    setState('sending')
    try {
      const isHttps = entry.url.startsWith('https')
      const urlObj  = (() => { try { return new URL(entry.url) } catch { return null } })()
      const port    = urlObj ? (Number(urlObj.port) || (isHttps ? 443 : 80)) : (isHttps ? 443 : 80)
      await api.post('/queue/repeater', {
        host: entry.host, port, https: isHttps,
        method: entry.method, url: entry.url, path: entry.path,
        headers: entry.request_headers, body: entry.request_body ?? '',
      })
      setState('ok')
      setTimeout(() => setState('idle'), 2000)
    } catch {
      setState('err')
      setTimeout(() => setState('idle'), 2000)
    }
  }
  return (
    <button
      onClick={send}
      disabled={state === 'sending'}
      title="Send to Burp Repeater"
      className={`shrink-0 flex items-center gap-1 text-xs px-2 py-1 rounded border transition-colors ${
        state === 'ok'  ? 'border-green-700 text-green-400 bg-green-900/20' :
        state === 'err' ? 'border-red-700 text-red-400 bg-red-900/20' :
        'border-border text-muted hover:border-accent hover:text-accent'
      }`}
    >
      <Send size={11} />
      <span>{state === 'ok' ? '✓' : state === 'err' ? '!' : ''}</span>
    </button>
  )
}

// ── Attack test results panel ────────────────────────────────────────────────

const PROBE_TYPE_STYLE: Record<string, string> = {
  xss:           'bg-orange-900/30 text-orange-300 border-orange-700',
  ssti:          'bg-red-900/30 text-red-300 border-red-700',
  sqli:          'bg-purple-900/30 text-purple-300 border-purple-700',
  cors:          'bg-blue-900/30 text-blue-300 border-blue-700',
  ssrf:          'bg-yellow-900/30 text-yellow-300 border-yellow-700',
  open_redirect: 'bg-cyan-900/30 text-cyan-300 border-cyan-700',
  generic:       'bg-surface text-muted border-border',
  baseline:      'bg-surface text-muted border-border',
}

function AttackTestPanel({ probes }: { probes: AttackTestResult[] }) {
  const [expandedIdx, setExpandedIdx] = useState<number | null>(null)
  const hits = probes.filter(p => p.hit).length

  return (
    <div className="space-y-2">
      {hits > 0 && (
        <div className="flex items-center gap-2 bg-red-900/30 border border-red-700/60 rounded px-3 py-2 text-xs text-red-300">
          <AlertTriangle size={12} className="shrink-0" />
          {hits} potential hit{hits !== 1 ? 's' : ''} — review responses carefully
        </div>
      )}
      <div className="flex items-center gap-2 text-xs text-muted">
        <ExternalLink size={11} />
        Full request/response available in{' '}
        <span className="text-accent font-medium">Traffic Log → Scan Requests</span>
      </div>
      <table className="w-full text-xs border-collapse">
        <thead>
          <tr className="text-left text-muted border-b border-border/40">
            <th className="py-1 pr-3 w-5" />
            <th className="py-1 pr-3">Payload</th>
            <th className="py-1 pr-3 w-20">Type</th>
            <th className="py-1 pr-3 w-16">Status</th>
            <th className="py-1 pr-3 w-16">Size</th>
            <th className="py-1 pr-3 w-14">Time</th>
            <th className="py-1 w-8">Hit</th>
          </tr>
        </thead>
        <tbody>
          {probes.map((p, i) => (
            <React.Fragment key={i}>
              <tr
                onClick={() => setExpandedIdx(expandedIdx === i ? null : i)}
                className={`border-b border-border/20 cursor-pointer hover:bg-surface/60 ${p.hit ? 'bg-red-900/15' : ''}`}
              >
                <td className="py-1 pr-2 text-muted">
                  {expandedIdx === i ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
                </td>
                <td className="py-1 pr-3 font-mono text-gray-300 max-w-[200px] truncate" title={p.payload}>
                  {p.payload}
                </td>
                <td className="py-1 pr-3">
                  <span className={`text-[10px] px-1.5 py-0.5 rounded border font-mono ${PROBE_TYPE_STYLE[p.probe_type] ?? PROBE_TYPE_STYLE.generic}`}>
                    {p.probe_type}
                  </span>
                </td>
                <td className={`py-1 pr-3 font-mono ${
                  p.status === null ? 'text-muted' :
                  p.status < 300    ? 'text-green-400' :
                  p.status < 400    ? 'text-yellow-400' : 'text-red-400'
                }`}>{p.status ?? '—'}</td>
                <td className="py-1 pr-3 text-muted font-mono">{p.response_size > 0 ? p.response_size : '—'}</td>
                <td className="py-1 pr-3 text-muted font-mono">{p.response_ms}ms</td>
                <td className="py-1 text-center">
                  {p.hit
                    ? <span className="text-red-400 font-bold">●</span>
                    : <span className="text-muted">○</span>
                  }
                </td>
              </tr>
              {expandedIdx === i && p.response_snippet && (
                <tr className="border-b border-border/20 bg-black/20">
                  <td colSpan={7} className="px-2 py-2">
                    <pre className="text-[10px] font-mono text-gray-300 whitespace-pre-wrap break-all bg-black/30 rounded p-2 max-h-32 overflow-auto">
                      {p.response_snippet}
                    </pre>
                  </td>
                </tr>
              )}
            </React.Fragment>
          ))}
        </tbody>
      </table>
    </div>
  )
}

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

// XSS-type attacks that benefit from reflection probing
const XSS_ATTACK_NAMES = new Set([
  'XSS', 'Cross-Site Scripting', 'Reflected XSS', 'Stored XSS', 'DOM XSS',
])

export default function Findings({ findings, traffic }: Props) {
  const navigate = useNavigate()

  const [expanded,   setExpanded]   = useState<string | null>(null)
  const [filter,     setFilter]     = useState('')
  const [conf,       setConf]       = useState('')
  const [hostFilter, setHostFilter] = useState('')
  const [hideFP,     setHideFP]     = useState(true)
  const [infoOnly,   setInfoOnly]   = useState(false)
  // Local FP overrides so UI updates immediately without waiting for a reload
  const [fpOverride, setFpOverride] = useState<Record<string, boolean>>({})
  // Per-finding test results (attack_tester responses)
  const [testResults,  setTestResults]  = useState<Record<string, AttackTestResult[]>>({})
  const [testLoading,  setTestLoading]  = useState<Record<string, boolean>>({})
  // Bulk reflection probe
  const [bulkProbing,  setBulkProbing]  = useState(false)
  const [bulkMsg,      setBulkMsg]      = useState('')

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

  const fpCount = findings.filter(f => f.false_positive || fpOverride[f.id]).length

  // ── Test recommendations for a single finding ─────────────────────────────
  const testFinding = useCallback(async (findingId: string) => {
    setTestLoading(prev => ({ ...prev, [findingId]: true }))
    try {
      const r = await api.post(`/findings/${findingId}/test-attack`, {}) as {
        probes: AttackTestResult[]
        hits:   number
      }
      setTestResults(prev => ({ ...prev, [findingId]: r.probes ?? [] }))
    } catch {
      setTestResults(prev => ({ ...prev, [findingId]: [] }))
    } finally {
      setTestLoading(prev => ({ ...prev, [findingId]: false }))
    }
  }, [])

  // ── Bulk reflection probe for all XSS findings ────────────────────────────
  const probeReflections = useCallback(async () => {
    const xssTrafficIds = [
      ...new Set(
        findings
          .filter(f => XSS_ATTACK_NAMES.has(f.attack) || f.attack.toLowerCase().includes('xss'))
          .map(f => f.traffic_id)
          .filter(Boolean)
      ),
    ]
    if (xssTrafficIds.length === 0) return

    setBulkProbing(true)
    setBulkMsg('')
    try {
      const r = await api.post('/reflection/bulk-probe', { traffic_ids: xssTrafficIds }) as {
        probed: number; reflected: number
      }
      setBulkMsg(`Probed ${r.probed} request${r.probed !== 1 ? 's' : ''} · ${r.reflected} reflected params found`)
    } catch {
      setBulkMsg('Probe failed — is the backend running?')
    } finally {
      setBulkProbing(false)
    }
  }, [findings])

  // Count unique XSS traffic entries for the button label
  const xssCount = useMemo(() => new Set(
    findings
      .filter(f => XSS_ATTACK_NAMES.has(f.attack) || f.attack.toLowerCase().includes('xss'))
      .map(f => f.traffic_id)
  ).size, [findings])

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
        {xssCount > 0 && (
          <button
            onClick={probeReflections}
            disabled={bulkProbing}
            title={`Run reflection probe on ${xssCount} XSS finding URL${xssCount !== 1 ? 's' : ''}`}
            className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded border border-cyan-700 text-cyan-400 bg-cyan-900/20 hover:bg-cyan-900/40 transition-colors disabled:opacity-50"
          >
            <ScanLine size={11} className={bulkProbing ? 'animate-pulse' : ''} />
            {bulkProbing ? 'Probing…' : `Probe XSS (${xssCount})`}
          </button>
        )}
        {bulkMsg && (
          <span className="text-xs text-muted flex items-center gap-1">
            {bulkMsg}
            {!bulkMsg.includes('failed') && (
              <button
                onClick={() => navigate('/reflection')}
                className="text-accent hover:underline ml-1 flex items-center gap-0.5"
              >
                View <ExternalLink size={10} />
              </button>
            )}
          </span>
        )}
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
                    <p className="text-xs text-gray-500 font-mono truncate mt-0.5"
                       title={entry.url}>
                      {entry.method} {entry.url}
                    </p>
                  )}
                </div>

                {/* Action buttons */}
                <div className="flex items-center gap-1 shrink-0">
                  {(entry?.url ?? f.url) && (
                    <CopyUrlBtn url={entry?.url ?? f.url!} />
                  )}
                  {entry && <RepeaterBtn entry={entry} />}
                  {entry && (
                    <button
                      onClick={e => { e.stopPropagation(); testFinding(f.id) }}
                      disabled={testLoading[f.id]}
                      title="Test recommended attack payloads"
                      className={`shrink-0 flex items-center gap-1 text-xs px-2 py-1 rounded border transition-colors ${
                        testResults[f.id]?.some(r => r.hit)
                          ? 'border-red-700 text-red-400 bg-red-900/20'
                          : testResults[f.id]
                          ? 'border-green-700 text-green-400 bg-green-900/10'
                          : 'border-border text-muted hover:border-indigo-700 hover:text-indigo-400'
                      }`}
                    >
                      <FlaskConical size={11} />
                      {testLoading[f.id] ? '…' : testResults[f.id]?.some(r => r.hit) ? '!' : ''}
                    </button>
                  )}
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
                  {/* Test recommendations results */}
                  {testLoading[f.id] && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">Test Results</p>
                      <p className="text-xs text-muted animate-pulse">Firing attack payloads…</p>
                    </div>
                  )}
                  {testResults[f.id] && testResults[f.id].length > 0 && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">
                        Test Results
                        {testResults[f.id].some(r => r.hit) && (
                          <span className="ml-2 text-red-400 normal-case font-normal">
                            ● {testResults[f.id].filter(r => r.hit).length} potential hit{testResults[f.id].filter(r => r.hit).length !== 1 ? 's' : ''}
                          </span>
                        )}
                      </p>
                      <AttackTestPanel probes={testResults[f.id]} />
                    </div>
                  )}
                  {testResults[f.id] && testResults[f.id].length === 0 && !testLoading[f.id] && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">Test Results</p>
                      <p className="text-xs text-muted">No injectable parameters found for this request.</p>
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

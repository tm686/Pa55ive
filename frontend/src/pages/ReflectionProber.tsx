import React, { useState, useMemo } from 'react'
import type { ReflectionResult, ReflectedParam, XssProbeResult, TrafficEntry } from '../types'
import { MethodBadge } from '../components/Badge'
import { Search, Zap, ChevronDown, ChevronRight, X, ExternalLink } from 'lucide-react'
import { api } from '../hooks/useApi'

// ── Context badge ─────────────────────────────────────────────────────────────

const CTX_STYLE: Record<string, string> = {
  html_body:     'bg-orange-900/30 text-orange-300 border-orange-700',
  js_context:    'bg-yellow-900/30 text-yellow-300 border-yellow-700',
  attribute:     'bg-blue-900/30 text-blue-300 border-blue-700',
  url_attribute: 'bg-purple-900/30 text-purple-300 border-purple-700',
  not_reflected: 'bg-surface text-muted border-border',
}

function ContextBadge({ ctx }: { ctx: string }) {
  const cls = CTX_STYLE[ctx] ?? CTX_STYLE['not_reflected']
  const label: Record<string, string> = {
    html_body:     'HTML body',
    js_context:    'JS context',
    attribute:     'attribute',
    url_attribute: 'URL attr',
    not_reflected: '—',
  }
  return (
    <span className={`text-[10px] px-1.5 py-0.5 rounded border font-mono ${cls}`}>
      {label[ctx] ?? ctx}
    </span>
  )
}

// ── Location badge ────────────────────────────────────────────────────────────

const LOC_STYLE: Record<string, string> = {
  url_param:  'text-cyan-400',
  body_param: 'text-green-400',
  json_field: 'text-green-400',
  header:     'text-amber-400',
  cookie:     'text-purple-400',
}

function LocLabel({ loc }: { loc: string }) {
  const cls = LOC_STYLE[loc] ?? 'text-muted'
  const short: Record<string, string> = {
    url_param:  'URL',
    body_param: 'body',
    json_field: 'JSON',
    header:     'header',
    cookie:     'cookie',
  }
  return <span className={`text-[10px] font-mono ${cls}`}>{short[loc] ?? loc}</span>
}

// ── Payload type badge ────────────────────────────────────────────────────────

function PayloadTypeBadge({ type, engine }: { type: string; engine: string | null }) {
  if (type === 'ssti') {
    return (
      <span className="text-[10px] px-1.5 py-0.5 rounded border bg-red-900/30 text-red-300 border-red-700 font-mono">
        SSTI{engine ? ` · ${engine}` : ''}
      </span>
    )
  }
  return (
    <span className="text-[10px] px-1.5 py-0.5 rounded border bg-orange-900/30 text-orange-300 border-orange-700 font-mono">
      XSS
    </span>
  )
}

// ── XSS probe table ───────────────────────────────────────────────────────────

function ProbeTable({ probes }: { probes: XssProbeResult[] }) {
  const [expanded, setExpanded] = useState<number | null>(null)

  if (probes.length === 0) {
    return <p className="text-xs text-muted px-2 py-3">No probes run yet.</p>
  }

  const hits   = probes.filter(p => p.hit).length
  const params = [...new Set(probes.map(p => p.param))]

  return (
    <div>
      {hits > 0 && (
        <div className="mx-2 mb-2 flex items-center gap-2 bg-red-900/30 border border-red-700/60 rounded px-3 py-2 text-sm text-red-300">
          <Zap size={14} className="shrink-0" />
          {hits} potential hit{hits !== 1 ? 's' : ''} detected across {params.length} param{params.length !== 1 ? 's' : ''}
        </div>
      )}
      <table className="w-full text-xs">
        <thead>
          <tr className="text-left text-muted border-b border-border/40">
            <th className="px-3 py-1 w-6" />
            <th className="px-3 py-1">Param</th>
            <th className="px-3 py-1">Type</th>
            <th className="px-3 py-1">Payload</th>
            <th className="px-3 py-1 w-16">Status</th>
            <th className="px-3 py-1 w-16">Time</th>
            <th className="px-3 py-1 w-10">Hit</th>
          </tr>
        </thead>
        <tbody>
          {probes.map((p, i) => (
            <React.Fragment key={i}>
              <tr
                onClick={() => setExpanded(expanded === i ? null : i)}
                className={`border-b border-border/20 cursor-pointer hover:bg-surface/60 ${
                  p.hit ? 'bg-red-900/20' : ''
                }`}
              >
                <td className="px-3 py-1 text-muted">
                  {expanded === i ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
                </td>
                <td className="px-3 py-1 font-mono text-gray-300">{p.param}</td>
                <td className="px-3 py-1">
                  <PayloadTypeBadge type={p.payload_type} engine={p.engine} />
                </td>
                <td className="px-3 py-1 font-mono text-gray-400 max-w-[220px] truncate">
                  {p.payload}
                </td>
                <td className={`px-3 py-1 font-mono ${
                  p.status === null ? 'text-muted' :
                  p.status < 300    ? 'text-green-400' :
                  p.status < 400    ? 'text-yellow-400' : 'text-red-400'
                }`}>
                  {p.status ?? '—'}
                </td>
                <td className="px-3 py-1 text-muted font-mono">{p.response_ms}ms</td>
                <td className="px-3 py-1 text-center">
                  {p.hit
                    ? <span className="text-red-400 font-bold text-xs">●</span>
                    : <span className="text-muted text-xs">○</span>
                  }
                </td>
              </tr>
              {expanded === i && p.response_snippet && (
                <tr className="border-b border-border/20 bg-surface/20">
                  <td colSpan={7} className="px-4 py-2">
                    <p className="text-[10px] text-muted mb-1">Response snippet</p>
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

// ── Detail pane ───────────────────────────────────────────────────────────────

interface DetailPaneProps {
  result: ReflectionResult
  onClose: () => void
}

function DetailPane({ result, onClose }: DetailPaneProps) {
  const [xssLoading, setXssLoading] = useState(false)
  const [xssMsg,     setXssMsg]     = useState('')
  const [probes,     setProbes]     = useState<XssProbeResult[]>(result.xss_probes ?? [])
  const [expanded,   setExpanded]   = useState<string | null>(null)

  const reflected = result.params.filter(p => p.reflected)

  const runXss = async () => {
    setXssLoading(true)
    setXssMsg('')
    try {
      const r = await api.post('/reflection/xss-probe', { traffic_id: result.traffic_id }) as { probes: XssProbeResult[] }
      setProbes(r.probes ?? [])
      const hits = (r.probes ?? []).filter(p => p.hit).length
      setXssMsg(hits > 0 ? `${hits} potential hit${hits !== 1 ? 's' : ''} found!` : 'No hits detected.')
    } catch {
      setXssMsg('Request failed — is the backend running?')
    } finally {
      setXssLoading(false)
    }
  }

  return (
    <div className="flex flex-col h-full border-l border-border bg-panel overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-border shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <MethodBadge method={result.method} />
          <span className="text-xs text-muted truncate" title={result.url}>{result.url}</span>
        </div>
        <button onClick={onClose} className="text-muted hover:text-white ml-2 shrink-0">
          <X size={15} />
        </button>
      </div>

      {/* Summary */}
      <div className="px-4 py-2 border-b border-border shrink-0 flex items-center gap-3 flex-wrap">
        <span className="text-xs text-muted">
          {result.params.length} params probed ·{' '}
          <span className={result.reflected_count > 0 ? 'text-orange-400 font-semibold' : 'text-muted'}>
            {result.reflected_count} reflected
          </span>
        </span>
        {reflected.length > 0 && (
          <button
            onClick={runXss}
            disabled={xssLoading}
            className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded border border-red-700 text-red-400 bg-red-900/20 hover:bg-red-900/40 transition-colors disabled:opacity-50"
          >
            <Zap size={11} />
            {xssLoading ? 'Testing…' : 'Test XSS / SSTI'}
          </button>
        )}
        {xssMsg && (
          <span className={`text-xs ${xssMsg.includes('hit') ? 'text-red-400' : 'text-muted'}`}>
            {xssMsg}
          </span>
        )}
      </div>

      {/* Param table */}
      <div className="flex-1 overflow-auto divide-y divide-border/20">
        {/* Reflected params first */}
        <div className="px-3 pt-2 pb-1">
          <p className="text-[10px] text-muted uppercase tracking-wider">Parameters</p>
        </div>
        {result.params.map((p, i) => (
          <div key={i}>
            <button
              onClick={() => setExpanded(expanded === `p${i}` ? null : `p${i}`)}
              className={`w-full flex items-center gap-2 px-3 py-2 text-xs hover:bg-surface/60 transition-colors text-left ${
                p.reflected ? 'bg-orange-900/10' : ''
              }`}
            >
              {expanded === `p${i}` ? <ChevronDown size={11} className="shrink-0 text-muted" /> : <ChevronRight size={11} className="shrink-0 text-muted" />}
              <span className={`font-mono font-medium ${p.reflected ? 'text-orange-300' : 'text-gray-400'}`}>
                {p.param}
              </span>
              <LocLabel loc={p.location} />
              {p.reflected && <ContextBadge ctx={p.context} />}
              {!p.reflected && <span className="text-muted text-[10px]">not reflected</span>}
              {p.redirect_chain.length > 0 && (
                <span className="text-[10px] text-muted ml-1 font-mono">
                  {p.redirect_chain.length} redirect{p.redirect_chain.length !== 1 ? 's' : ''}
                </span>
              )}
              {p.status !== null && (
                <span className={`ml-auto font-mono text-[10px] ${
                  p.status < 300    ? 'text-green-400' :
                  p.status < 400    ? 'text-yellow-400' : 'text-red-400'
                }`}>{p.status}</span>
              )}
            </button>

            {expanded === `p${i}` && (
              <div className="px-5 pb-3 space-y-2 bg-surface/10">
                {p.redirect_chain.length > 0 && (
                  <div>
                    <p className="text-[10px] text-muted mb-1">Redirect chain</p>
                    {p.redirect_chain.map((u, j) => (
                      <p key={j} className="text-[10px] font-mono text-gray-400 flex items-center gap-1">
                        <ExternalLink size={9} className="shrink-0" />{u}
                      </p>
                    ))}
                    <p className="text-[10px] font-mono text-gray-300 flex items-center gap-1 mt-0.5">
                      <span className="text-success">→</span> {p.final_url}
                    </p>
                  </div>
                )}
                {p.response_snippet && (
                  <div>
                    <p className="text-[10px] text-muted mb-1">Response snippet (canary: <span className="text-orange-300 font-mono">{p.canary}</span>)</p>
                    <pre className="text-[10px] font-mono text-gray-300 whitespace-pre-wrap break-all bg-black/30 rounded p-2 max-h-28 overflow-auto">
                      {p.response_snippet}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        ))}

        {/* XSS/SSTI results */}
        {(probes.length > 0 || result.xss_probe_done) && (
          <div>
            <div className="px-3 pt-3 pb-1">
              <p className="text-[10px] text-muted uppercase tracking-wider">XSS / SSTI Probe Results</p>
            </div>
            <ProbeTable probes={probes} />
          </div>
        )}
      </div>
    </div>
  )
}

// ── Main page ────────────────────────────────────────────────────────────────

interface Props {
  reflectionResults: ReflectionResult[]
  traffic:           TrafficEntry[]
  probeActive:       boolean
  activeTrafficId:   string | null
}

export default function ReflectionProber({
  reflectionResults,
  traffic,
  probeActive,
  activeTrafficId,
}: Props) {
  const [selected,      setSelected]      = useState<ReflectionResult | null>(null)
  const [urlFilter,     setUrlFilter]     = useState('')
  const [hostFilter,    setHostFilter]    = useState('')
  const [reflectedOnly, setReflectedOnly] = useState(false)

  const filtered = useMemo(() => {
    let items = reflectionResults
    if (urlFilter)     items = items.filter(r => r.url.toLowerCase().includes(urlFilter.toLowerCase()))
    if (hostFilter)    items = items.filter(r => r.host.toLowerCase().includes(hostFilter.toLowerCase()))
    if (reflectedOnly) items = items.filter(r => r.reflected_count > 0)
    return items
  }, [reflectionResults, urlFilter, hostFilter, reflectedOnly])

  // Build traffic map for live "running" indicator
  const runningIds = activeTrafficId ? new Set([activeTrafficId]) : new Set<string>()

  return (
    <div className="flex h-full overflow-hidden">
      {/* Left: session list */}
      <div className={`flex flex-col ${selected ? 'w-[480px]' : 'flex-1'} shrink-0 overflow-hidden border-r border-border`}>
        {/* Filter bar */}
        <div className="flex items-center gap-2 px-4 py-2 border-b border-border shrink-0 flex-wrap">
          <input
            value={urlFilter}
            onChange={e => setUrlFilter(e.target.value)}
            placeholder="Search URL…"
            className="filter-input flex-1"
          />
          <input
            value={hostFilter}
            onChange={e => setHostFilter(e.target.value)}
            placeholder="Host…"
            className="filter-input w-36"
          />
          <label className="flex items-center gap-1.5 text-xs text-muted cursor-pointer select-none">
            <input
              type="checkbox"
              checked={reflectedOnly}
              onChange={e => setReflectedOnly(e.target.checked)}
              className="accent-accent"
            />
            Reflected only
          </label>
          <span className="ml-auto text-xs text-muted">
            {filtered.length} session{filtered.length !== 1 ? 's' : ''}
          </span>
        </div>

        {/* Live indicator */}
        {probeActive && (
          <div className="flex items-center gap-2 px-4 py-2 border-b border-border bg-orange-900/20 text-orange-300 text-xs shrink-0">
            <span className="w-2 h-2 rounded-full bg-orange-400 animate-pulse shrink-0" />
            Probing parameters…
          </div>
        )}

        {/* Table */}
        <div className="flex-1 overflow-auto">
          {filtered.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-full text-muted text-sm gap-2">
              {reflectionResults.length === 0 ? (
                <>
                  <Search size={32} className="opacity-20" />
                  <p>No reflection sessions yet.</p>
                  <p className="text-xs text-center max-w-xs">
                    Use <span className="text-cyan-400 font-medium">Probe XSS</span> in the
                    Findings tab to bulk-probe all XSS findings, or open any request in
                    Traffic Log and click the{' '}
                    <span className="text-accent font-medium">Reflect</span> button.
                  </p>
                </>
              ) : (
                <p>No sessions match your filters.</p>
              )}
            </div>
          ) : (
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-surface border-b border-border">
                <tr className="text-left text-muted">
                  <th className="th w-20">Method</th>
                  <th className="th">URL</th>
                  <th className="th w-28">Reflected</th>
                  <th className="th w-24">XSS hits</th>
                  <th className="th w-20">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/30">
                {filtered.map(r => {
                  const xssHits = r.xss_probes.filter(p => p.hit).length
                  const isActive = runningIds.has(r.traffic_id)
                  return (
                    <tr
                      key={r.id}
                      onClick={() => setSelected(selected?.id === r.id ? null : r)}
                      className={`table-row-hover cursor-pointer ${
                        selected?.id === r.id ? 'bg-accent/10' : ''
                      } ${r.reflected_count > 0 ? 'bg-orange-900/5' : ''}`}
                    >
                      <td className="td"><MethodBadge method={r.method} /></td>
                      <td className="td font-mono text-gray-300 max-w-[280px]">
                        <span className="truncate block" title={r.url}>{r.url}</span>
                        <span className="text-[10px] text-muted">{r.host}</span>
                      </td>
                      <td className="td">
                        {isActive ? (
                          <span className="text-orange-400 text-[10px] animate-pulse">running…</span>
                        ) : (
                          <span className={r.reflected_count > 0 ? 'text-orange-400 font-semibold' : 'text-muted'}>
                            {r.reflected_count}/{r.params.length}
                          </span>
                        )}
                      </td>
                      <td className="td">
                        {r.xss_probe_done ? (
                          <span className={xssHits > 0 ? 'text-red-400 font-semibold' : 'text-muted'}>
                            {xssHits > 0 ? `${xssHits} hit${xssHits !== 1 ? 's' : ''}` : '—'}
                          </span>
                        ) : (
                          <span className="text-muted text-[10px]">not tested</span>
                        )}
                      </td>
                      <td className="td text-muted font-mono text-[10px]">
                        {new Date(r.timestamp).toLocaleTimeString()}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Right: detail pane */}
      {selected && (
        <div className="flex-1 overflow-hidden">
          <DetailPane
            result={selected}
            onClose={() => setSelected(null)}
          />
        </div>
      )}
    </div>
  )
}

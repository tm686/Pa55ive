/**
 * Pa55ive – JavaScript Analysis Page
 *
 * Shows findings from the built-in Python JS analyzer and the optional
 * JSAnalyziz AST bridge, combined in a single scored, filterable view.
 *
 * Findings are sorted by confidence score (0-100). A score slider lets
 * the user raise the false-positive threshold interactively.
 */

import React, { useState, useMemo, useEffect, useCallback } from 'react'
import { Code2, Shield, Key, Globe, Lock, Cpu, AlertTriangle, Info, ChevronDown, ChevronRight, RefreshCw, Route, ShieldOff, ShieldCheck, PackageOpen } from 'lucide-react'
import { ConfidenceBadge } from '../components/Badge'
import { api } from '../hooks/useApi'

// ── Types ─────────────────────────────────────────────────────────────────

interface JSFinding {
  id:                   string
  traffic_id:           string
  type:                 'source' | 'sink' | 'secret' | 'network' | 'auth' | 'library' | string
  name:                 string
  attack:               string
  description:          string
  confidence:           'high' | 'medium' | 'low'
  score:                number
  likely_false_positive: boolean
  source_url:           string
  line:                 number
  snippet:              string
  source:               'python' | 'jsanalyziz'
  tainted?:             boolean
  preview?:             string       // secret preview
  endpoint?:            string
  method?:              string       // HTTP method for endpoint-type findings
  has_auth?:            boolean      // auth header detected nearby
  sensitive?:           boolean      // path matches sensitive keywords
  version?:             string
  raw?:                 Record<string, unknown>
}

interface JSStatus {
  js_analysis_enabled: boolean
  jsanalyziz_bridge:   boolean
  jsanalyziz_url:      string
  score_threshold:     number
  total_findings:      number
}

// ── Constants ─────────────────────────────────────────────────────────────

const TYPE_META: Record<string, { label: string; icon: React.ReactNode; colour: string }> = {
  source:      { label: 'Source',      icon: <Globe       size={12} />, colour: 'text-blue-400   border-blue-700   bg-blue-900/20' },
  sink:        { label: 'Sink',        icon: <Code2       size={12} />, colour: 'text-red-400    border-red-700    bg-red-900/20' },
  secret:      { label: 'Secret',      icon: <Key         size={12} />, colour: 'text-yellow-400 border-yellow-700 bg-yellow-900/20' },
  network:     { label: 'Network',     icon: <Globe       size={12} />, colour: 'text-cyan-400   border-cyan-700   bg-cyan-900/20' },
  auth:        { label: 'Auth',        icon: <Lock        size={12} />, colour: 'text-purple-400 border-purple-700 bg-purple-900/20' },
  library:     { label: 'Library',     icon: <Cpu         size={12} />, colour: 'text-slate-400  border-slate-600  bg-slate-800/60' },
  endpoint:    { label: 'Endpoint',    icon: <Route       size={12} />, colour: 'text-green-400  border-green-700  bg-green-900/20' },
  obfuscation: { label: 'Obfuscation', icon: <PackageOpen size={12} />, colour: 'text-amber-400  border-amber-700  bg-amber-900/20' },
}

const TYPE_ORDER = ['sink', 'secret', 'endpoint', 'source', 'network', 'auth', 'library', 'obfuscation']

// HTTP method colour mapping for the endpoints table
const METHOD_COLOUR: Record<string, string> = {
  GET:    'text-green-400  bg-green-900/30  border-green-700',
  POST:   'text-blue-400   bg-blue-900/30   border-blue-700',
  PUT:    'text-amber-400  bg-amber-900/30  border-amber-700',
  PATCH:  'text-purple-400 bg-purple-900/30 border-purple-700',
  DELETE: 'text-red-400    bg-red-900/30    border-red-700',
  '?':    'text-slate-400  bg-slate-800/60  border-slate-600',
}

function TypeBadge({ type }: { type: string }) {
  const meta = TYPE_META[type] ?? { label: type, icon: null, colour: 'badge-info' }
  return (
    <span className={`inline-flex items-center gap-1 text-xs px-1.5 py-0.5 rounded border font-mono ${meta.colour}`}>
      {meta.icon}{meta.label}
    </span>
  )
}

function ScoreBar({ score }: { score: number }) {
  const colour = score >= 70 ? 'bg-red-500' : score >= 35 ? 'bg-amber-500' : 'bg-blue-500'
  return (
    <div className="score-bar-wrap">
      <div className={`score-bar-fill ${colour}`} style={{ width: `${score}%` }} />
    </div>
  )
}

function SourceBadge({ source }: { source: string }) {
  return (
    <span className={`text-xs px-1.5 py-0.5 rounded font-mono ${
      source === 'jsanalyziz'
        ? 'text-green-400 bg-green-900/20 border border-green-700'
        : 'text-slate-400 bg-slate-800 border border-slate-600'
    }`}>
      {source === 'jsanalyziz' ? '⬡ AST' : '⬡ regex'}
    </span>
  )
}

function MethodBadge({ method }: { method: string }) {
  const cls = METHOD_COLOUR[method?.toUpperCase()] ?? METHOD_COLOUR['?']
  return (
    <span className={`inline-block text-xs font-mono px-1.5 py-0.5 rounded border w-14 text-center shrink-0 ${cls}`}>
      {method || '?'}
    </span>
  )
}

// ── Endpoints table (shown when typeFilter === 'endpoint') ─────────────────

interface EndpointsTableProps { findings: JSFinding[] }

function EndpointsTable({ findings }: EndpointsTableProps) {
  const [expanded, setExpanded] = useState<string | null>(null)
  const [methodFilter, setMethodFilter] = useState('')
  const [hideAuth, setHideAuth]         = useState(false)   // show only unauthenticated
  const [searchText, setSearchText]     = useState('')

  const endpoints = useMemo(() => {
    let items = findings.filter(f => f.type === 'endpoint')
    if (methodFilter) items = items.filter(f => (f.method ?? '?') === methodFilter)
    if (hideAuth)     items = items.filter(f => !f.has_auth)
    if (searchText) {
      const q = searchText.toLowerCase()
      items = items.filter(f =>
        (f.endpoint ?? f.name).toLowerCase().includes(q) ||
        f.source_url.toLowerCase().includes(q)
      )
    }
    return items
  }, [findings, methodFilter, hideAuth, searchText])

  const methods = useMemo(() => {
    const s = new Set(findings.filter(f => f.type === 'endpoint').map(f => f.method ?? '?'))
    return [...s].sort()
  }, [findings])

  const noAuth  = findings.filter(f => f.type === 'endpoint' && !f.has_auth).length
  const sensit  = findings.filter(f => f.type === 'endpoint' && f.sensitive).length

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Stats bar */}
      <div className="flex items-center gap-4 px-4 py-2 border-b border-border shrink-0 text-xs text-muted">
        <span><span className="text-white font-mono">{findings.filter(f => f.type === 'endpoint').length}</span> endpoints total</span>
        <span className="text-red-400"><ShieldOff size={11} className="inline mr-1" />{noAuth} unauthenticated</span>
        <span className="text-amber-400"><AlertTriangle size={11} className="inline mr-1" />{sensit} sensitive paths</span>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2 px-4 py-2 border-b border-border shrink-0">
        <input
          value={searchText}
          onChange={e => setSearchText(e.target.value)}
          placeholder="Filter endpoint / file…"
          className="filter-input flex-1 min-w-[200px]"
        />
        <select value={methodFilter} onChange={e => setMethodFilter(e.target.value)} className="filter-input w-24">
          <option value="">All methods</option>
          {methods.map(m => <option key={m} value={m}>{m}</option>)}
        </select>
        <label className="flex items-center gap-1.5 text-xs text-muted cursor-pointer select-none">
          <input type="checkbox" checked={hideAuth} onChange={e => setHideAuth(e.target.checked)} className="accent-accent" />
          No auth only
        </label>
      </div>

      {/* Table */}
      <div className="flex-1 overflow-auto">
        <table className="w-full text-xs border-collapse">
          <thead className="sticky top-0 z-10" style={{ background: 'var(--color-surface)' }}>
            <tr className="text-left text-muted border-b border-border">
              <th className="px-4 py-2 w-16">Method</th>
              <th className="px-4 py-2">Endpoint</th>
              <th className="px-4 py-2 w-20 text-center">Auth</th>
              <th className="px-4 py-2 w-24 text-center">Sensitive</th>
              <th className="px-4 py-2">Source file</th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: 'var(--color-border)' }}>
            {endpoints.map(f => {
              const method    = f.method ?? '?'
              const hasAuth   = f.has_auth ?? false
              const sensitive = f.sensitive ?? false
              const epUrl     = f.endpoint ?? f.name
              const open      = expanded === f.id
              const fromSM    = (f.raw as any)?.from_sourcemap === true

              return (
                <React.Fragment key={f.id}>
                  <tr
                    className="table-row-hover cursor-pointer"
                    onClick={() => setExpanded(p => p === f.id ? null : f.id)}
                  >
                    <td className="px-4 py-2.5">
                      <MethodBadge method={method} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-white max-w-xs truncate">
                      <span className={sensitive ? 'text-amber-300' : ''}>{epUrl}</span>
                      {fromSM && <span className="ml-1.5 text-xs text-indigo-400 border border-indigo-700 bg-indigo-900/20 px-1 py-0.5 rounded">sourcemap</span>}
                    </td>
                    <td className="px-4 py-2.5 text-center">
                      {hasAuth
                        ? <ShieldCheck size={14} className="mx-auto text-green-400" />
                        : <ShieldOff   size={14} className="mx-auto text-red-400" />}
                    </td>
                    <td className="px-4 py-2.5 text-center">
                      {sensitive
                        ? <AlertTriangle size={14} className="mx-auto text-amber-400" />
                        : <span className="text-muted">—</span>}
                    </td>
                    <td className="px-4 py-2.5 text-muted truncate max-w-[280px]">
                      {f.source_url}{f.line > 0 ? `:${f.line}` : ''}
                    </td>
                  </tr>
                  {open && f.snippet && (
                    <tr style={{ background: 'var(--color-surface)' }}>
                      <td colSpan={5} className="px-4 pb-3 pt-1 pl-20">
                        <pre className="text-xs rounded p-2 overflow-auto font-mono leading-5"
                             style={{ background: 'var(--color-bg)', color: '#a0aec0' }}>
                          {f.snippet}
                        </pre>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              )
            })}
            {endpoints.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-12 text-center text-muted">
                  No endpoints found{hideAuth ? ' without auth' : ''}
                  {searchText ? ` matching "${searchText}"` : ''}.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

// ── Main component ─────────────────────────────────────────────────────────

interface Props {
  jsFindings: JSFinding[]
}

export default function JSAnalysis({ jsFindings: liveFindings }: Props) {
  const [status,       setStatus]       = useState<JSStatus | null>(null)
  const [expanded,     setExpanded]     = useState<string | null>(null)
  const [typeFilter,   setTypeFilter]   = useState<string>('')
  const [hideLP,       setHideLP]       = useState<boolean>(true)
  const [minScore,     setMinScore]     = useState<number>(0)
  const [searchText,   setSearchText]   = useState<string>('')
  const [sourceFilter, setSourceFilter] = useState<string>('')
  const [threshold,    setThreshold]    = useState<number>(25)
  const [savingThr,    setSavingThr]    = useState<boolean>(false)

  const fetchStatus = useCallback(async () => {
    try {
      const s = await api.get<JSStatus>('/js/status')
      setStatus(s)
      setThreshold(s.score_threshold)
    } catch { /* backend not ready */ }
  }, [])

  useEffect(() => { fetchStatus() }, [fetchStatus])

  // Combine live WS findings with any already in state (show latest first)
  const allFindings = useMemo(() => {
    // Sort by score descending
    return [...liveFindings].sort((a, b) => b.score - a.score)
  }, [liveFindings])

  const filtered = useMemo(() => {
    let items = allFindings
    if (typeFilter)   items = items.filter(f => f.type === typeFilter)
    if (hideLP)       items = items.filter(f => !f.likely_false_positive)
    if (minScore > 0) items = items.filter(f => f.score >= minScore)
    if (sourceFilter) items = items.filter(f => f.source === sourceFilter)
    if (searchText) {
      const q = searchText.toLowerCase()
      items = items.filter(f =>
        f.name.toLowerCase().includes(q)        ||
        f.attack.toLowerCase().includes(q)      ||
        f.description.toLowerCase().includes(q) ||
        f.source_url.toLowerCase().includes(q)
      )
    }
    return items
  }, [allFindings, typeFilter, hideLP, minScore, sourceFilter, searchText])

  // Category counts for the tab bar
  const counts = useMemo(() => {
    const c: Record<string, number> = {}
    for (const f of allFindings) {
      if (!f.likely_false_positive) c[f.type] = (c[f.type] ?? 0) + 1
    }
    return c
  }, [allFindings])

  const highCount = allFindings.filter(f => f.confidence === 'high' && !f.likely_false_positive).length

  const toggle = (id: string) => setExpanded(p => p === id ? null : id)

  const saveThreshold = async () => {
    setSavingThr(true)
    try {
      await api.post('/js/threshold', { threshold })
      await fetchStatus()
    } finally { setSavingThr(false) }
  }

  return (
    <div className="flex flex-col h-full overflow-hidden">

      {/* ── Status bar ──────────────────────────────────────────────────── */}
      <div className="flex flex-wrap items-center gap-3 px-4 py-2 border-b border-border shrink-0 text-xs">

        {/* JSAnalyziz bridge status */}
        {status && (
          <div className="flex items-center gap-1.5">
            <span className={`w-2 h-2 rounded-full ${status.jsanalyziz_bridge ? 'bg-success animate-pulse' : 'bg-muted'}`} />
            <span className="text-muted">
              JSAnalyziz bridge {status.jsanalyziz_bridge ? 'connected (AST)' : 'offline (regex only)'}
            </span>
            {!status.jsanalyziz_bridge && (
              <span className="text-muted">
                — start with: <code className="text-accent">cd /home/kali/JSAnalyziz && npm run serve</code>
              </span>
            )}
          </div>
        )}

        <span className="ml-auto text-muted">{highCount} high · {filtered.length} shown</span>

        <button onClick={fetchStatus} className="text-muted hover:text-white transition-colors">
          <RefreshCw size={12} />
        </button>
      </div>

      {/* ── Controls ────────────────────────────────────────────────────── */}
      <div className="flex flex-wrap items-center gap-2 px-4 py-2 border-b border-border shrink-0">

        {/* Type tabs */}
        <div className="flex gap-0.5 mr-2">
          <button
            onClick={() => setTypeFilter('')}
            className={`px-2 py-1 rounded text-xs transition-colors ${typeFilter === '' ? 'bg-accent/20 text-accent' : 'text-muted hover:text-white'}`}
          >
            All ({allFindings.filter(f => !f.likely_false_positive).length})
          </button>
          {TYPE_ORDER.map(t => (
            <button
              key={t}
              onClick={() => setTypeFilter(p => p === t ? '' : t)}
              className={`px-2 py-1 rounded text-xs transition-colors ${typeFilter === t ? 'bg-accent/20 text-accent' : 'text-muted hover:text-white'}`}
            >
              {TYPE_META[t]?.label ?? t} {counts[t] ? `(${counts[t]})` : ''}
            </button>
          ))}
        </div>

        {/* Search */}
        <input
          value={searchText}
          onChange={e => setSearchText(e.target.value)}
          placeholder="Search name / attack / URL…"
          className="filter-input flex-1 min-w-[180px]"
        />

        {/* Source filter */}
        <select value={sourceFilter} onChange={e => setSourceFilter(e.target.value)}
                className="filter-input w-32">
          <option value="">All sources</option>
          <option value="python">Regex</option>
          <option value="jsanalyziz">AST</option>
        </select>

        {/* Score filter */}
        <div className="flex items-center gap-1.5">
          <span className="text-xs text-muted">Min score</span>
          <input
            type="range" min={0} max={100} step={5} value={minScore}
            onChange={e => setMinScore(Number(e.target.value))}
            className="w-20 accent-accent"
          />
          <span className="text-xs font-mono w-5">{minScore}</span>
        </div>

        {/* Hide false positives */}
        <label className="flex items-center gap-1.5 text-xs text-muted cursor-pointer select-none">
          <input type="checkbox" checked={hideLP}
                 onChange={e => setHideLP(e.target.checked)}
                 className="accent-accent" />
          Hide FPs
        </label>
      </div>

      {/* ── Settings strip ──────────────────────────────────────────────── */}
      <div className="flex items-center gap-3 px-4 py-1.5 border-b border-border/50 shrink-0 bg-surface/40 text-xs">
        <Info size={11} className="text-muted shrink-0" />
        <span className="text-muted">FP threshold (global):</span>
        <input
          type="number" min={0} max={100} value={threshold}
          onChange={e => setThreshold(Number(e.target.value))}
          className="filter-input w-14 text-center"
        />
        <button
          onClick={saveThreshold}
          disabled={savingThr}
          className="px-2 py-0.5 bg-accent/20 hover:bg-accent/40 text-accent rounded transition-colors disabled:opacity-50"
        >
          {savingThr ? 'Saving…' : 'Apply'}
        </button>
        <span className="text-muted">Findings below this score are marked as false positives.</span>
      </div>

      {/* ── Endpoints tab (specialised table view) ──────────────────────── */}
      {typeFilter === 'endpoint' && (
        <div className="flex-1 overflow-hidden">
          <EndpointsTable findings={allFindings} />
        </div>
      )}

      {/* ── Findings list (all other tabs) ──────────────────────────────── */}
      {typeFilter !== 'endpoint' && (
      <div className="flex-1 overflow-auto divide-y" style={{ borderColor: 'var(--color-border)' }}>
        {filtered.map(f => {
          const open = expanded === f.id
          return (
            <div key={f.id} className="table-row-hover">
              <button
                onClick={() => toggle(f.id)}
                className="w-full flex items-start gap-3 px-4 py-3 text-left"
              >
                <span className="mt-0.5 text-muted shrink-0">
                  {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                </span>

                {/* Score bar */}
                <div className="flex flex-col items-center gap-1 shrink-0 mt-0.5">
                  <ScoreBar score={f.score} />
                  <span className="text-xs font-mono text-muted">{f.score}</span>
                </div>

                <div className="flex-1 min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <TypeBadge type={f.type} />
                    <ConfidenceBadge value={f.confidence} />
                    <SourceBadge source={f.source} />
                    <span className="text-sm font-semibold text-white">{f.name}</span>
                    {f.tainted && (
                      <span className="text-xs text-red-400 border border-red-700 bg-red-900/20 px-1.5 py-0.5 rounded">
                        tainted
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-muted">{f.attack}</p>
                  <p className="text-xs font-mono truncate" style={{ color: 'var(--color-muted)' }}>
                    {f.source_url}{f.line > 0 ? `:${f.line}` : ''}
                  </p>
                </div>
              </button>

              {open && (
                <div className="px-4 pb-4 pl-12 space-y-3">
                  {/* Description */}
                  <p className="text-xs text-gray-300">{f.description}</p>

                  {/* Secret preview */}
                  {f.preview && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">Credential Preview</p>
                      <code className="text-xs text-yellow-300 bg-yellow-900/20 px-2 py-1 rounded">
                        {f.preview}
                      </code>
                    </div>
                  )}

                  {/* Endpoint */}
                  {f.endpoint && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">Endpoint</p>
                      <code className="text-xs text-cyan-300">{f.endpoint}</code>
                    </div>
                  )}

                  {/* Version */}
                  {f.version && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">Detected Version</p>
                      <code className="text-xs text-white">{f.version}</code>
                    </div>
                  )}

                  {/* Code snippet */}
                  {f.snippet && (
                    <div>
                      <p className="text-xs text-muted uppercase mb-1">
                        Code Snippet {f.line > 0 && <span>(line {f.line})</span>}
                      </p>
                      <pre className="text-xs rounded p-3 overflow-auto whitespace-pre font-mono leading-5"
                           style={{ background: 'var(--color-surface)', color: '#a0aec0' }}>
                        {f.snippet}
                      </pre>
                    </div>
                  )}

                  {/* Raw JSAnalyziz data (debug) */}
                  {f.source === 'jsanalyziz' && f.raw && (
                    <details className="text-xs">
                      <summary className="text-muted cursor-pointer">Raw JSAnalyziz descriptor</summary>
                      <pre className="mt-1 p-2 rounded overflow-auto text-gray-400 font-mono"
                           style={{ background: 'var(--color-surface)' }}>
                        {JSON.stringify(f.raw, null, 2)}
                      </pre>
                    </details>
                  )}
                </div>
              )}
            </div>
          )
        })}

        {filtered.length === 0 && (
          <div className="flex flex-col items-center justify-center h-48 gap-3">
            <Code2 size={32} className="text-muted opacity-40" />
            <p className="text-muted text-sm">
              {liveFindings.length === 0
                ? 'No JS findings yet. Browse through Burp to analyse JavaScript files automatically.'
                : hideLP
                  ? 'All findings are below the FP threshold. Try unchecking "Hide FPs" or lowering the Min Score slider.'
                  : 'No findings match your current filters.'}
            </p>
            {liveFindings.length > 0 && hideLP && (
              <button
                onClick={() => setHideLP(false)}
                className="text-xs text-accent hover:underline"
              >
                Show all including likely false positives ({liveFindings.length})
              </button>
            )}
          </div>
        )}
      </div>
      )}
    </div>
  )
}

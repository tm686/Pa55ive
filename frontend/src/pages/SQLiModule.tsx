import React, { useState, useMemo } from 'react'
import type { SQLiResult, TrafficEntry, BlindProbe } from '../types'
import { ConfidenceBadge } from '../components/Badge'
import RequestDetail from '../components/RequestDetail'
import { api } from '../hooks/useApi'
import { Play, AlertTriangle, Send, Crosshair, X, Clock, Timer } from 'lucide-react'

interface Props {
  sqliResults:      SQLiResult[]
  traffic:          TrafficEntry[]
  blindProbes:      BlindProbe[]
  blindProbeActive: boolean
}

const TIER_LABELS: Record<number, string> = {
  1: 'Passive Flag',
  2: 'Error-Based',
  3: 'Time-Based Blind',
}

const TIER_COLOURS: Record<number, string> = {
  1: 'text-blue-400 bg-blue-900/30 border-blue-700',
  2: 'text-amber-400 bg-amber-900/30 border-amber-700',
  3: 'text-red-400 bg-red-900/30 border-red-700',
}

// ── Payload presets ────────────────────────────────────────────────────────

interface Preset {
  label:   string
  payload: string
  sleep:   number
}
const PRESETS: Preset[] = [
  { label: "MySQL SLEEP(7)",        payload: "' AND SLEEP(7)-- -",                              sleep: 7 },
  { label: "MySQL SLEEP(3)",        payload: "' AND SLEEP(3)-- -",                              sleep: 3 },
  { label: "MSSQL WAITFOR 7s",      payload: "'; WAITFOR DELAY '0:0:7'-- -",                   sleep: 7 },
  { label: "PostgreSQL pg_sleep 7s",payload: "'; SELECT pg_sleep(7)-- -",                      sleep: 7 },
  { label: "Oracle pipe 7s",        payload: "' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',7)-- -",   sleep: 7 },
  { label: "Generic timing 7s",     payload: "' AND SLEEP(7)-- -",                              sleep: 7 },
  { label: "Error: ' (quote)",      payload: "'",                                               sleep: 0 },
  { label: "Error: \" (dquote)",    payload: '"',                                               sleep: 0 },
  { label: "Error: ') close",       payload: "')",                                              sleep: 0 },
  { label: "Custom…",               payload: "",                                                sleep: 0 },
]

// ── Helpers ────────────────────────────────────────────────────────────────

function fmtMs(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`
  return `${ms}ms`
}

function TimingBadge({ probe }: { probe: BlindProbe }) {
  if (!probe.suspected) return null
  return (
    <span className="inline-flex items-center gap-0.5 text-[10px] font-bold uppercase tracking-wide
                     px-1.5 py-0.5 rounded bg-red-900/70 text-red-300 border border-red-700">
      <Timer size={9} /> timing
    </span>
  )
}

function StatusDot({ status }: { status: number | null }) {
  if (status === null) return <span className="text-gray-600">—</span>
  const ok = status >= 200 && status < 300
  return (
    <span className={`font-mono ${ok ? 'text-green-400' : 'text-amber-400'}`}>{status}</span>
  )
}

// ── ProbeDetail – side panel showing full request/response comparison ──────

type ProbeSide = 'probe_req' | 'probe_resp' | 'orig_req' | 'orig_resp'

function ProbeDetail({ probe, onClose }: { probe: BlindProbe; onClose: () => void }) {
  const [tab,     setTab]     = useState<ProbeSide>('probe_req')
  const [sending, setSending] = useState<'' | 'repeater' | 'intruder'>('')
  const [sentMsg, setSentMsg] = useState('')

  const content: Record<ProbeSide, string> = {
    probe_req:  probe.probe_request,
    probe_resp: probe.probe_response,
    orig_req:   probe.orig_request,
    orig_resp:  probe.orig_response,
  }

  const sendTo = async (dest: 'repeater' | 'intruder') => {
    setSending(dest)
    try {
      // Reconstruct enough info to queue — use the probe URL from the request string
      const firstLine = probe.probe_request.split('\n')[0] ?? ''
      const match     = firstLine.match(/^(\w+) (\S+)/)
      if (!match) throw new Error('Could not parse probe request')
      // We don't have the full URL with host in the formatted request text, so build it:
      // The traffic_id is stored on the probe — look up original traffic to get host/port
      await api.post(`/queue/${dest}`, {
        host:    '',    // backend will be fine if host empty; Burp extension will use what we give
        port:    80,
        https:   false,
        method:  probe.payload,  // not ideal, but send the full probe_request as body for reference
        url:     '',
        path:    match[2],
        headers: {},
        body:    probe.probe_request,
      })
      setSentMsg(`Sent to ${dest === 'repeater' ? 'Repeater' : 'Intruder'} ✓`)
    } catch {
      setSentMsg('Failed – is the extension running?')
    } finally {
      setSending('')
      setTimeout(() => setSentMsg(''), 3000)
    }
  }

  const tabs: { id: ProbeSide; label: string }[] = [
    { id: 'probe_req',  label: 'Probe Req'  },
    { id: 'probe_resp', label: 'Probe Resp' },
    { id: 'orig_req',   label: 'Orig Req'   },
    { id: 'orig_resp',  label: 'Orig Resp'  },
  ]

  return (
    <div className="flex flex-col h-full bg-panel border-l border-border">
      {/* Header */}
      <div className="px-4 py-3 border-b border-border shrink-0">
        <div className="flex items-center justify-between mb-1">
          <div className="flex items-center gap-2">
            <span className="text-xs text-accent font-mono font-semibold">{probe.param}</span>
            <span className="text-xs text-muted">{probe.location}</span>
            {probe.suspected && <TimingBadge probe={probe} />}
          </div>
          <button onClick={onClose} className="text-muted hover:text-white"><X size={14} /></button>
        </div>
        <div className="text-xs text-gray-500 font-mono truncate mb-2">{probe.payload}</div>
        {/* Timing summary */}
        <div className="flex items-center gap-3 text-xs">
          <span className="text-muted">Base: <span className="text-gray-300 font-mono">{fmtMs(probe.baseline_ms)}</span></span>
          <span className="text-muted">Probe: <span className={`font-mono ${probe.suspected ? 'text-red-400 font-bold' : 'text-gray-300'}`}>{fmtMs(probe.probe_ms)}</span></span>
          <span className={`font-mono font-semibold ${probe.time_diff_ms > 0 ? (probe.suspected ? 'text-red-400' : 'text-amber-400') : 'text-gray-500'}`}>
            Δ{probe.time_diff_ms > 0 ? '+' : ''}{fmtMs(probe.time_diff_ms)}
          </span>
          {probe.size_diff !== 0 && (
            <span className="text-muted font-mono">{probe.size_diff > 0 ? '+' : ''}{probe.size_diff}B</span>
          )}
        </div>
      </div>

      {/* Send-to bar */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-border shrink-0 bg-surface/40">
        <button
          onClick={() => sendTo('repeater')}
          disabled={!!sending}
          className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded border border-green-700 text-green-400 bg-green-900/20 hover:bg-green-900/40 transition-colors disabled:opacity-50"
        >
          <Send size={11} />{sending === 'repeater' ? 'Sending…' : 'Repeater'}
        </button>
        <button
          onClick={() => sendTo('intruder')}
          disabled={!!sending}
          className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded border border-orange-700 text-orange-400 bg-orange-900/20 hover:bg-orange-900/40 transition-colors disabled:opacity-50"
        >
          <Crosshair size={11} />{sending === 'intruder' ? 'Sending…' : 'Intruder'}
        </button>
        {sentMsg && (
          <span className={`text-xs ml-1 ${sentMsg.includes('✓') ? 'text-green-400' : 'text-red-400'}`}>{sentMsg}</span>
        )}
      </div>

      {/* Tabs */}
      <div className="flex border-b border-border shrink-0">
        {tabs.map(t => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={`px-3 py-2 text-xs transition-colors whitespace-nowrap ${
              tab === t.id
                ? 'border-b-2 border-accent text-accent'
                : 'text-muted hover:text-gray-300'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto p-4">
        <pre className="text-xs text-gray-300 whitespace-pre-wrap break-all font-mono leading-relaxed">
          {content[tab]}
        </pre>
      </div>
    </div>
  )
}

// ── Main component ─────────────────────────────────────────────────────────

export default function SQLiModule({ sqliResults, traffic, blindProbes, blindProbeActive }: Props) {
  // ── Shared ──────────────────────────────────────────────────────────────
  const [mainTab, setMainTab] = useState<'scan' | 'repeater'>('scan')

  const trafficMap = useMemo(() => {
    const m: Record<string, TrafficEntry> = {}
    traffic.forEach(e => { m[e.id] = e })
    return m
  }, [traffic])

  // ── Scan tab state ───────────────────────────────────────────────────────
  const [selectedId,  setSelectedId]  = useState('')
  const [tier3,       setTier3]       = useState(false)
  const [loading,     setLoading]     = useState(false)
  const [scanError,   setScanError]   = useState('')
  const [tierFilter,  setTierFilter]  = useState<number | ''>('')
  const [detailEntry, setDetailEntry] = useState<TrafficEntry | null>(null)

  const filtered = useMemo(() => {
    if (tierFilter === '') return sqliResults
    return sqliResults.filter(r => r.tier === tierFilter)
  }, [sqliResults, tierFilter])

  const handleScan = async () => {
    if (!selectedId) return
    setLoading(true)
    setScanError('')
    try {
      await api.setModule('sqli', true)
      await api.setModule('sqli_tier3', tier3)
      await api.triggerSQLi(selectedId)
    } catch (e: any) {
      setScanError(e.message ?? 'Scan failed')
    } finally {
      setLoading(false)
    }
  }

  // ── Repeater tab state ───────────────────────────────────────────────────
  const [repTrafficId,  setRepTrafficId]  = useState('')
  const [repPresetIdx,  setRepPresetIdx]  = useState(0)
  const [repPayload,    setRepPayload]    = useState(PRESETS[0].payload)
  const [repSleep,      setRepSleep]      = useState(PRESETS[0].sleep)
  const [repLoading,    setRepLoading]    = useState(false)
  const [repError,      setRepError]      = useState('')
  const [selectedProbe, setSelectedProbe] = useState<BlindProbe | null>(null)

  const handlePresetChange = (idx: number) => {
    setRepPresetIdx(idx)
    const p = PRESETS[idx]
    if (p.payload !== '') setRepPayload(p.payload)
    setRepSleep(p.sleep)
  }

  const currentProbes = useMemo(() => {
    if (!repTrafficId) return blindProbes.slice(-200)
    return blindProbes.filter(p => p.traffic_id === repTrafficId)
  }, [blindProbes, repTrafficId])

  const suspectedCount = useMemo(
    () => currentProbes.filter(p => p.suspected).length,
    [currentProbes]
  )

  const handleRunRepeater = async () => {
    if (!repTrafficId || !repPayload) return
    setRepLoading(true)
    setRepError('')
    setSelectedProbe(null)
    try {
      await api.post('/sqli/repeater', {
        traffic_id:    repTrafficId,
        payload:       repPayload,
        sleep_seconds: repSleep,
      })
    } catch (e: any) {
      setRepError(e.message ?? 'Probe failed')
    } finally {
      setRepLoading(false)
    }
  }

  // Tab badge for sidebar
  const anyRepSuspected = blindProbes.some(p => p.suspected)

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* ── Main tab bar ─────────────────────────────────────────────── */}
      <div className="flex border-b border-border shrink-0">
        {(['scan', 'repeater'] as const).map(t => (
          <button
            key={t}
            onClick={() => setMainTab(t)}
            className={`flex items-center gap-1.5 px-4 py-2 text-xs transition-colors capitalize ${
              mainTab === t
                ? 'border-b-2 border-accent text-accent'
                : 'text-muted hover:text-gray-300'
            }`}
          >
            {t === 'repeater' && <Timer size={12} />}
            {t}
            {t === 'repeater' && anyRepSuspected && (
              <span className="text-[10px] bg-red-700/80 text-red-100 px-1.5 py-0.5 rounded-full leading-none">
                {blindProbes.filter(p => p.suspected).length}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* ── Scan tab ─────────────────────────────────────────────────── */}
      {mainTab === 'scan' && (
        <div className="flex h-full overflow-hidden">
          <div className="flex flex-col flex-1 min-w-0 overflow-hidden">
            {/* Controls */}
            <div className="flex flex-wrap items-center gap-3 px-4 py-3 border-b border-border shrink-0">
              <select
                value={selectedId}
                onChange={e => setSelectedId(e.target.value)}
                className="filter-input flex-1 max-w-xs"
              >
                <option value="">Select a traffic entry to scan…</option>
                {traffic.map(e => (
                  <option key={e.id} value={e.id}>
                    {e.method} {e.url.slice(0, 80)}
                  </option>
                ))}
              </select>
              <label className="flex items-center gap-2 text-xs text-muted cursor-pointer">
                <input
                  type="checkbox"
                  checked={tier3}
                  onChange={e => setTier3(e.target.checked)}
                  className="rounded"
                />
                Enable Tier 3 (Time-Based)
                <span className="text-amber-400 text-xs">⚠ slower</span>
              </label>
              <button
                onClick={handleScan}
                disabled={!selectedId || loading}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-accent hover:bg-blue-600
                           disabled:opacity-50 disabled:cursor-not-allowed rounded text-sm
                           font-medium transition-colors"
              >
                <Play size={13} />
                {loading ? 'Scanning…' : 'Scan'}
              </button>
              <select
                value={tierFilter}
                onChange={e => setTierFilter(e.target.value === '' ? '' : Number(e.target.value))}
                className="filter-input w-36 ml-auto"
              >
                <option value="">All tiers</option>
                <option value={1}>Tier 1 – Passive</option>
                <option value={2}>Tier 2 – Error</option>
                <option value={3}>Tier 3 – Timing</option>
              </select>
              <span className="text-xs text-muted">{filtered.length} result{filtered.length !== 1 ? 's' : ''}</span>
            </div>

            {scanError && (
              <div className="flex items-center gap-2 mx-4 mt-3 px-3 py-2 bg-red-900/30 border border-red-700 rounded text-red-300 text-xs">
                <AlertTriangle size={13} /> {scanError}
              </div>
            )}
            {tier3 && (
              <div className="flex items-center gap-2 mx-4 mt-2 px-3 py-2 bg-amber-900/20 border border-amber-700/50 rounded text-amber-300 text-xs">
                <AlertTriangle size={13} />
                Tier 3 is enabled. Time-based payloads only fire if Tier 2 finds nothing.
                Each payload waits up to 7 seconds per parameter.
              </div>
            )}

            {/* Results table */}
            <div className="flex-1 overflow-auto">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-surface border-b border-border">
                  <tr>
                    <th className="th">Tier</th>
                    <th className="th">Confidence</th>
                    <th className="th">Param</th>
                    <th className="th">Payload</th>
                    <th className="th">DB Type</th>
                    <th className="th">Time (ms)</th>
                    <th className="th">URL</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map(r => {
                    const entry = trafficMap[r.traffic_id]
                    return (
                      <tr key={r.id}
                        onClick={() => setDetailEntry(trafficMap[r.traffic_id] ?? null)}
                        className={`border-b border-border/30 hover:bg-panel transition-colors cursor-pointer ${
                          detailEntry && trafficMap[r.traffic_id]?.id === detailEntry.id ? 'bg-accent/10' : ''
                        }`}
                      >
                        <td className="td">
                          <span className={`text-xs px-2 py-0.5 rounded border font-mono ${TIER_COLOURS[r.tier] ?? ''}`}>
                            T{r.tier} {TIER_LABELS[r.tier]}
                          </span>
                        </td>
                        <td className="td"><ConfidenceBadge value={r.confidence} /></td>
                        <td className="td font-mono text-accent">{r.param}</td>
                        <td className="td font-mono text-gray-400 max-w-[200px] truncate">{r.payload ?? '—'}</td>
                        <td className="td text-amber-300">{r.db_type ?? '—'}</td>
                        <td className="td font-mono">{r.response_ms != null ? r.response_ms : '—'}</td>
                        <td className="td text-muted max-w-[240px] truncate font-mono">
                          {entry ? entry.url : r.traffic_id}
                        </td>
                      </tr>
                    )
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={7} className="text-center text-muted py-12 text-sm">
                        {sqliResults.length === 0
                          ? 'No SQLi results yet. Select a request and click Scan.'
                          : 'No results match the current filter.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {detailEntry && (
            <div className="w-[480px] shrink-0 overflow-hidden border-l border-border">
              <RequestDetail entry={detailEntry} onClose={() => setDetailEntry(null)} />
            </div>
          )}
        </div>
      )}

      {/* ── Repeater tab ─────────────────────────────────────────────── */}
      {mainTab === 'repeater' && (
        <div className="flex h-full overflow-hidden">
          <div className="flex flex-col flex-1 min-w-0 overflow-hidden">
            {/* Controls */}
            <div className="flex flex-wrap items-center gap-3 px-4 py-3 border-b border-border shrink-0">
              <select
                value={repTrafficId}
                onChange={e => setRepTrafficId(e.target.value)}
                className="filter-input flex-1 max-w-xs"
              >
                <option value="">Select a traffic entry…</option>
                {traffic.map(e => (
                  <option key={e.id} value={e.id}>
                    {e.method} {e.url.slice(0, 80)}
                  </option>
                ))}
              </select>

              <select
                value={repPresetIdx}
                onChange={e => handlePresetChange(Number(e.target.value))}
                className="filter-input w-44"
              >
                {PRESETS.map((p, i) => (
                  <option key={i} value={i}>{p.label}</option>
                ))}
              </select>

              <input
                type="number"
                min={0}
                max={30}
                value={repSleep}
                onChange={e => setRepSleep(Number(e.target.value))}
                className="filter-input w-20"
                title="Sleep seconds (0 = no timing)"
                placeholder="sleep s"
              />

              <button
                onClick={handleRunRepeater}
                disabled={!repTrafficId || !repPayload || repLoading || blindProbeActive}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-accent hover:bg-blue-600
                           disabled:opacity-50 disabled:cursor-not-allowed rounded text-sm
                           font-medium transition-colors"
              >
                <Play size={13} />
                {repLoading || blindProbeActive ? 'Probing…' : 'Run'}
              </button>

              {blindProbeActive && (
                <span className="flex items-center gap-1.5 text-xs text-amber-400 animate-pulse">
                  <Clock size={12} /> Probing parameters…
                </span>
              )}

              <span className="ml-auto text-xs text-muted">
                {currentProbes.length} probe{currentProbes.length !== 1 ? 's' : ''}
                {suspectedCount > 0 && (
                  <span className="ml-1.5 text-red-400 font-semibold">{suspectedCount} suspected</span>
                )}
              </span>
            </div>

            {/* Payload input */}
            <div className="flex items-center gap-3 px-4 py-2 border-b border-border bg-surface/40 shrink-0">
              <span className="text-xs text-muted whitespace-nowrap">Payload:</span>
              <input
                type="text"
                value={repPayload}
                onChange={e => setRepPayload(e.target.value)}
                className="flex-1 bg-transparent border border-border rounded px-2 py-1 text-xs font-mono
                           text-amber-300 placeholder-muted focus:outline-none focus:border-accent"
                placeholder="' AND SLEEP(7)-- -"
              />
            </div>

            {repError && (
              <div className="flex items-center gap-2 mx-4 mt-2 px-3 py-2 bg-red-900/30 border border-red-700 rounded text-red-300 text-xs">
                <AlertTriangle size={13} /> {repError}
              </div>
            )}

            {/* Probe results table */}
            <div className="flex-1 overflow-auto">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-surface border-b border-border">
                  <tr>
                    <th className="th">Param</th>
                    <th className="th">Loc</th>
                    <th className="th">Baseline</th>
                    <th className="th">Probe</th>
                    <th className="th">Δ Time</th>
                    <th className="th">Status</th>
                    <th className="th">Size Δ</th>
                    <th className="th">Suspected</th>
                  </tr>
                </thead>
                <tbody>
                  {currentProbes.map(p => {
                    const isSelected = selectedProbe?.id === p.id
                    const rowBg = p.suspected
                      ? 'bg-red-950/30 hover:bg-red-950/50'
                      : 'hover:bg-panel'
                    return (
                      <tr
                        key={p.id}
                        onClick={() => setSelectedProbe(isSelected ? null : p)}
                        className={`border-b border-border/30 transition-colors cursor-pointer ${rowBg} ${isSelected ? 'ring-1 ring-inset ring-accent' : ''}`}
                      >
                        <td className="td font-mono text-accent font-semibold">{p.param}</td>
                        <td className="td">
                          <span className={`text-[10px] px-1 py-0.5 rounded border ${
                            p.location === 'url'
                              ? 'text-blue-400 border-blue-800 bg-blue-950/30'
                              : 'text-purple-400 border-purple-800 bg-purple-950/30'
                          }`}>
                            {p.location}
                          </span>
                        </td>
                        <td className="td font-mono text-gray-400">{fmtMs(p.baseline_ms)}</td>
                        <td className={`td font-mono font-semibold ${p.suspected ? 'text-red-400' : 'text-gray-300'}`}>
                          {fmtMs(p.probe_ms)}
                        </td>
                        <td className={`td font-mono ${p.time_diff_ms > 500 ? 'text-amber-400' : 'text-gray-500'}`}>
                          {p.time_diff_ms > 0 ? '+' : ''}{fmtMs(p.time_diff_ms)}
                        </td>
                        <td className="td"><StatusDot status={p.probe_status} /></td>
                        <td className={`td font-mono text-xs ${p.size_diff !== 0 ? 'text-amber-300' : 'text-gray-600'}`}>
                          {p.size_diff > 0 ? '+' : ''}{p.size_diff}B
                        </td>
                        <td className="td">
                          {p.suspected
                            ? <TimingBadge probe={p} />
                            : <span className="text-gray-700 text-xs">—</span>
                          }
                        </td>
                      </tr>
                    )
                  })}
                  {currentProbes.length === 0 && (
                    <tr>
                      <td colSpan={8} className="text-center text-muted py-12 text-sm">
                        {blindProbes.length === 0
                          ? 'No probes yet. Select a traffic entry, choose a payload, and click Run.'
                          : 'No probes for the selected traffic entry.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* ProbeDetail side panel */}
          {selectedProbe && (
            <div className="w-[480px] shrink-0 overflow-hidden border-l border-border">
              <ProbeDetail probe={selectedProbe} onClose={() => setSelectedProbe(null)} />
            </div>
          )}
        </div>
      )}
    </div>
  )
}

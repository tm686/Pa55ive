import React, { useState, useMemo } from 'react'
import type { SQLiResult, TrafficEntry } from '../types'
import { ConfidenceBadge } from '../components/Badge'
import { api } from '../hooks/useApi'
import { Play, AlertTriangle } from 'lucide-react'

interface Props {
  sqliResults: SQLiResult[]
  traffic:     TrafficEntry[]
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

export default function SQLiModule({ sqliResults, traffic }: Props) {
  const [selectedId, setSelectedId] = useState('')
  const [tier3,      setTier3]      = useState(false)
  const [loading,    setLoading]    = useState(false)
  const [error,      setError]      = useState('')
  const [tierFilter, setTierFilter] = useState<number | ''>('')

  const trafficMap = useMemo(() => {
    const m: Record<string, TrafficEntry> = {}
    traffic.forEach(e => { m[e.id] = e })
    return m
  }, [traffic])

  const filtered = useMemo(() => {
    if (tierFilter === '') return sqliResults
    return sqliResults.filter(r => r.tier === tierFilter)
  }, [sqliResults, tierFilter])

  const handleScan = async () => {
    if (!selectedId) return
    setLoading(true)
    setError('')
    try {
      // Toggle tier 3 in module settings before scanning
      await api.setModule('sqli', true)
      await api.setModule('sqli_tier3', tier3)
      await api.triggerSQLi(selectedId)
    } catch (e: any) {
      setError(e.message ?? 'Scan failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex flex-col h-full overflow-hidden">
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

        {/* Tier filter */}
        <select value={tierFilter} onChange={e => setTierFilter(e.target.value === '' ? '' : Number(e.target.value))}
                className="filter-input w-36 ml-auto">
          <option value="">All tiers</option>
          <option value={1}>Tier 1 – Passive</option>
          <option value={2}>Tier 2 – Error</option>
          <option value={3}>Tier 3 – Timing</option>
        </select>

        <span className="text-xs text-muted">{filtered.length} result{filtered.length !== 1 ? 's' : ''}</span>
      </div>

      {error && (
        <div className="flex items-center gap-2 mx-4 mt-3 px-3 py-2 bg-red-900/30 border border-red-700 rounded text-red-300 text-xs">
          <AlertTriangle size={13} /> {error}
        </div>
      )}

      {/* Tier 3 warning */}
      {tier3 && (
        <div className="flex items-center gap-2 mx-4 mt-2 px-3 py-2 bg-amber-900/20 border border-amber-700/50 rounded text-amber-300 text-xs">
          <AlertTriangle size={13} />
          Tier 3 is enabled. Time-based payloads will only fire if Tier 2 finds nothing.
          Each payload waits up to 7 seconds per parameter per request.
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
                <tr key={r.id} className="border-b border-border/30 hover:bg-panel transition-colors">
                  <td className="td">
                    <span className={`text-xs px-2 py-0.5 rounded border font-mono ${TIER_COLOURS[r.tier] ?? ''}`}>
                      T{r.tier} {TIER_LABELS[r.tier]}
                    </span>
                  </td>
                  <td className="td"><ConfidenceBadge value={r.confidence} /></td>
                  <td className="td font-mono text-accent">{r.param}</td>
                  <td className="td font-mono text-gray-400 max-w-[200px] truncate">
                    {r.payload ?? '—'}
                  </td>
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
  )
}

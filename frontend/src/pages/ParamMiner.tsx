import React, { useState, useMemo, useEffect } from 'react'
import type { ParamResult, TrafficEntry } from '../types'
import type { ParamScanStatus } from '../components/Layout'
import { ConfidenceBadge } from '../components/Badge'
import RequestDetail from '../components/RequestDetail'
import { api } from '../hooks/useApi'
import { Play, AlertTriangle, ChevronDown, ChevronUp, RotateCcw, Zap, CheckCircle, Loader } from 'lucide-react'

interface Props {
  paramResults: ParamResult[]
  traffic:      TrafficEntry[]
  scanStatus:   ParamScanStatus | null
}

export default function ParamMiner({ paramResults, traffic, scanStatus }: Props) {
  const [selectedId,   setSelectedId]   = useState('')
  const [loading,      setLoading]      = useState(false)
  const [error,        setError]        = useState('')
  const [kindFilter,   setKindFilter]   = useState('')

  // Wordlist panel state
  const [showWordlist, setShowWordlist] = useState(false)
  const [customWords,  setCustomWords]  = useState('')
  const [mode,         setMode]         = useState('both')
  const [defaultInfo,  setDefaultInfo]  = useState<{params: number; headers: number} | null>(null)

  const [detailEntry,  setDetailEntry]  = useState<TrafficEntry | null>(null)

  // CeWL state
  const [cewlUrl,      setCewlUrl]      = useState('')
  const [cewlDepth,    setCewlDepth]    = useState(2)
  const [cewlMinLen,   setCewlMinLen]   = useState(5)
  const [cewlBin,      setCewlBin]      = useState('')
  const [cewlLoading,  setCewlLoading]  = useState(false)
  const [cewlMsg,      setCewlMsg]      = useState('')

  useEffect(() => {
    api.get<{params: number; headers: number}>('/params/wordlist-info')
      .then(r => setDefaultInfo(r))
      .catch(() => {})
  }, [])

  const trafficMap = useMemo(() => {
    const m: Record<string, TrafficEntry> = {}
    traffic.forEach(e => { m[e.id] = e })
    return m
  }, [traffic])

  const filtered = useMemo(() => {
    if (!kindFilter) return paramResults
    return paramResults.filter(r => r.kind === kindFilter)
  }, [paramResults, kindFilter])

  // Parse custom wordlist lines
  const customList = useMemo(() =>
    customWords.split('\n').map(w => w.trim()).filter(Boolean),
    [customWords]
  )

  const handleMine = async () => {
    if (!selectedId) return
    setLoading(true)
    setError('')
    try {
      await api.setModule('param_miner', true)
      await api.post('/params/mine', {
        traffic_id: selectedId,
        wordlist: customList.length > 0 ? customList : undefined,
        mode,
      })
    } catch (e: any) {
      setError(e.message ?? 'Param mining failed')
    } finally {
      setLoading(false)
    }
  }

  const runCewl = async () => {
    if (!cewlUrl) return
    setCewlLoading(true)
    setCewlMsg('')
    setError('')
    try {
      const r: any = await api.post('/params/cewl', {
        url: cewlUrl,
        depth: cewlDepth,
        min_word_length: cewlMinLen,
        binary_path: cewlBin.trim(),
      })
      setCustomWords(r.words.join('\n'))
      const methodLabel = r.method === 'cewl' ? 'CeWL binary' : 'Python scraper (no cewl binary)'
      setCewlMsg(`${methodLabel}: ${r.count} words from ${r.url}`)
    } catch (e: any) {
      setError(e.message ?? 'CeWL failed')
    } finally {
      setCewlLoading(false)
    }
  }

  const wordlistLabel = customList.length > 0
    ? `Custom — ${customList.length} words`
    : defaultInfo
      ? `Default — ${mode === 'headers' ? defaultInfo.headers : mode === 'params' ? defaultInfo.params : defaultInfo.params + defaultInfo.headers} words`
      : 'Default wordlist'

  return (
    <div className="flex h-full overflow-hidden">
    <div className="flex flex-col flex-1 min-w-0 overflow-hidden">
      {/* Main controls */}
      <div className="flex flex-wrap items-center gap-3 px-4 py-3 border-b border-border shrink-0">
        <select
          value={selectedId}
          onChange={e => setSelectedId(e.target.value)}
          className="filter-input flex-1 max-w-xs"
        >
          <option value="">Select a traffic entry to mine…</option>
          {traffic.map(e => (
            <option key={e.id} value={e.id}>
              {e.method} {e.url.slice(0, 80)}
            </option>
          ))}
        </select>

        <button
          onClick={handleMine}
          disabled={!selectedId || loading}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-accent hover:bg-blue-600
                     disabled:opacity-50 disabled:cursor-not-allowed rounded text-sm
                     font-medium transition-colors"
        >
          <Play size={13} />
          {loading ? 'Mining…' : 'Mine'}
        </button>

        {/* Wordlist toggle */}
        <button
          onClick={() => setShowWordlist(v => !v)}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded text-sm border transition-colors ${
            customList.length > 0
              ? 'border-accent text-accent bg-accent/10'
              : 'border-border text-muted hover:border-accent/50'
          }`}
        >
          {showWordlist ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          Wordlist
          {customList.length > 0 && (
            <span className="ml-1 text-[10px] bg-accent/20 px-1.5 rounded-full">
              {customList.length}
            </span>
          )}
        </button>

        <select value={kindFilter} onChange={e => setKindFilter(e.target.value)}
                className="filter-input w-32 ml-auto">
          <option value="">All kinds</option>
          <option value="param">Parameters</option>
          <option value="header">Headers</option>
        </select>

        <span className="text-xs text-muted">{filtered.length} result{filtered.length !== 1 ? 's' : ''}</span>
      </div>

      {/* Wordlist panel */}
      {showWordlist && (
        <div className="border-b border-border bg-panel/50 px-4 py-4 space-y-4 shrink-0">

          {/* Mine mode selector */}
          <div className="flex items-center gap-3">
            <span className="text-xs text-muted w-14 shrink-0">Mine:</span>
            {(['both', 'params', 'headers'] as const).map(m => (
              <button
                key={m}
                onClick={() => setMode(m)}
                className={`text-xs px-2.5 py-1 rounded border transition-colors capitalize ${
                  mode === m
                    ? 'border-accent text-accent bg-accent/10'
                    : 'border-border text-muted hover:border-accent/40'
                }`}
              >
                {m}
              </button>
            ))}
            <span className="text-xs text-muted ml-auto">{wordlistLabel}</span>
          </div>

          {/* CeWL section */}
          <div>
            <p className="text-xs font-medium text-gray-300 mb-2 flex items-center gap-1.5">
              <Zap size={11} className="text-yellow-400" /> Generate with CeWL
              <span className="text-muted font-normal">— crawls the target and builds a context-aware wordlist</span>
            </p>
            <div className="flex flex-wrap gap-2 items-end">
              <div className="flex-1 min-w-[200px]">
                <label className="text-[10px] text-muted block mb-0.5">Target URL</label>
                <input
                  value={cewlUrl}
                  onChange={e => setCewlUrl(e.target.value)}
                  onKeyDown={e => e.key === 'Enter' && runCewl()}
                  placeholder="https://example.com"
                  className="filter-input w-full"
                />
              </div>
              <div className="flex-1 min-w-[180px]">
                <label className="text-[10px] text-muted block mb-0.5">
                  CeWL binary path <span className="text-gray-600">(optional — leave blank to use Python scraper)</span>
                </label>
                <input
                  value={cewlBin}
                  onChange={e => setCewlBin(e.target.value)}
                  placeholder="/path/to/cewl"
                  className="filter-input w-full font-mono"
                />
              </div>
              <div>
                <label className="text-[10px] text-muted block mb-0.5">Depth</label>
                <input
                  type="number" min={1} max={5}
                  value={cewlDepth}
                  onChange={e => setCewlDepth(Number(e.target.value))}
                  className="filter-input w-16 text-center"
                />
              </div>
              <div>
                <label className="text-[10px] text-muted block mb-0.5">Min length</label>
                <input
                  type="number" min={3} max={20}
                  value={cewlMinLen}
                  onChange={e => setCewlMinLen(Number(e.target.value))}
                  className="filter-input w-16 text-center"
                />
              </div>
              <button
                onClick={runCewl}
                disabled={!cewlUrl || cewlLoading}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-yellow-600 hover:bg-yellow-700
                           disabled:opacity-50 disabled:cursor-not-allowed rounded text-sm
                           font-medium transition-colors text-black"
              >
                <Zap size={13} />
                {cewlLoading ? 'Running…' : 'Run CeWL'}
              </button>
            </div>
            {cewlMsg && (
              <p className="text-xs text-green-400 mt-1.5">{cewlMsg}</p>
            )}
          </div>

          {/* Custom paste */}
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <p className="text-xs font-medium text-gray-300">Custom wordlist</p>
              {customList.length > 0 && (
                <button
                  onClick={() => { setCustomWords(''); setCewlMsg('') }}
                  className="flex items-center gap-1 text-xs text-muted hover:text-red-400 transition-colors"
                >
                  <RotateCcw size={10} /> Reset to default
                </button>
              )}
            </div>
            <textarea
              value={customWords}
              onChange={e => setCustomWords(e.target.value)}
              rows={6}
              placeholder={`Paste words here (one per line)…\n\nExamples:\ndebug\nadmin\napi_key\n_method\nX-Forwarded-For`}
              className="filter-input w-full font-mono text-xs resize-y"
              style={{ minHeight: '8rem' }}
            />
            <p className="text-[10px] text-muted mt-1">
              {customList.length > 0
                ? `${customList.length} custom words — these replace the default wordlist for this run`
                : 'Empty — will use the default bundled wordlist'}
            </p>
          </div>
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2 mx-4 mt-3 px-3 py-2 bg-red-900/30 border border-red-700 rounded text-red-300 text-xs shrink-0">
          <AlertTriangle size={13} /> {error}
        </div>
      )}

      {/* Scan status banner */}
      {scanStatus && (
        <div className={`flex items-center gap-2 mx-4 mt-3 px-3 py-2 rounded text-xs shrink-0 border ${
          scanStatus.error
            ? 'bg-red-900/30 border-red-700 text-red-300'
            : scanStatus.active
              ? 'bg-blue-900/30 border-blue-700 text-blue-200'
              : 'bg-green-900/30 border-green-700 text-green-300'
        }`}>
          {scanStatus.active ? (
            <Loader size={13} className="animate-spin shrink-0" />
          ) : scanStatus.error ? (
            <AlertTriangle size={13} className="shrink-0" />
          ) : (
            <CheckCircle size={13} className="shrink-0" />
          )}
          <span className="truncate font-mono">{scanStatus.url}</span>
          <span className="shrink-0 ml-auto pl-3">
            {scanStatus.active
              ? 'Mining…'
              : scanStatus.error
                ? `Error: ${scanStatus.error}`
                : `Done — ${scanStatus.found} result${scanStatus.found !== 1 ? 's' : ''} found`}
          </span>
        </div>
      )}

      {/* Results table */}
      <div className="flex-1 overflow-auto min-w-0">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-surface border-b border-border">
            <tr>
              <th className="th">Kind</th>
              <th className="th">Name</th>
              <th className="th">Method</th>
              <th className="th">Baseline</th>
              <th className="th">Candidate</th>
              <th className="th">Confidence</th>
              <th className="th">URL</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map(r => (
              <tr key={r.id}
                  onClick={() => setDetailEntry(trafficMap[r.traffic_id] ?? null)}
                  className={`border-b border-border/30 hover:bg-panel transition-colors cursor-pointer ${
                    detailEntry && trafficMap[r.traffic_id]?.id === detailEntry.id ? 'bg-accent/10' : ''
                  }`}>
                <td className="td">
                  <span className={`text-xs px-2 py-0.5 rounded border font-mono ${
                    r.kind === 'header'
                      ? 'text-purple-400 border-purple-700 bg-purple-900/20'
                      : 'text-cyan-400 border-cyan-700 bg-cyan-900/20'
                  }`}>
                    {r.kind}
                  </span>
                </td>
                <td className="td font-mono text-accent">{r.name}</td>
                <td className="td font-mono text-gray-400">{r.method}</td>
                <td className="td font-mono text-muted">
                  {r.baseline_status} / {r.baseline_length}B
                </td>
                <td className="td font-mono text-amber-300">
                  {r.candidate_status} / {r.candidate_length}B
                </td>
                <td className="td"><ConfidenceBadge value={r.confidence} /></td>
                <td className="td text-muted max-w-[200px] truncate font-mono">{r.url}</td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="text-center text-muted py-12 text-sm">
                  {paramResults.length === 0
                    ? 'No results yet. Select a request and click Mine.'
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
  )
}

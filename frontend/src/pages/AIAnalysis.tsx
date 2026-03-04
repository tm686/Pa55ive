import React, { useState, useMemo } from 'react'
import type { AIResult, TrafficEntry } from '../types'
import { api } from '../hooks/useApi'
import { Cpu, Play, AlertTriangle, Info } from 'lucide-react'

interface Props {
  aiResults: AIResult[]
  traffic:   TrafficEntry[]
}

export default function AIAnalysis({ aiResults, traffic }: Props) {
  const [selectedId, setSelectedId] = useState('')
  const [model,      setModel]      = useState('mistral')
  const [loading,    setLoading]    = useState(false)
  const [error,      setError]      = useState('')
  const [selectedResult, setSelectedResult] = useState<AIResult | null>(null)

  const trafficMap = useMemo(() => {
    const m: Record<string, TrafficEntry> = {}
    traffic.forEach(e => { m[e.id] = e })
    return m
  }, [traffic])

  const handleAnalyze = async () => {
    if (!selectedId) return
    setLoading(true)
    setError('')
    try {
      await api.setModule('ai', true)
      await api.triggerAI(selectedId, model)
    } catch (e: any) {
      setError(e.message ?? 'AI analysis failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex h-full overflow-hidden">
      {/* Left: controls + list */}
      <div className="flex flex-col w-80 border-r border-border shrink-0 overflow-hidden">
        {/* Controls */}
        <div className="p-4 border-b border-border space-y-3">
          <div className="flex items-center gap-2 text-accent">
            <Cpu size={16} />
            <span className="font-semibold text-sm">AI Analysis</span>
          </div>

          <div className="flex items-start gap-2 text-xs text-amber-300 bg-amber-900/20 border border-amber-700/40 rounded p-2">
            <Info size={12} className="shrink-0 mt-0.5" />
            Requires Ollama running locally on port 11434. No data leaves the machine.
          </div>

          <select
            value={selectedId}
            onChange={e => setSelectedId(e.target.value)}
            className="filter-input w-full"
          >
            <option value="">Select a request…</option>
            {traffic.map(e => (
              <option key={e.id} value={e.id}>
                {e.method} {e.url.slice(0, 60)}
              </option>
            ))}
          </select>

          <select value={model} onChange={e => setModel(e.target.value)}
                  className="filter-input w-full">
            <option value="mistral">mistral (recommended)</option>
            <option value="llama3">llama3</option>
            <option value="gemma">gemma</option>
            <option value="codellama">codellama</option>
            <option value="phi3">phi3</option>
          </select>

          <button
            onClick={handleAnalyze}
            disabled={!selectedId || loading}
            className="w-full flex items-center justify-center gap-2 px-3 py-2
                       bg-accent hover:bg-blue-600 disabled:opacity-50
                       disabled:cursor-not-allowed rounded text-sm font-medium transition-colors"
          >
            <Play size={13} />
            {loading ? 'Analysing…' : 'Analyse with AI'}
          </button>

          {error && (
            <div className="flex items-center gap-2 px-2 py-2 bg-red-900/30 border border-red-700 rounded text-red-300 text-xs">
              <AlertTriangle size={12} /> {error}
            </div>
          )}
        </div>

        {/* Result list */}
        <div className="flex-1 overflow-auto divide-y divide-border">
          {aiResults.map(r => {
            const entry = trafficMap[r.traffic_id]
            return (
              <button
                key={r.id}
                onClick={() => setSelectedResult(r)}
                className={`w-full text-left px-4 py-3 hover:bg-panel transition-colors ${
                  selectedResult?.id === r.id ? 'bg-accent/10' : ''
                }`}
              >
                <p className="text-xs text-accent font-mono mb-0.5">{r.model}</p>
                <p className="text-xs text-muted truncate">
                  {entry ? `${entry.method} ${entry.url}` : r.traffic_id}
                </p>
                <p className="text-xs text-gray-400 mt-1 line-clamp-2">{r.analysis.slice(0, 120)}…</p>
              </button>
            )
          })}
          {aiResults.length === 0 && (
            <p className="text-muted text-xs px-4 py-6 text-center">
              No AI analyses yet.
            </p>
          )}
        </div>
      </div>

      {/* Right: analysis detail */}
      <div className="flex-1 overflow-auto p-6">
        {selectedResult ? (
          <div className="space-y-4 max-w-3xl">
            <div>
              <p className="text-xs text-muted uppercase mb-1">Model</p>
              <p className="text-sm text-white font-mono">{selectedResult.model}</p>
            </div>
            {trafficMap[selectedResult.traffic_id] && (
              <div>
                <p className="text-xs text-muted uppercase mb-1">Request</p>
                <p className="text-sm font-mono text-gray-300">
                  {trafficMap[selectedResult.traffic_id].method}{' '}
                  {trafficMap[selectedResult.traffic_id].url}
                </p>
              </div>
            )}
            <div>
              <p className="text-xs text-muted uppercase mb-1">Analysis</p>
              <div className="bg-panel border border-border rounded-lg p-4">
                <pre className="text-sm text-gray-200 whitespace-pre-wrap font-sans leading-relaxed">
                  {selectedResult.analysis}
                </pre>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex items-center justify-center h-full text-muted text-sm">
            Select an analysis result from the left panel.
          </div>
        )}
      </div>
    </div>
  )
}

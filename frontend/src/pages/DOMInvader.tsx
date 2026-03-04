import React, { useState, useMemo } from 'react'
import type { DOMFinding } from '../types'
import { ConfidenceBadge } from '../components/Badge'
import { Code2 } from 'lucide-react'

interface Props {
  domFindings: DOMFinding[]
}

const KIND_COLOURS: Record<string, string> = {
  source:              'text-blue-400 border-blue-700 bg-blue-900/20',
  sink:                'text-red-400  border-red-700  bg-red-900/20',
  postmessage_handler: 'text-amber-400 border-amber-700 bg-amber-900/20',
}

export default function DOMInvader({ domFindings }: Props) {
  const [kindFilter,   setKindFilter]   = useState('')
  const [attackFilter, setAttackFilter] = useState('')
  const [selected,     setSelected]     = useState<DOMFinding | null>(null)

  const filtered = useMemo(() => {
    let list = domFindings
    if (kindFilter)   list = list.filter(f => f.kind === kindFilter)
    if (attackFilter) list = list.filter(f => f.attack.toLowerCase().includes(attackFilter.toLowerCase()))
    return list
  }, [domFindings, kindFilter, attackFilter])

  const sourceCount  = domFindings.filter(f => f.kind === 'source').length
  const sinkCount    = domFindings.filter(f => f.kind === 'sink').length
  const pmCount      = domFindings.filter(f => f.kind === 'postmessage_handler').length

  return (
    <div className="flex h-full overflow-hidden">
      <div className="flex flex-col flex-1 min-w-0 overflow-hidden">
        {/* Stats */}
        <div className="flex gap-4 px-4 py-3 border-b border-border shrink-0 flex-wrap">
          <Stat label="Sources"          value={sourceCount} colour="text-blue-400" />
          <Stat label="Sinks"            value={sinkCount}   colour="text-red-400" />
          <Stat label="postMessage"      value={pmCount}     colour="text-amber-400" />
          <div className="flex items-center gap-2 ml-auto flex-wrap">
            <select value={kindFilter} onChange={e => setKindFilter(e.target.value)}
                    className="filter-input w-36">
              <option value="">All types</option>
              <option value="source">Sources</option>
              <option value="sink">Sinks</option>
              <option value="postmessage_handler">postMessage</option>
            </select>
            <input value={attackFilter} onChange={e => setAttackFilter(e.target.value)}
                   placeholder="Filter attack…" className="filter-input" />
            <span className="text-xs text-muted">{filtered.length}</span>
          </div>
        </div>

        {/* Table */}
        <div className="flex-1 overflow-auto">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-surface border-b border-border">
              <tr>
                <th className="th">Kind</th>
                <th className="th">Name</th>
                <th className="th">Attack</th>
                <th className="th">Confidence</th>
                <th className="th">Line</th>
                <th className="th">Script</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(f => (
                <tr key={f.id}
                    onClick={() => setSelected(f)}
                    className={`table-row-hover border-b border-border/30 ${
                      selected?.id === f.id ? 'bg-accent/10' : ''
                    }`}>
                  <td className="td">
                    <span className={`text-xs px-2 py-0.5 rounded border ${KIND_COLOURS[f.kind] ?? 'badge-info'}`}>
                      {f.kind}
                    </span>
                  </td>
                  <td className="td font-mono text-accent">{f.name}</td>
                  <td className="td text-gray-300">{f.attack}</td>
                  <td className="td"><ConfidenceBadge value={f.confidence} /></td>
                  <td className="td font-mono text-muted">{f.line}</td>
                  <td className="td text-muted truncate max-w-[200px] font-mono">{f.source_url}</td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="text-center text-muted py-12 text-sm">
                    {domFindings.length === 0
                      ? 'No DOM findings yet. JavaScript responses are analysed automatically.'
                      : 'No findings match your filters.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Detail pane */}
      {selected && (
        <div className="w-[420px] shrink-0 border-l border-border flex flex-col overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-border">
            <div className="flex items-center gap-2">
              <Code2 size={14} className="text-accent" />
              <span className="text-sm font-semibold">{selected.name}</span>
            </div>
            <button onClick={() => setSelected(null)} className="text-muted hover:text-white text-xs">✕</button>
          </div>
          <div className="flex-1 overflow-auto p-4 space-y-3">
            <Row label="Kind"       value={selected.kind} />
            <Row label="Attack"     value={selected.attack} />
            <Row label="Confidence" value={<ConfidenceBadge value={selected.confidence} />} />
            <Row label="Line"       value={String(selected.line)} />
            <Row label="Script"     value={selected.source_url} mono />
            {selected.snippet && (
              <div>
                <p className="text-xs text-muted uppercase mb-1">Code Snippet</p>
                <pre className="text-xs bg-surface rounded p-3 text-gray-300 overflow-auto whitespace-pre font-mono">
                  {selected.snippet}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

function Stat({ label, value, colour }: { label: string; value: number; colour: string }) {
  return (
    <div className="flex items-center gap-1.5">
      <span className={`font-bold text-lg ${colour}`}>{value}</span>
      <span className="text-xs text-muted">{label}</span>
    </div>
  )
}

function Row({ label, value, mono }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div>
      <p className="text-xs text-muted">{label}</p>
      <p className={`text-sm text-gray-200 break-all ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  )
}

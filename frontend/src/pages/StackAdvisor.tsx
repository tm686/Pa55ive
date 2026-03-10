import React, { useState } from 'react'
import { ChevronDown, ChevronRight, Layers, AlertTriangle } from 'lucide-react'
import type { HostStack, StackHit, AttackRec } from '../types'

interface Props {
  stackData: Record<string, HostStack>
}

// ── Category colour map ────────────────────────────────────────────────────

const CAT_COLOURS: Record<string, string> = {
  language:  'bg-blue-900/60 text-blue-300 border-blue-700',
  framework: 'bg-purple-900/60 text-purple-300 border-purple-700',
  server:    'bg-gray-700/60 text-gray-300 border-gray-500',
  db:        'bg-orange-900/60 text-orange-300 border-orange-700',
  cms:       'bg-green-900/60 text-green-300 border-green-700',
  cdn:       'bg-yellow-900/60 text-yellow-300 border-yellow-700',
  waf:       'bg-red-900/60 text-red-300 border-red-700',
  js_lib:    'bg-amber-900/60 text-amber-300 border-amber-700',
  api:       'bg-cyan-900/60 text-cyan-300 border-cyan-700',
  cloud:     'bg-sky-900/60 text-sky-300 border-sky-700',
}

function catColour(cat: string): string {
  return CAT_COLOURS[cat] ?? 'bg-gray-700/60 text-gray-300 border-gray-500'
}

// ── Priority badge ─────────────────────────────────────────────────────────

function PriorityBadge({ p }: { p: string }) {
  const cls =
    p === 'high'   ? 'bg-red-900/70 text-red-300 border border-red-700' :
    p === 'medium' ? 'bg-amber-900/70 text-amber-300 border border-amber-700' :
                     'bg-gray-700/60 text-gray-400 border border-gray-600'
  return (
    <span className={`text-[10px] font-bold uppercase tracking-wide px-1.5 py-0.5 rounded ${cls} whitespace-nowrap`}>
      {p}
    </span>
  )
}

// ── Attack recommendations table ───────────────────────────────────────────

function RecsTable({ recs }: { recs: AttackRec[] }) {
  const [expanded, setExpanded] = useState<string | null>(null)

  if (recs.length === 0) return (
    <p className="text-xs text-muted py-2">No recommendations mapped for detected stack.</p>
  )

  return (
    <div className="rounded border border-border overflow-hidden">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-surface border-b border-border">
            <th className="text-left px-3 py-1.5 text-muted font-medium w-20">Priority</th>
            <th className="text-left px-3 py-1.5 text-muted font-medium w-52">Attack</th>
            <th className="text-left px-3 py-1.5 text-muted font-medium">Why</th>
            <th className="text-left px-3 py-1.5 text-muted font-medium w-4"></th>
          </tr>
        </thead>
        <tbody>
          {recs.map((rec, i) => {
            const key     = `${rec.attack}-${i}`
            const isOpen  = expanded === key
            const rowBase = 'border-b border-border/40 hover:bg-panel/50 cursor-pointer transition-colors'
            const bg      = rec.priority === 'high' ? 'bg-red-950/20' :
                            rec.priority === 'medium' ? 'bg-amber-950/10' : ''
            return (
              <React.Fragment key={key}>
                <tr
                  className={`${rowBase} ${bg}`}
                  onClick={() => setExpanded(isOpen ? null : key)}
                >
                  <td className="px-3 py-2">
                    <PriorityBadge p={rec.priority} />
                  </td>
                  <td className="px-3 py-2 font-medium text-gray-200">{rec.attack}</td>
                  <td className="px-3 py-2 text-gray-400">{rec.why}</td>
                  <td className="px-3 py-2 text-muted">
                    {isOpen ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                  </td>
                </tr>
                {isOpen && (
                  <tr className={`${bg} border-b border-border/40`}>
                    <td colSpan={4} className="px-4 pb-3 pt-1">
                      <div className="text-[11px] text-muted mb-1 font-semibold uppercase tracking-wide">
                        Sample / Test Idea
                      </div>
                      <pre className="text-xs text-amber-300 bg-black/40 rounded px-3 py-2 whitespace-pre-wrap font-mono leading-relaxed">
                        {rec.sample}
                      </pre>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

// ── Tech badge ─────────────────────────────────────────────────────────────

function TechBadge({ hit }: { hit: StackHit }) {
  return (
    <span
      title={`${hit.confidence} confidence — ${hit.evidence}`}
      className={`inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded border font-medium ${catColour(hit.category)}`}
    >
      {hit.tech}
      {hit.confidence === 'medium' && (
        <span className="opacity-60 text-[9px]">~</span>
      )}
    </span>
  )
}

// ── Host card ──────────────────────────────────────────────────────────────

function HostCard({ host, stack }: { host: string; stack: HostStack }) {
  const [open, setOpen] = useState(true)
  const highRecs = stack.recs.filter(r => r.priority === 'high').length

  return (
    <div className="rounded-lg border border-border bg-panel overflow-hidden">
      {/* Header */}
      <button
        className="w-full flex items-center gap-3 px-4 py-3 hover:bg-surface/50 transition-colors text-left"
        onClick={() => setOpen(o => !o)}
      >
        {open ? <ChevronDown size={14} className="text-muted shrink-0" /> : <ChevronRight size={14} className="text-muted shrink-0" />}
        <span className="font-mono text-sm text-gray-200 font-semibold truncate flex-1">{host}</span>
        <div className="flex items-center gap-2 shrink-0">
          {highRecs > 0 && (
            <span className="flex items-center gap-1 text-[10px] text-red-400 border border-red-800 bg-red-950/40 px-1.5 py-0.5 rounded">
              <AlertTriangle size={10} />
              {highRecs} high
            </span>
          )}
          <span className="text-[10px] text-muted border border-border px-1.5 py-0.5 rounded">
            {stack.hits.length} tech{stack.hits.length !== 1 ? 's' : ''}
          </span>
          <span className="text-[10px] text-muted border border-border px-1.5 py-0.5 rounded">
            {stack.recs.length} attacks
          </span>
        </div>
      </button>

      {open && (
        <div className="px-4 pb-4 space-y-4 border-t border-border/50">
          {/* Tech badges */}
          <div className="pt-3">
            <div className="text-[10px] text-muted uppercase tracking-wide mb-2">Detected Stack</div>
            <div className="flex flex-wrap gap-1.5">
              {stack.hits.map((hit, i) => (
                <TechBadge key={i} hit={hit} />
              ))}
            </div>
          </div>

          {/* Attack recommendations */}
          <div>
            <div className="text-[10px] text-muted uppercase tracking-wide mb-2">Attack Recommendations</div>
            <RecsTable recs={stack.recs} />
          </div>
        </div>
      )}
    </div>
  )
}

// ── Main page ──────────────────────────────────────────────────────────────

const CATEGORY_FILTERS = ['all', 'language', 'framework', 'server', 'db', 'cms', 'cdn', 'waf', 'js_lib']

export default function StackAdvisor({ stackData }: Props) {
  const [search,   setSearch]   = useState('')
  const [catFilter, setCatFilter] = useState('all')
  const [priFilter, setPriFilter] = useState('all')

  const hosts = Object.keys(stackData)

  const filtered = hosts.filter(host => {
    if (search && !host.toLowerCase().includes(search.toLowerCase())) return false
    const stack = stackData[host]
    if (catFilter !== 'all' && !stack.hits.some(h => h.category === catFilter)) return false
    if (priFilter !== 'all' && !stack.recs.some(r => r.priority === priFilter)) return false
    return true
  })

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-4 py-3 border-b border-border bg-panel shrink-0 flex-wrap">
        <div className="flex items-center gap-2">
          <Layers size={15} className="text-accent" />
          <span className="text-sm font-semibold text-gray-200">Stack Advisor</span>
        </div>
        <input
          type="text"
          placeholder="Filter host…"
          value={search}
          onChange={e => setSearch(e.target.value)}
          className="bg-surface border border-border rounded px-2 py-1 text-xs text-gray-200 placeholder-muted w-48 focus:outline-none focus:border-accent"
        />
        <select
          value={catFilter}
          onChange={e => setCatFilter(e.target.value)}
          className="bg-surface border border-border rounded px-2 py-1 text-xs text-gray-300 focus:outline-none focus:border-accent"
        >
          {CATEGORY_FILTERS.map(c => (
            <option key={c} value={c}>{c === 'all' ? 'All categories' : c}</option>
          ))}
        </select>
        <select
          value={priFilter}
          onChange={e => setPriFilter(e.target.value)}
          className="bg-surface border border-border rounded px-2 py-1 text-xs text-gray-300 focus:outline-none focus:border-accent"
        >
          <option value="all">All priorities</option>
          <option value="high">High priority only</option>
          <option value="medium">Medium priority</option>
          <option value="low">Low priority</option>
        </select>
        <span className="ml-auto text-xs text-muted">
          {filtered.length} host{filtered.length !== 1 ? 's' : ''}
          {hosts.length !== filtered.length && ` of ${hosts.length}`}
        </span>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3">
        {filtered.length === 0 && (
          <div className="flex flex-col items-center justify-center h-64 text-muted space-y-2">
            <Layers size={32} className="opacity-30" />
            {hosts.length === 0 ? (
              <>
                <p className="text-sm">No tech stacks detected yet.</p>
                <p className="text-xs">Stack detection runs automatically on all proxied traffic.</p>
              </>
            ) : (
              <p className="text-sm">No hosts match your filters.</p>
            )}
          </div>
        )}
        {filtered.map(host => (
          <HostCard key={host} host={host} stack={stackData[host]} />
        ))}
      </div>
    </div>
  )
}

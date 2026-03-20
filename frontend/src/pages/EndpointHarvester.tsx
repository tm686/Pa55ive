import React, { useState, useMemo } from 'react'
import type { HarvestedEndpoint } from '../types'
import { MethodBadge } from '../components/Badge'
import { Copy, Check, Send } from 'lucide-react'
import { api } from '../hooks/useApi'

// ── Tag styling ─────────────────────────────────────────────────────────────

const TAG_STYLE: Record<string, string> = {
  api:         'bg-blue-900/40 text-blue-300 border-blue-700',
  graphql:     'bg-purple-900/40 text-purple-300 border-purple-700',
  salesforce:  'bg-amber-900/40 text-amber-300 border-amber-700',
  oauth:       'bg-orange-900/40 text-orange-300 border-orange-700',
  auth:        'bg-green-900/40 text-green-300 border-green-700',
  debug:       'bg-red-900/40 text-red-300 border-red-700',
  versioned:   'bg-cyan-900/40 text-cyan-300 border-cyan-700',
}

const TAG_CHIPS = ['api', 'graphql', 'salesforce', 'oauth', 'auth', 'debug', 'versioned']

function TagBadge({ tag }: { tag: string }) {
  const cls = TAG_STYLE[tag] ?? 'bg-gray-800 text-gray-300 border-gray-600'
  return (
    <span className={`text-[10px] px-1.5 py-0.5 rounded border font-mono ${cls}`}>
      {tag}
    </span>
  )
}

// ── Copy chip ───────────────────────────────────────────────────────────────

function CopyChip({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    })
  }
  return (
    <button
      onClick={copy}
      title={`Copy: ${text}`}
      className="flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.5 rounded border
                 border-cyan-800 text-cyan-400 bg-cyan-900/20 hover:bg-cyan-900/40 transition-colors"
    >
      {copied ? <Check size={10} /> : <Copy size={10} />}
      <span className="max-w-[180px] truncate">{text}</span>
    </button>
  )
}

// ── Repeater button ──────────────────────────────────────────────────────────

function EndpointRepeaterBtn({ ep }: { ep: HarvestedEndpoint }) {
  const [btnState, setBtnState] = useState<'idle' | 'sending' | 'ok' | 'err'>('idle')
  const send = async (e: React.MouseEvent) => {
    e.stopPropagation()
    setBtnState('sending')
    try {
      const isHttps = true // endpoints are virtually always HTTPS; adjust if needed
      const url     = `${isHttps ? 'https' : 'http'}://${ep.host}${ep.path}`
      await api.post('/queue/repeater', {
        host:    ep.host,
        port:    isHttps ? 443 : 80,
        https:   isHttps,
        method:  ep.method,
        url,
        path:    ep.path,
        headers: { Host: ep.host },
        body:    '',
      })
      setBtnState('ok')
      setTimeout(() => setBtnState('idle'), 2000)
    } catch {
      setBtnState('err')
      setTimeout(() => setBtnState('idle'), 2000)
    }
  }
  return (
    <button
      onClick={send}
      disabled={btnState === 'sending'}
      title="Send to Burp Repeater"
      className={`flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.5 rounded border transition-colors ${
        btnState === 'ok'  ? 'border-green-700 text-green-400 bg-green-900/20' :
        btnState === 'err' ? 'border-red-700 text-red-400 bg-red-900/20' :
        'border-indigo-800 text-indigo-400 bg-indigo-900/20 hover:bg-indigo-900/40'
      }`}
    >
      <Send size={10} />
      <span>{btnState === 'ok' ? '✓' : btnState === 'err' ? '!' : 'Repeater'}</span>
    </button>
  )
}

// ── Props ───────────────────────────────────────────────────────────────────

interface Props {
  endpoints: HarvestedEndpoint[]
}

// ── Main component ──────────────────────────────────────────────────────────

export default function EndpointHarvester({ endpoints }: Props) {
  const [tagFilter,  setTagFilter]  = useState('')
  const [hostFilter, setHostFilter] = useState('')

  const filtered = useMemo(() => {
    let items = endpoints
    if (tagFilter)  items = items.filter(e => e.tags.includes(tagFilter))
    if (hostFilter) items = items.filter(e =>
      e.host.toLowerCase().includes(hostFilter.toLowerCase()))
    // Sort: debug/graphql first (most interesting), then by count desc
    const priority = (e: HarvestedEndpoint) => {
      if (e.tags.includes('debug'))    return 0
      if (e.tags.includes('graphql'))  return 1
      if (e.tags.includes('oauth'))    return 2
      if (e.tags.includes('auth'))     return 3
      if (e.tags.includes('salesforce')) return 4
      return 5
    }
    return [...items].sort((a, b) => priority(a) - priority(b) || b.count - a.count)
  }, [endpoints, tagFilter, hostFilter])

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Filter bar */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-border shrink-0 flex-wrap">
        {/* Tag chips */}
        <button
          onClick={() => setTagFilter('')}
          className={`text-xs px-2 py-1 rounded border transition-colors ${
            tagFilter === ''
              ? 'border-accent text-accent bg-accent/10'
              : 'border-border text-muted hover:text-white'
          }`}
        >
          All
        </button>
        {TAG_CHIPS.map(tag => (
          <button
            key={tag}
            onClick={() => setTagFilter(tagFilter === tag ? '' : tag)}
            className={`text-xs px-2 py-1 rounded border transition-colors ${
              tagFilter === tag
                ? (TAG_STYLE[tag] ?? '') + ' opacity-100'
                : 'border-border text-muted hover:text-white'
            }`}
          >
            {tag}
          </button>
        ))}

        <div className="w-px h-4 bg-border mx-1" />

        {/* Host search */}
        <input
          value={hostFilter}
          onChange={e => setHostFilter(e.target.value)}
          placeholder="Host…"
          className="filter-input w-40"
        />

        <span className="ml-auto text-xs text-muted">
          {filtered.length} endpoint{filtered.length !== 1 ? 's' : ''}
          {endpoints.length !== filtered.length && ` / ${endpoints.length} total`}
        </span>
      </div>

      {/* Table */}
      <div className="flex-1 overflow-auto">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-surface border-b border-border">
            <tr className="text-left text-muted">
              <th className="th w-20">Method</th>
              <th className="th">Path</th>
              <th className="th w-48">Host</th>
              <th className="th w-12">Hits</th>
              <th className="th">Tags</th>
              <th className="th">Alt Versions</th>
              <th className="th w-24">Last Seen</th>
              <th className="th w-24">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/30">
            {filtered.map(ep => (
              <tr key={ep.id} className="table-row-hover">
                <td className="td"><MethodBadge method={ep.method} /></td>

                <td className="td font-mono text-gray-200 max-w-[320px]">
                  <span className="truncate block" title={ep.path}>{ep.path}</span>
                  {ep.introspection && (
                    <span className="text-[10px] text-red-400 border border-red-700 bg-red-900/20 px-1.5 py-0.5 rounded ml-0">
                      Introspection Enabled
                    </span>
                  )}
                </td>

                <td className="td font-mono text-gray-400 truncate max-w-[192px]">{ep.host}</td>

                <td className="td text-center text-muted font-mono">{ep.count}</td>

                <td className="td">
                  <div className="flex flex-wrap gap-1">
                    {ep.tags.map(t => <TagBadge key={t} tag={t} />)}
                  </div>
                </td>

                <td className="td">
                  {ep.alt_versions && ep.alt_versions.length > 0 ? (
                    <div className="flex flex-wrap gap-1">
                      {ep.alt_versions.slice(0, 4).map(v => (
                        <CopyChip key={v} text={v} />
                      ))}
                      {ep.alt_versions.length > 4 && (
                        <span className="text-[10px] text-muted font-mono">
                          +{ep.alt_versions.length - 4}
                        </span>
                      )}
                    </div>
                  ) : (
                    <span className="text-muted">—</span>
                  )}
                </td>

                <td className="td text-muted font-mono text-[10px]">
                  {ep.last_seen
                    ? new Date(ep.last_seen).toLocaleTimeString()
                    : '—'}
                </td>

                <td className="td">
                  <div className="flex items-center gap-1">
                    <CopyChip text={`https://${ep.host}${ep.path}`} />
                    <EndpointRepeaterBtn ep={ep} />
                  </div>
                </td>
              </tr>
            ))}

            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="text-center text-muted py-16 text-sm">
                  {endpoints.length === 0
                    ? 'No interesting endpoints seen yet. Browse a target through Burp.'
                    : 'No endpoints match your filters.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

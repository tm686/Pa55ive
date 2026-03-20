import React, { useState, useMemo } from 'react'
import type { TrafficEntry, ScanRequest } from '../types'
import { MethodBadge, StatusBadge } from '../components/Badge'
import RequestDetail from '../components/RequestDetail'
import { Filter, X, Zap } from 'lucide-react'

interface Props {
  traffic:      TrafficEntry[]
  scanRequests: ScanRequest[]
  scope:        string[]
}

// Simple frontend scope check (mirrors backend is_in_scope logic)
function isInScope(host: string, scope: string[]): boolean {
  if (!scope.length) return false
  const h = host.toLowerCase()
  return scope.some(s => {
    const sl = s.toLowerCase()
    const slashIdx = sl.indexOf('/')
    const scopeHost = slashIdx >= 0 ? sl.slice(0, slashIdx) : sl
    return h.includes(scopeHost) || scopeHost.includes(h)
  })
}

// ── Proxy traffic tab ──────────────────────────────────────────────────────

function ProxyTable({ traffic, scope }: { traffic: TrafficEntry[]; scope: string[] }) {
  const [selected, setSelected] = useState<TrafficEntry | null>(null)
  const [host,     setHost]     = useState('')
  const [method,   setMethod]   = useState('')
  const [status,   setStatus]   = useState('')
  const [ct,       setCt]       = useState('')
  const [param,    setParam]    = useState('')

  const filtered = useMemo(() => {
    return traffic.filter(e => {
      if (host   && !e.host.toLowerCase().includes(host.toLowerCase()))               return false
      if (method && e.method.toLowerCase() !== method.toLowerCase())                  return false
      if (status && String(e.status) !== status)                                      return false
      if (ct     && !e.content_type.toLowerCase().includes(ct.toLowerCase()))         return false
      if (param  && !e.url.toLowerCase().includes(param.toLowerCase())
                 && !e.request_body.toLowerCase().includes(param.toLowerCase()))      return false
      return true
    })
  }, [traffic, host, method, status, ct, param])

  const clearFilters = () => { setHost(''); setMethod(''); setStatus(''); setCt(''); setParam('') }
  const hasFilters   = host || method || status || ct || param

  return (
    <div className="flex h-full overflow-hidden">
      <div className="flex flex-col flex-1 min-w-0 overflow-hidden">
        <div className="flex items-center gap-2 px-4 py-2 border-b border-border shrink-0 flex-wrap">
          <Filter size={14} className="text-muted shrink-0" />
          <input value={host}   onChange={e => setHost(e.target.value)}
                 placeholder="Host…"         className="filter-input" />
          <select value={method} onChange={e => setMethod(e.target.value)}
                  className="filter-input w-24">
            <option value="">Method</option>
            {['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'].map(m => (
              <option key={m}>{m}</option>
            ))}
          </select>
          <input value={status} onChange={e => setStatus(e.target.value)}
                 placeholder="Status…"       className="filter-input w-20" type="number" />
          <input value={ct}     onChange={e => setCt(e.target.value)}
                 placeholder="Content-Type…" className="filter-input" />
          <input value={param}  onChange={e => setParam(e.target.value)}
                 placeholder="Param…"        className="filter-input" />
          {hasFilters && (
            <button onClick={clearFilters} className="text-muted hover:text-white transition-colors">
              <X size={14} />
            </button>
          )}
          <span className="ml-auto text-xs text-muted">{filtered.length} / {traffic.length}</span>
        </div>

        <div className="flex-1 overflow-auto">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-surface border-b border-border">
              <tr>
                <th className="th w-6" title="In scope (being analysed)">⬤</th>
                <th className="th">Method</th>
                <th className="th">Status</th>
                <th className="th">Host</th>
                <th className="th flex-1">Path</th>
                <th className="th">Content-Type</th>
                <th className="th">Time</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(entry => {
                const inScope = isInScope(entry.host, scope)
                return (
                <tr key={entry.id}
                    onClick={() => setSelected(entry)}
                    className={`table-row-hover border-b border-border/30 ${
                      selected?.id === entry.id ? 'bg-accent/10' : ''
                    }`}>
                  <td className="td w-6 text-center">
                    <span
                      title={inScope ? 'In scope — being analysed' : 'Out of scope — not analysed'}
                      className={`text-[8px] ${inScope ? 'text-green-400' : 'text-gray-700'}`}
                    >●</span>
                  </td>
                  <td className="td"><MethodBadge method={entry.method} /></td>
                  <td className="td"><StatusBadge status={entry.status} /></td>
                  <td className={`td font-mono max-w-[180px] truncate ${inScope ? 'text-gray-200' : 'text-gray-500'}`}>{entry.host}</td>
                  <td className="td font-mono text-gray-400 max-w-[320px] truncate" title={entry.url}>{entry.path}</td>
                  <td className="td text-muted truncate max-w-[140px]">{entry.content_type.split(';')[0]}</td>
                  <td className="td text-muted font-mono">
                    {entry.timestamp ? new Date(entry.timestamp).toLocaleTimeString() : '—'}
                  </td>
                </tr>
              )})}

              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="text-center text-muted py-12 text-sm">
                    {traffic.length === 0
                      ? 'No traffic yet. Browse a target through Burp.'
                      : 'No results match your filters.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selected && (
        <div className="w-[480px] shrink-0 overflow-hidden border-l border-border">
          <RequestDetail entry={selected} onClose={() => setSelected(null)} />
        </div>
      )}
    </div>
  )
}

// ── Scan requests tab ──────────────────────────────────────────────────────

function ScanTable({ scanRequests }: { scanRequests: ScanRequest[] }) {
  const [expanded, setExpanded] = useState<string | null>(null)
  const [modFilter, setModFilter] = useState('')
  const [search,    setSearch]   = useState('')

  const filtered = useMemo(() => {
    let items = scanRequests
    if (modFilter) items = items.filter(r => r.module === modFilter)
    if (search) {
      const q = search.toLowerCase()
      items = items.filter(r =>
        r.url.toLowerCase().includes(q) ||
        r.payload.toLowerCase().includes(q) ||
        r.param.toLowerCase().includes(q)
      )
    }
    return items
  }, [scanRequests, modFilter, search])

  const modules = useMemo(() =>
    [...new Set(scanRequests.map(r => r.module))].sort(), [scanRequests])

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Controls */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-border shrink-0 flex-wrap">
        <Zap size={13} className="text-yellow-400 shrink-0" />
        <span className="text-xs text-muted">{scanRequests.length} probe{scanRequests.length !== 1 ? 's' : ''} sent</span>
        <select value={modFilter} onChange={e => setModFilter(e.target.value)} className="filter-input w-28">
          <option value="">All modules</option>
          {modules.map(m => <option key={m}>{m}</option>)}
        </select>
        <input value={search} onChange={e => setSearch(e.target.value)}
               placeholder="Filter URL / param / payload…" className="filter-input flex-1" />
        {(modFilter || search) && (
          <button onClick={() => { setModFilter(''); setSearch('') }}
                  className="text-muted hover:text-white"><X size={13} /></button>
        )}
      </div>

      {/* Table */}
      <div className="flex-1 overflow-auto">
        <table className="w-full text-xs border-collapse">
          <thead className="sticky top-0 bg-surface border-b border-border">
            <tr className="text-left text-muted">
              <th className="px-3 py-2 w-20">Module</th>
              <th className="px-3 py-2 w-14">Method</th>
              <th className="px-3 py-2 w-16">Status</th>
              <th className="px-3 py-2 w-24">Param</th>
              <th className="px-3 py-2">URL + Payload</th>
              <th className="px-3 py-2 w-16">ms</th>
              <th className="px-3 py-2 w-16">Time</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/30">
            {filtered.map(r => {
              const open = expanded === r.id
              const statusOk = r.status !== null && r.status < 400
              return (
                <React.Fragment key={r.id}>
                  <tr
                    className="table-row-hover cursor-pointer"
                    onClick={() => setExpanded(p => p === r.id ? null : r.id)}
                  >
                    <td className="px-3 py-2">
                      <span className="text-yellow-400 font-mono">{r.module}</span>
                    </td>
                    <td className="px-3 py-2">
                      <span className="font-mono text-blue-300">{r.method}</span>
                    </td>
                    <td className="px-3 py-2">
                      {r.status !== null
                        ? <span className={statusOk ? 'text-green-400' : 'text-red-400'}>{r.status}</span>
                        : <span className="text-muted">—</span>}
                    </td>
                    <td className="px-3 py-2 font-mono text-cyan-300 truncate max-w-[96px]">{r.param}</td>
                    <td className="px-3 py-2 font-mono text-gray-300 truncate max-w-[320px]">
                      <span className="text-muted">{r.url.split('?')[0]}</span>
                      {r.param && <span className="text-gray-500">?{r.param}=</span>}
                      <span className="text-red-300 font-bold">{r.payload}</span>
                    </td>
                    <td className="px-3 py-2 font-mono text-muted">
                      {r.response_ms !== null ? r.response_ms : '—'}
                    </td>
                    <td className="px-3 py-2 font-mono text-muted text-xs">
                      {new Date(r.timestamp).toLocaleTimeString()}
                    </td>
                  </tr>
                  {open && r.response_snippet && (
                    <tr style={{ background: 'var(--color-surface)' }}>
                      <td colSpan={7} className="px-3 pb-3 pt-1">
                        <p className="text-xs text-muted uppercase mb-1">Response snippet</p>
                        <pre className="text-xs font-mono text-gray-400 p-2 rounded overflow-auto max-h-32"
                             style={{ background: 'var(--color-bg)' }}>
                          {r.response_snippet}
                        </pre>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              )
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="text-center text-muted py-12 text-sm">
                  {scanRequests.length === 0
                    ? 'No scan probes yet. Trigger a SQLi or Param Miner scan.'
                    : 'No probes match your filter.'}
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

export default function TrafficLog({ traffic, scanRequests, scope }: Props) {
  const [activeTab, setActiveTab] = useState<'proxy' | 'scan'>('proxy')

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Tab switcher */}
      <div className="flex border-b border-border shrink-0">
        <button
          onClick={() => setActiveTab('proxy')}
          className={`px-4 py-2 text-xs transition-colors ${
            activeTab === 'proxy' ? 'border-b-2 border-accent text-accent' : 'text-muted hover:text-white'
          }`}
        >
          Proxy History ({traffic.length})
        </button>
        <button
          onClick={() => setActiveTab('scan')}
          className={`px-4 py-2 text-xs transition-colors flex items-center gap-1.5 ${
            activeTab === 'scan' ? 'border-b-2 border-accent text-accent' : 'text-muted hover:text-white'
          }`}
        >
          <Zap size={11} />
          Scan Requests
          {scanRequests.length > 0 && (
            <span className="ml-1 px-1.5 py-0.5 rounded-full bg-yellow-500/20 text-yellow-400 text-xs font-mono">
              {scanRequests.length}
            </span>
          )}
        </button>
      </div>

      <div className="flex-1 overflow-hidden">
        {activeTab === 'proxy' && <ProxyTable traffic={traffic} scope={scope} />}
        {activeTab === 'scan'  && <ScanTable  scanRequests={scanRequests} />}
      </div>
    </div>
  )
}

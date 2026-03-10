import React, { useState } from 'react'
import { X, Send, Crosshair, RefreshCw } from 'lucide-react'
import type { TrafficEntry, MethodSwitchResult } from '../types'
import { MethodBadge, StatusBadge } from './Badge'
import { api } from '../hooks/useApi'

interface Props {
  entry: TrafficEntry
  onClose: () => void
}

type Tab = 'request' | 'response' | 'headers'

export default function RequestDetail({ entry, onClose }: Props) {
  const [tab,             setTab]             = useState<Tab>('request')
  const [sending,         setSending]         = useState<'' | 'repeater' | 'intruder'>('')
  const [sentMsg,         setSentMsg]         = useState<string>('')
  const [switchLoading,   setSwitchLoading]   = useState(false)
  const [switchResults,   setSwitchResults]   = useState<MethodSwitchResult[] | null>(null)
  const [switchOpen,      setSwitchOpen]      = useState(false)

  const sendTo = async (dest: 'repeater' | 'intruder') => {
    setSending(dest)
    try {
      const isHttps = entry.url.startsWith('https')
      const urlObj  = (() => { try { return new URL(entry.url) } catch { return null } })()
      const port    = urlObj ? (Number(urlObj.port) || (isHttps ? 443 : 80)) : (isHttps ? 443 : 80)

      await api.post(`/queue/${dest}`, {
        host:    entry.host,
        port,
        https:   isHttps,
        method:  entry.method,
        url:     entry.url,
        path:    entry.path,
        headers: entry.request_headers,
        body:    entry.request_body ?? '',
      })
      setSentMsg(`Sent to ${dest === 'repeater' ? 'Repeater' : 'Intruder'} ✓`)
      setTimeout(() => setSentMsg(''), 3000)
    } catch {
      setSentMsg('Failed – is the extension running?')
      setTimeout(() => setSentMsg(''), 3000)
    } finally {
      setSending('')
    }
  }

  const runMethodSwitch = async () => {
    setSwitchLoading(true)
    setSwitchResults(null)
    setSwitchOpen(true)
    try {
      const r = await api.post('/method-switch', { traffic_id: entry.id }) as { results: MethodSwitchResult[] }
      setSwitchResults(r.results ?? [])
    } catch {
      setSwitchResults([])
    } finally {
      setSwitchLoading(false)
    }
  }

  return (
    <div className="flex flex-col h-full bg-panel border-l border-border">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-border shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <MethodBadge method={entry.method} />
          <StatusBadge status={entry.status} />
          <span className="text-xs text-muted truncate">{entry.url}</span>
        </div>
        <button onClick={onClose} className="text-muted hover:text-white ml-2 shrink-0">
          <X size={16} />
        </button>
      </div>

      {/* Send-to bar */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-border shrink-0 bg-surface/40">
        <button
          onClick={() => sendTo('repeater')}
          disabled={!!sending}
          className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded border border-green-700 text-green-400 bg-green-900/20 hover:bg-green-900/40 transition-colors disabled:opacity-50"
        >
          <Send size={11} />
          {sending === 'repeater' ? 'Sending…' : 'Repeater'}
        </button>
        <button
          onClick={() => sendTo('intruder')}
          disabled={!!sending}
          className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded border border-orange-700 text-orange-400 bg-orange-900/20 hover:bg-orange-900/40 transition-colors disabled:opacity-50"
        >
          <Crosshair size={11} />
          {sending === 'intruder' ? 'Sending…' : 'Intruder'}
        </button>
        <button
          onClick={runMethodSwitch}
          disabled={switchLoading}
          className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded border border-purple-700 text-purple-400 bg-purple-900/20 hover:bg-purple-900/40 transition-colors disabled:opacity-50"
        >
          <RefreshCw size={11} className={switchLoading ? 'animate-spin' : ''} />
          {switchLoading ? 'Switching…' : 'Method Switch'}
        </button>
        {sentMsg && (
          <span className={`text-xs ml-1 ${sentMsg.includes('✓') ? 'text-green-400' : 'text-red-400'}`}>
            {sentMsg}
          </span>
        )}
        <span className="ml-auto text-xs text-muted">
          {entry.timestamp ? new Date(entry.timestamp).toLocaleTimeString() : ''}
        </span>
      </div>

      {/* Method Switch results */}
      {switchOpen && (
        <div className="border-b border-border bg-surface/30">
          <div className="flex items-center gap-2 px-4 py-2">
            <span className="text-xs font-medium text-purple-300">Method Switch Results</span>
            <button
              onClick={() => setSwitchOpen(false)}
              className="ml-auto text-muted hover:text-white text-xs"
            >
              ✕
            </button>
          </div>
          {switchLoading ? (
            <div className="px-4 pb-3 text-xs text-muted">Probing all methods…</div>
          ) : switchResults && switchResults.length > 0 ? (
            <table className="w-full text-xs border-collapse">
              <thead>
                <tr className="text-left text-muted border-b border-border/40">
                  <th className="px-4 py-1">Method</th>
                  <th className="px-4 py-1">Status</th>
                  <th className="px-4 py-1">Size</th>
                  <th className="px-4 py-1">Time</th>
                  <th className="px-4 py-1">Flag</th>
                </tr>
              </thead>
              <tbody>
                {switchResults.map(r => (
                  <tr
                    key={r.method}
                    className={`border-b border-border/20 ${r.interesting ? 'bg-amber-900/20' : ''}`}
                  >
                    <td className="px-4 py-1 font-mono text-blue-300">{r.method}</td>
                    <td className={`px-4 py-1 font-mono ${
                      r.status === null ? 'text-muted' :
                      r.status < 300 ? 'text-green-400' :
                      r.status < 400 ? 'text-yellow-400' : 'text-red-400'
                    }`}>
                      {r.status ?? '—'}
                    </td>
                    <td className="px-4 py-1 text-muted">{r.size > 0 ? r.size : '—'}</td>
                    <td className="px-4 py-1 text-muted font-mono">
                      {r.response_ms !== null ? `${r.response_ms}ms` : '—'}
                    </td>
                    <td className="px-4 py-1">
                      {r.interesting && (
                        <span className="text-amber-400 font-bold">● interesting</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : switchResults !== null ? (
            <div className="px-4 pb-3 text-xs text-muted">No results returned.</div>
          ) : null}
        </div>
      )}

      {/* Tabs */}
      <div className="flex border-b border-border shrink-0">
        {(['request', 'response', 'headers'] as Tab[]).map(t => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`px-4 py-2 text-xs capitalize transition-colors ${
              tab === t
                ? 'border-b-2 border-accent text-accent'
                : 'text-muted hover:text-gray-300'
            }`}
          >
            {t}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto p-4">
        {tab === 'request' && (
          <pre className="text-xs text-gray-300 whitespace-pre-wrap break-all font-mono">
            {entry.method} {entry.url}{'\n\n'}
            {Object.entries(entry.request_headers)
              .map(([k, v]) => `${k}: ${v}`)
              .join('\n')}
            {entry.request_body ? `\n\n${entry.request_body}` : ''}
          </pre>
        )}
        {tab === 'response' && (
          <pre className="text-xs text-gray-300 whitespace-pre-wrap break-all font-mono">
            {entry.response_body ?? '(body not available)'}
          </pre>
        )}
        {tab === 'headers' && (
          <div className="space-y-4">
            <section>
              <h3 className="text-xs text-muted uppercase mb-2">Request Headers</h3>
              <table className="w-full text-xs">
                <tbody>
                  {Object.entries(entry.request_headers).map(([k, v]) => (
                    <tr key={k} className="border-b border-border/40">
                      <td className="py-1 pr-3 text-accent font-mono w-1/3">{k}</td>
                      <td className="py-1 text-gray-300 font-mono break-all">{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
            <section>
              <h3 className="text-xs text-muted uppercase mb-2">Response Headers</h3>
              <table className="w-full text-xs">
                <tbody>
                  {Object.entries(entry.response_headers).map(([k, v]) => (
                    <tr key={k} className="border-b border-border/40">
                      <td className="py-1 pr-3 text-accent font-mono w-1/3">{k}</td>
                      <td className="py-1 text-gray-300 font-mono break-all">{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>
        )}
      </div>
    </div>
  )
}

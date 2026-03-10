/**
 * Pa55ive – JavaScript Analysis Page
 *
 * JSWZL-inspired: shows findings grouped by file or by type, with
 * highlighted code snippets, inline code previews, verification hints,
 * and copy-to-clipboard.
 */

import React, { useState, useMemo, useEffect, useCallback } from 'react'
import {
  Code2, Shield, Key, Globe, Lock, Cpu, AlertTriangle,
  Info, ChevronDown, ChevronRight, RefreshCw, Route,
  ShieldOff, ShieldCheck, PackageOpen, Copy, Check, Layers,
} from 'lucide-react'
import { ConfidenceBadge } from '../components/Badge'
import { api } from '../hooks/useApi'

// ── Types ──────────────────────────────────────────────────────────────────

interface JSFinding {
  id:                    string
  traffic_id:            string
  type:                  'source' | 'sink' | 'secret' | 'network' | 'auth' | 'library' | 'endpoint' | 'obfuscation' | string
  name:                  string
  attack:                string
  description:           string
  confidence:            'high' | 'medium' | 'low'
  score:                 number
  likely_false_positive: boolean
  source_url:            string
  line:                  number
  snippet:               string
  source:                'python' | 'jsanalyziz'
  match?:                string       // exact regex match for highlighting (sources, sinks)
  tainted?:              boolean
  preview?:              string       // secret value preview
  endpoint?:             string
  method?:               string
  has_auth?:             boolean
  sensitive?:            boolean
  version?:              string
  raw?:                  Record<string, unknown>
}

interface JSStatus {
  js_analysis_enabled: boolean
  jsanalyziz_bridge:   boolean
  jsanalyziz_url:      string
  score_threshold:     number
  total_findings:      number
}

// ── Constants ──────────────────────────────────────────────────────────────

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

const METHOD_COLOUR: Record<string, string> = {
  GET:    'text-green-400  bg-green-900/30  border-green-700',
  POST:   'text-blue-400   bg-blue-900/30   border-blue-700',
  PUT:    'text-amber-400  bg-amber-900/30  border-amber-700',
  PATCH:  'text-purple-400 bg-purple-900/30 border-purple-700',
  DELETE: 'text-red-400    bg-red-900/30    border-red-700',
  '?':    'text-slate-400  bg-slate-800/60  border-slate-600',
}

// Verification steps shown when a finding is expanded, per attack type
const VERIFY_HINTS: Record<string, { steps: string[]; colour: 'red' | 'amber' | 'yellow' }> = {
  'DOM XSS Source':    { colour: 'red',    steps: ['Trace where this value flows — look for a sink (innerHTML, eval, etc.)', 'Use Burp DOM Invader to find taint paths', 'Test: inject <img src=x onerror=alert(1)> via URL fragment / query param'] },
  'DOM XSS':          { colour: 'red',    steps: ['Verify user-controlled data flows into this sink', 'Test: payload in URL, cookie, or postMessage', 'Check for WAF bypasses if alert(1) is blocked'] },
  'jQuery DOM XSS':   { colour: 'red',    steps: ['Check if the HTML passed to .html()/.append() comes from user input', 'Inspect the jQuery chain with DevTools', 'Test with: <img src=x onerror=alert(1)>'] },
  'React DOM XSS':    { colour: 'red',    steps: ['Search the code for what is passed to dangerouslySetInnerHTML / __html', 'Confirm user data reaches this without sanitisation', 'Test: inject HTML through all user-facing inputs'] },
  'Angular DOM XSS':  { colour: 'red',    steps: ['Trace input to bypassSecurityTrust* call', 'Check if user-supplied values bypass Angular sanitisation', 'Report if attacker can control the template or URL'] },
  'Code Execution':   { colour: 'red',    steps: ['Check if eval/Function() receives user-controlled input', 'Test: inject code via URL params, postMessage, localStorage', 'Look for setTimeout(string) with controllable string'] },
  'Open Redirect':    { colour: 'amber',  steps: ['Test: append ?next=https://evil.com or #https://evil.com', 'Check if redirect_uri validates the host', 'Verify you can redirect to an arbitrary external domain'] },
  'Script Injection': { colour: 'red',    steps: ['Check if script.src is set from user-controlled data', 'Test with a URL to your collaborator/ngrok host', 'Confirm the script is actually loaded'] },
  'Prototype Pollution': { colour: 'red', steps: ['Test: ?__proto__[polluted]=1 → check window.polluted', 'Try JSON body: {"__proto__": {"admin": true}}', 'Use ppmap or proto-find to map gadgets'] },
  'WebSocket Hijacking': { colour: 'amber', steps: ['Intercept WS handshake — check Origin header validation', 'Try CSWSH: connect to WS from a cross-origin page', 'Check if auth token is sent in URL (visible in logs)'] },
  'SSRF':             { colour: 'red',    steps: ['Replace URL with: http://169.254.169.254/latest/meta-data/', 'Test internal hostnames: http://localhost/, http://10.0.0.1/', 'Use Burp Collaborator for blind SSRF detection'] },
  'Server-Side Request Forgery': { colour: 'red', steps: ['Check if the URL param reaches a server-side HTTP call', 'Test: Burp Collaborator / webhook.site URL in the param', 'Try internal cloud metadata endpoint'] },
  'IDOR':             { colour: 'amber',  steps: ['Replace numeric ID with another user\'s ID (e.g., 1, 2, 100)', 'Test UUIDs by swapping with a second account\'s ID', 'Check if the API returns data for the swapped ID'] },
  'Broken Access Control': { colour: 'amber', steps: ['Access the endpoint without an auth token', 'Try with a lower-privileged account', 'Check if this client-side check is the only enforcement'] },
  'Privilege Escalation': { colour: 'red', steps: ['Check if the privilege field can be set in a request body', 'Try adding "role":"admin" or "isAdmin":true to a PUT/POST', 'Test mass assignment on user update endpoints'] },
  'Insecure Storage': { colour: 'amber',  steps: ['Open DevTools → Application → Local/Session Storage', 'Confirm sensitive tokens are stored here', 'Show that XSS can exfiltrate them with localStorage.getItem()'] },
  'Cookie Manipulation': { colour: 'amber', steps: ['Check if document.cookie write uses user-controlled value', 'Test session fixation: set a known session ID', 'Verify HttpOnly is not set on the cookie being written'] },
  'Sensitive Information Disclosure': { colour: 'yellow', steps: ['Test if the credential grants access to any API', 'Check the token\'s scope/permissions', 'Try: curl -H "Authorization: Bearer <token>" <api_url>'] },
  'GraphQL Introspection / Batching': { colour: 'amber', steps: ['Send: {"query":"{__schema{types{name}}}"}', 'Test query batching: wrap multiple ops in an array', 'Try alias-based rate-limit bypass'] },
  'postMessage Abuse':   { colour: 'amber', steps: ['Check if the listener validates event.origin', 'Test from: javascript:window.opener.postMessage(payload,"*")', 'Fuzz the message format for unexpected parsing'] },
  'IP Spoofing / Cache Poisoning': { colour: 'amber', steps: ['Add X-Forwarded-For: 127.0.0.1 to requests', 'Check if backend trusts the header for auth/rate-limit', 'Test cache poisoning if response is cached'] },
  'Unrestricted File Upload': { colour: 'amber', steps: ['Upload a .php, .jsp, or .html file', 'Check if Content-Type validation can be bypassed', 'Confirm upload directory is web-accessible'] },
  'Open Redirect / OAuth Abuse': { colour: 'amber', steps: ['Modify redirect_uri to point to your site', 'Check if OAuth server validates the redirect host strictly', 'Extract auth code from redirected URL'] },
}

// ── Snippet viewer helpers ─────────────────────────────────────────────────

interface SnippetLine { lineNum: number; code: string; highlighted: boolean }

function parseSnippet(snippet: string): SnippetLine[] {
  return snippet.split('\n').filter(Boolean).map(line => {
    const highlighted = line.startsWith('→')
    const pipeIdx = line.indexOf('|')
    if (pipeIdx === -1) return { lineNum: 0, code: line.trim(), highlighted }
    const lineNum = parseInt(line.slice(2, pipeIdx).trim(), 10) || 0
    const code = line.slice(pipeIdx + 2)  // skip "| "
    return { lineNum, code, highlighted }
  })
}

/** Highlight the exact matched text within a code string. */
function HighlightMatch({ code, match }: { code: string; match: string }) {
  const needle = match.trim().slice(0, 60).toLowerCase()
  if (!needle) return <>{code}</>
  const idx = code.toLowerCase().indexOf(needle)
  if (idx === -1) return <>{code}</>
  return (
    <>
      {code.slice(0, idx)}
      <mark className="bg-red-500/50 text-red-100 rounded-sm not-italic px-0.5 font-bold">
        {code.slice(idx, idx + needle.length)}
      </mark>
      {code.slice(idx + needle.length)}
    </>
  )
}

/** Extract the one-liner preview (arrow line code) from a snippet string. */
function getHighlightedLine(snippet: string): string {
  const arrowLine = snippet.split('\n').find(l => l.startsWith('→'))
  if (!arrowLine) return ''
  const pipeIdx = arrowLine.indexOf('|')
  return pipeIdx >= 0 ? arrowLine.slice(pipeIdx + 2).trim() : ''
}

/** Choose the best single-line inline preview for a collapsed finding row. */
function getInlinePreview(f: JSFinding): string | null {
  if (f.preview)                   return f.preview
  if (f.match)                     return f.match
  if (f.endpoint)                  return f.endpoint
  if (f.snippet)                   return getHighlightedLine(f.snippet)
  return null
}

// ── SnippetViewer ─────────────────────────────────────────────────────────

function SnippetViewer({ snippet, match }: { snippet: string; match?: string }) {
  const [copied, setCopied] = useState(false)
  const lines = parseSnippet(snippet)

  const copy = () => {
    navigator.clipboard.writeText(snippet).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    }).catch(() => {})
  }

  return (
    <div className="relative group rounded border border-border overflow-hidden text-xs font-mono"
         style={{ background: 'var(--color-bg)' }}>
      <button
        onClick={copy}
        className="absolute top-1.5 right-1.5 z-10 opacity-0 group-hover:opacity-100 transition-opacity
                   flex items-center gap-1 text-[10px] text-muted hover:text-white
                   px-1.5 py-0.5 rounded border border-border bg-surface"
      >
        {copied ? <Check size={10} /> : <Copy size={10} />}
        {copied ? 'copied' : 'copy'}
      </button>
      <div className="overflow-auto max-h-56 leading-[1.6]">
        {lines.map((l, i) => (
          <div key={i} className={`flex gap-2 px-2 ${l.highlighted ? 'bg-amber-950/60' : ''}`}>
            <span className="select-none shrink-0 w-8 text-right text-[10px] pt-[2px] text-gray-600">
              {l.lineNum || ''}
            </span>
            <span className={`flex-1 whitespace-pre ${l.highlighted ? 'text-amber-100' : 'text-gray-500'}`}>
              {l.highlighted && match
                ? <HighlightMatch code={l.code} match={match} />
                : l.code}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

// ── Verification hints ─────────────────────────────────────────────────────

function VerifyHints({ attack }: { attack: string }) {
  const hints = VERIFY_HINTS[attack]
  if (!hints) return null
  const border = hints.colour === 'red'
    ? 'border-red-800 bg-red-950/20'
    : hints.colour === 'amber'
      ? 'border-amber-800 bg-amber-950/20'
      : 'border-yellow-800 bg-yellow-950/20'
  const label = hints.colour === 'red'
    ? 'text-red-400'
    : hints.colour === 'amber'
      ? 'text-amber-400'
      : 'text-yellow-400'

  return (
    <div className={`rounded border p-2.5 ${border}`}>
      <p className={`text-[10px] font-bold uppercase mb-1.5 ${label}`}>How to verify</p>
      <ol className="space-y-1">
        {hints.steps.map((s, i) => (
          <li key={i} className="flex gap-2 text-xs">
            <span className="text-gray-600 shrink-0 font-mono">{i + 1}.</span>
            <span className="text-gray-300">{s}</span>
          </li>
        ))}
      </ol>
    </div>
  )
}

// ── Shared badges ──────────────────────────────────────────────────────────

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

function SourceBadge({ source, fromSM }: { source: string; fromSM?: boolean }) {
  return (
    <span className={`text-xs px-1.5 py-0.5 rounded font-mono ${
      source === 'jsanalyziz'
        ? 'text-green-400 bg-green-900/20 border border-green-700'
        : 'text-slate-400 bg-slate-800 border border-slate-600'
    }`}>
      {source === 'jsanalyziz' ? '⬡ AST' : '⬡ regex'}
      {fromSM && <span className="ml-1 text-indigo-400">·map</span>}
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

// ── SingleFindingBody — the expanded detail panel used in both views ───────

function SingleFindingBody({ f }: { f: JSFinding }) {
  const fromSM = (f.raw as any)?.from_sourcemap === true
  const matchHint = f.match ?? f.preview ?? f.endpoint

  return (
    <div className="space-y-3">
      {/* Description */}
      <p className="text-xs text-gray-300 leading-relaxed">{f.description}</p>

      {/* Metadata row */}
      <div className="flex flex-wrap gap-3 text-xs">
        {f.tainted && (
          <span className="text-red-400 border border-red-700 bg-red-900/20 px-1.5 py-0.5 rounded font-mono">
            ⚡ tainted — user input may flow here
          </span>
        )}
        {f.version && (
          <span className="text-muted">Version: <span className="text-white font-mono">{f.version}</span></span>
        )}
        {f.has_auth !== undefined && (
          <span className={f.has_auth ? 'text-green-400' : 'text-red-400'}>
            {f.has_auth ? <ShieldCheck size={11} className="inline mr-1" /> : <ShieldOff size={11} className="inline mr-1" />}
            {f.has_auth ? 'Auth header detected nearby' : 'No auth header nearby'}
          </span>
        )}
        {fromSM && (
          <span className="text-indigo-400 border border-indigo-700 bg-indigo-900/20 px-1.5 py-0.5 rounded text-[10px] font-mono">
            from source map
          </span>
        )}
      </div>

      {/* Credential preview */}
      {f.preview && (
        <div>
          <p className="text-[10px] text-muted uppercase mb-1">Credential Preview</p>
          <code className="text-xs text-yellow-300 bg-yellow-900/20 px-2 py-1 rounded font-mono break-all">
            {f.preview}
          </code>
        </div>
      )}

      {/* Endpoint */}
      {f.endpoint && (
        <div>
          <p className="text-[10px] text-muted uppercase mb-1">Extracted Value</p>
          <code className="text-xs text-cyan-300 font-mono break-all">{f.endpoint}</code>
        </div>
      )}

      {/* Code snippet with highlighting */}
      {f.snippet && (
        <div>
          <p className="text-[10px] text-muted uppercase mb-1">
            Code — line {f.line > 0 ? f.line : '?'}
            {' '}
            <span className="normal-case font-normal">
              (highlighted line = matched expression{matchHint ? '; red = exact match' : ''})
            </span>
          </p>
          <SnippetViewer snippet={f.snippet} match={matchHint} />
        </div>
      )}

      {/* Verification steps */}
      <VerifyHints attack={f.attack} />

      {/* Raw descriptor (debug) */}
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
  )
}

// ── Endpoints table ─────────────────────────────────────────────────────────

function EndpointsTable({ findings }: { findings: JSFinding[] }) {
  const [expanded, setExpanded]       = useState<string | null>(null)
  const [methodFilter, setMethodFilter] = useState('')
  const [hideAuth, setHideAuth]       = useState(false)
  const [searchText, setSearchText]   = useState('')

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

  const methods  = useMemo(() => {
    const s = new Set(findings.filter(f => f.type === 'endpoint').map(f => f.method ?? '?'))
    return [...s].sort()
  }, [findings])

  const noAuth = findings.filter(f => f.type === 'endpoint' && !f.has_auth).length
  const sensit = findings.filter(f => f.type === 'endpoint' && f.sensitive).length

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Stats bar */}
      <div className="flex items-center gap-4 px-4 py-2 border-b border-border shrink-0 text-xs text-muted">
        <span><span className="text-white font-mono">{findings.filter(f => f.type === 'endpoint').length}</span> endpoints</span>
        <span className="text-red-400"><ShieldOff size={11} className="inline mr-1" />{noAuth} unauthenticated</span>
        <span className="text-amber-400"><AlertTriangle size={11} className="inline mr-1" />{sensit} sensitive paths</span>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2 px-4 py-2 border-b border-border shrink-0">
        <input value={searchText} onChange={e => setSearchText(e.target.value)}
               placeholder="Filter endpoint / file…" className="filter-input flex-1 min-w-[200px]" />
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
                  <tr className="table-row-hover cursor-pointer"
                      onClick={() => setExpanded(p => p === f.id ? null : f.id)}>
                    <td className="px-4 py-2.5">
                      <MethodBadge method={method} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-white max-w-xs truncate">
                      <span className={sensitive ? 'text-amber-300' : ''}>{epUrl}</span>
                      {fromSM && <span className="ml-1.5 text-[10px] text-indigo-400 border border-indigo-700 bg-indigo-900/20 px-1 py-0.5 rounded">map</span>}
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
                  {open && (
                    <tr style={{ background: 'var(--color-surface)' }}>
                      <td colSpan={5} className="px-4 pb-4 pt-2 pl-20">
                        <SingleFindingBody f={f} />
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              )
            })}
            {endpoints.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-12 text-center text-muted">
                  No endpoints found{hideAuth ? ' without auth' : ''}{searchText ? ` matching "${searchText}"` : ''}.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

// ── Files grouped view ─────────────────────────────────────────────────────

function FilesView({ findings }: { findings: JSFinding[] }) {
  const [expandedFile,    setExpandedFile]    = useState<string | null>(null)
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null)

  const grouped = useMemo(() => {
    const map: Record<string, JSFinding[]> = {}
    for (const f of findings) {
      const url = f.source_url || '(unknown)'
      if (!map[url]) map[url] = []
      map[url].push(f)
    }
    return Object.entries(map).sort((a, b) => b[1].length - a[1].length)
  }, [findings])

  return (
    <div className="flex-1 overflow-auto divide-y" style={{ borderColor: 'var(--color-border)' }}>
      {grouped.map(([url, fileFndings]) => {
        const filename = url.split('/').pop()?.split('?')[0]?.split('#')[0] || url
        const open     = expandedFile === url
        const typeCount: Record<string, number> = {}
        for (const f of fileFndings) typeCount[f.type] = (typeCount[f.type] ?? 0) + 1
        const highCount = fileFndings.filter(f => f.confidence === 'high').length

        return (
          <div key={url}>
            {/* File header row */}
            <button
              className="w-full flex items-start gap-3 px-4 py-3 hover:bg-panel/60 text-left transition-colors"
              onClick={() => setExpandedFile(p => p === url ? null : url)}
            >
              <span className="mt-1 text-muted shrink-0">
                {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              </span>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono text-sm text-white">{filename}</span>
                  {highCount > 0 && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded border border-red-700 bg-red-900/30 text-red-400 font-mono">
                      {highCount} high
                    </span>
                  )}
                  <span className="text-xs text-muted">({fileFndings.length} finding{fileFndings.length !== 1 ? 's' : ''})</span>
                </div>
                <p className="text-[10px] text-muted truncate font-mono mt-0.5">{url}</p>
                {/* Type breakdown badges */}
                <div className="flex gap-1 mt-1.5 flex-wrap">
                  {Object.entries(typeCount)
                    .sort((a, b) => b[1] - a[1])
                    .map(([type, count]) => {
                      const meta = TYPE_META[type]
                      return meta ? (
                        <span key={type} className={`inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded border font-mono ${meta.colour}`}>
                          {count}× {meta.label}
                        </span>
                      ) : null
                    })}
                </div>
              </div>
            </button>

            {/* Expanded: findings within this file */}
            {open && (
              <div className="pl-8 border-t divide-y" style={{ borderColor: 'var(--color-border)' }}>
                {fileFndings.sort((a, b) => b.score - a.score).map(f => {
                  const fOpen      = expandedFinding === f.id
                  const inlineCode = getInlinePreview(f)

                  return (
                    <div key={f.id}>
                      <button
                        onClick={() => setExpandedFinding(p => p === f.id ? null : f.id)}
                        className="w-full flex items-start gap-3 px-4 py-2.5 text-left hover:bg-panel/40 transition-colors"
                      >
                        <span className="mt-0.5 text-muted shrink-0">
                          {fOpen ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                        </span>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <TypeBadge type={f.type} />
                            <ConfidenceBadge value={f.confidence} />
                            {f.tainted && (
                              <span className="text-[10px] text-red-400 border border-red-700 bg-red-900/20 px-1 py-0.5 rounded font-mono">tainted</span>
                            )}
                            <span className="text-sm text-white">{f.name}</span>
                          </div>
                          {/* Inline code preview */}
                          {inlineCode && (
                            <p className="text-xs font-mono text-amber-400/90 truncate mt-0.5 max-w-[600px]">
                              {inlineCode}
                            </p>
                          )}
                        </div>
                        {f.line > 0 && (
                          <span className="text-[10px] font-mono text-muted shrink-0 pt-0.5">:{f.line}</span>
                        )}
                      </button>
                      {fOpen && (
                        <div className="px-4 pb-4 pl-16 space-y-3">
                          <SingleFindingBody f={f} />
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )
      })}
      {grouped.length === 0 && (
        <div className="flex items-center justify-center h-48 text-muted text-sm">
          No findings to group by file.
        </div>
      )}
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
  const [viewMode,     setViewMode]     = useState<'list' | 'files'>('list')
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

  const allFindings = useMemo(() =>
    [...liveFindings].sort((a, b) => b.score - a.score),
    [liveFindings]
  )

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
        {status && (
          <div className="flex items-center gap-1.5">
            <span className={`w-2 h-2 rounded-full ${status.jsanalyziz_bridge ? 'bg-success animate-pulse' : 'bg-muted'}`} />
            <span className="text-muted">
              JSAnalyziz bridge {status.jsanalyziz_bridge ? 'connected (AST)' : 'offline (regex only)'}
            </span>
            {!status.jsanalyziz_bridge && (
              <span className="text-muted">
                — start: <code className="text-accent">cd /home/kali/JSAnalyziz && npm run serve</code>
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
        <div className="flex gap-0.5 mr-1">
          <button
            onClick={() => setTypeFilter('')}
            className={`px-2 py-1 rounded text-xs transition-colors ${typeFilter === '' ? 'bg-accent/20 text-accent' : 'text-muted hover:text-white'}`}
          >
            All ({allFindings.filter(f => !f.likely_false_positive).length})
          </button>
          {TYPE_ORDER.map(t => (
            <button key={t}
              onClick={() => setTypeFilter(p => p === t ? '' : t)}
              className={`px-2 py-1 rounded text-xs transition-colors ${typeFilter === t ? 'bg-accent/20 text-accent' : 'text-muted hover:text-white'}`}
            >
              {TYPE_META[t]?.label ?? t} {counts[t] ? `(${counts[t]})` : ''}
            </button>
          ))}
        </div>

        {/* Search */}
        <input value={searchText} onChange={e => setSearchText(e.target.value)}
               placeholder="Search name / attack / URL…"
               className="filter-input flex-1 min-w-[160px]" />

        {/* Source filter */}
        <select value={sourceFilter} onChange={e => setSourceFilter(e.target.value)}
                className="filter-input w-28">
          <option value="">All sources</option>
          <option value="python">Regex</option>
          <option value="jsanalyziz">AST</option>
        </select>

        {/* Score slider */}
        <div className="flex items-center gap-1.5">
          <span className="text-xs text-muted">Min</span>
          <input type="range" min={0} max={100} step={5} value={minScore}
                 onChange={e => setMinScore(Number(e.target.value))}
                 className="w-20 accent-accent" />
          <span className="text-xs font-mono w-5">{minScore}</span>
        </div>

        {/* Hide FPs */}
        <label className="flex items-center gap-1.5 text-xs text-muted cursor-pointer select-none">
          <input type="checkbox" checked={hideLP}
                 onChange={e => setHideLP(e.target.checked)}
                 className="accent-accent" />
          Hide FPs
        </label>

        {/* View mode toggle */}
        <div className="flex rounded border border-border overflow-hidden ml-auto">
          <button
            onClick={() => setViewMode('list')}
            title="List view"
            className={`px-2 py-1 text-xs transition-colors ${viewMode === 'list' ? 'bg-accent/20 text-accent' : 'text-muted hover:text-white'}`}
          >
            <Shield size={12} />
          </button>
          <button
            onClick={() => setViewMode('files')}
            title="Group by file"
            className={`px-2 py-1 text-xs border-l border-border transition-colors ${viewMode === 'files' ? 'bg-accent/20 text-accent' : 'text-muted hover:text-white'}`}
          >
            <Layers size={12} />
          </button>
        </div>
      </div>

      {/* ── Settings strip ──────────────────────────────────────────────── */}
      <div className="flex items-center gap-3 px-4 py-1.5 border-b border-border/50 shrink-0 bg-surface/40 text-xs">
        <Info size={11} className="text-muted shrink-0" />
        <span className="text-muted">FP threshold:</span>
        <input type="number" min={0} max={100} value={threshold}
               onChange={e => setThreshold(Number(e.target.value))}
               className="filter-input w-14 text-center" />
        <button onClick={saveThreshold} disabled={savingThr}
                className="px-2 py-0.5 bg-accent/20 hover:bg-accent/40 text-accent rounded transition-colors disabled:opacity-50">
          {savingThr ? 'Saving…' : 'Apply'}
        </button>
        <span className="text-muted">Findings below this score are hidden as likely FPs.</span>
      </div>

      {/* ── Endpoints specialist table ───────────────────────────────────── */}
      {typeFilter === 'endpoint' && viewMode === 'list' && (
        <div className="flex-1 overflow-hidden">
          <EndpointsTable findings={allFindings} />
        </div>
      )}

      {/* ── Files grouped view ───────────────────────────────────────────── */}
      {viewMode === 'files' && (
        <FilesView findings={filtered} />
      )}

      {/* ── Standard list view ───────────────────────────────────────────── */}
      {viewMode === 'list' && typeFilter !== 'endpoint' && (
        <div className="flex-1 overflow-auto divide-y" style={{ borderColor: 'var(--color-border)' }}>
          {filtered.map(f => {
            const open       = expanded === f.id
            const inlineCode = getInlinePreview(f)
            const fromSM     = (f.raw as any)?.from_sourcemap === true

            return (
              <div key={f.id} className="table-row-hover">
                <button
                  onClick={() => toggle(f.id)}
                  className="w-full flex items-start gap-3 px-4 py-3 text-left"
                >
                  {/* Expand chevron */}
                  <span className="mt-0.5 text-muted shrink-0">
                    {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                  </span>

                  {/* Score bar */}
                  <div className="flex flex-col items-center gap-1 shrink-0 mt-0.5">
                    <ScoreBar score={f.score} />
                    <span className="text-xs font-mono text-muted">{f.score}</span>
                  </div>

                  <div className="flex-1 min-w-0 space-y-1">
                    {/* Badges + name */}
                    <div className="flex flex-wrap items-center gap-1.5">
                      <TypeBadge type={f.type} />
                      <ConfidenceBadge value={f.confidence} />
                      <SourceBadge source={f.source} fromSM={fromSM} />
                      <span className="text-sm font-semibold text-white">{f.name}</span>
                      {f.tainted && (
                        <span className="text-xs text-red-400 border border-red-700 bg-red-900/20 px-1.5 py-0.5 rounded">
                          tainted
                        </span>
                      )}
                    </div>

                    {/* Attack + source location */}
                    <p className="text-xs text-muted">{f.attack}</p>
                    <p className="text-xs font-mono truncate" style={{ color: 'var(--color-muted)' }}>
                      {f.source_url}{f.line > 0 ? `:${f.line}` : ''}
                    </p>

                    {/* Inline code preview — the key JSWZL-style addition */}
                    {!open && inlineCode && (
                      <p className="text-xs font-mono text-amber-400/90 truncate max-w-[600px] mt-0.5">
                        {inlineCode}
                      </p>
                    )}
                  </div>
                </button>

                {/* Expanded detail */}
                {open && (
                  <div className="px-4 pb-4 pl-12 space-y-3">
                    <SingleFindingBody f={f} />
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
                    ? 'All findings are below the FP threshold. Try unchecking "Hide FPs" or lowering Min Score.'
                    : 'No findings match your current filters.'}
              </p>
              {liveFindings.length > 0 && hideLP && (
                <button onClick={() => setHideLP(false)} className="text-xs text-accent hover:underline">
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

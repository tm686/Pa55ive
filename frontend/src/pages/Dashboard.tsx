import React, { useEffect, useState } from 'react'
import { Activity, Shield, Database, FileCode2, Search, AlertTriangle, Code2 } from 'lucide-react'
import type { TrafficEntry, Finding, SQLiResult, JSFinding, DOMFinding, ParamResult, AIResult } from '../types'
import { api } from '../hooks/useApi'

interface Props {
  traffic:      TrafficEntry[]
  findings:     Finding[]
  sqliResults:  SQLiResult[]
  jsFindings:   JSFinding[]
  domFindings:  DOMFinding[]
  paramResults: ParamResult[]
  aiResults:    AIResult[]
}

interface StatCard {
  label:  string
  value:  number
  icon:   React.ReactNode
  colour: string
  sub?:   string
}

export default function Dashboard({
  traffic, findings, sqliResults, jsFindings, domFindings, paramResults,
}: Props) {
  const [scope, setScope]     = useState<string[]>([])

  useEffect(() => {
    api.getScope().then((r: any) => setScope(r.scope ?? []))
  }, [])

  const highFindings   = findings.filter(f => f.confidence === 'high').length
  const mediumFindings = findings.filter(f => f.confidence === 'medium').length

  const realJsFindings = jsFindings.filter(f => !f.likely_false_positive)
  const jsHighCount    = realJsFindings.filter(f => f.confidence === 'high').length
  const jsAstCount     = jsFindings.filter(f => f.source === 'jsanalyziz').length

  const cards: StatCard[] = [
    {
      label:  'Requests Logged',
      value:  traffic.length,
      icon:   <Activity size={20} />,
      colour: 'text-accent',
      sub:    `${[...new Set(traffic.map(t => t.host))].length} unique hosts`,
    },
    {
      label:  'Findings',
      value:  findings.length,
      icon:   <Shield size={20} />,
      colour: highFindings > 0 ? 'text-danger' : 'text-warning',
      sub:    `${highFindings} high · ${mediumFindings} medium`,
    },
    {
      label:  'SQLi Results',
      value:  sqliResults.length,
      icon:   <Database size={20} />,
      colour: 'text-amber-400',
      sub:    `Tier 2+: ${sqliResults.filter(r => r.tier >= 2).length}`,
    },
    {
      label:  'JS Findings',
      value:  realJsFindings.length,
      icon:   <FileCode2 size={20} />,
      colour: jsHighCount > 0 ? 'text-danger' : 'text-purple-400',
      sub:    `${jsHighCount} high · ${jsAstCount} AST-verified`,
    },
    {
      label:  'DOM Findings',
      value:  domFindings.length,
      icon:   <Code2 size={20} />,
      colour: 'text-orange-400',
      sub:    `Sinks: ${domFindings.filter(f => f.kind === 'sink').length} · Sources: ${domFindings.filter(f => f.kind === 'source').length}`,
    },
    {
      label:  'Param Results',
      value:  paramResults.length,
      icon:   <Search size={20} />,
      colour: 'text-green-400',
      sub:    `Headers: ${paramResults.filter(r => r.kind === 'header').length}`,
    },
  ]

  // Top attack types
  const attackCounts: Record<string, number> = {}
  findings.forEach(f => { attackCounts[f.attack] = (attackCounts[f.attack] ?? 0) + 1 })
  const topAttacks = Object.entries(attackCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)

  // Recent hosts
  const recentHosts = [...new Set(traffic.map(t => t.host))].slice(0, 10)

  return (
    <div className="h-full overflow-auto p-6 space-y-6">
      {/* Scope warning */}
      {scope.length === 0 && (
        <div className="flex items-center gap-3 bg-amber-900/30 border border-amber-700/50 rounded-lg px-4 py-3 text-sm text-amber-300">
          <AlertTriangle size={16} className="shrink-0" />
          No scope defined. Active modules (SQLi, Param Miner) will not fire.
          Add targets in <span className="font-bold ml-1">Settings → Scope</span>.
        </div>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6 gap-4">
        {cards.map(card => (
          <div key={card.label} className="bg-panel border border-border rounded-lg p-4">
            <div className={`flex items-center gap-2 ${card.colour} mb-2`}>
              {card.icon}
              <span className="text-xs text-muted uppercase tracking-wider">{card.label}</span>
            </div>
            <p className="text-3xl font-bold text-white">{card.value}</p>
            {card.sub && <p className="text-xs text-muted mt-1">{card.sub}</p>}
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Top attack types */}
        <div className="bg-panel border border-border rounded-lg p-4">
          <h2 className="text-sm font-semibold text-muted uppercase tracking-wider mb-3">
            Top Attack Types
          </h2>
          {topAttacks.length === 0 ? (
            <p className="text-muted text-sm">No findings yet.</p>
          ) : (
            <ul className="space-y-2">
              {topAttacks.map(([attack, count]) => (
                <li key={attack} className="flex items-center gap-2">
                  <div
                    className="h-2 bg-accent rounded"
                    style={{ width: `${Math.min(100, (count / topAttacks[0][1]) * 100)}%`, minWidth: 8 }}
                  />
                  <span className="text-sm text-gray-300 flex-1">{attack}</span>
                  <span className="text-xs text-muted">{count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Recent hosts */}
        <div className="bg-panel border border-border rounded-lg p-4">
          <h2 className="text-sm font-semibold text-muted uppercase tracking-wider mb-3">
            Observed Hosts
          </h2>
          {recentHosts.length === 0 ? (
            <p className="text-muted text-sm">No traffic yet. Start browsing through Burp.</p>
          ) : (
            <ul className="space-y-1.5">
              {recentHosts.map(host => {
                const inScope = scope.some(s => host.includes(s) || s.includes(host))
                return (
                  <li key={host} className="flex items-center gap-2 text-sm min-w-0">
                    <span className={`w-2 h-2 rounded-full shrink-0 ${inScope ? 'bg-success' : 'bg-muted'}`} />
                    <span className="font-mono text-gray-300 truncate min-w-0" title={host}>{host}</span>
                    {inScope && <span className="text-xs text-success ml-auto shrink-0">in scope</span>}
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}

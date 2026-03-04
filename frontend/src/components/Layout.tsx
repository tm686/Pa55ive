import React, { useState, useCallback } from 'react'
import { Routes, Route } from 'react-router-dom'
import Sidebar from './Sidebar'
import { useWebSocket } from '../hooks/useWebSocket'
import type { WSEvent, TrafficEntry, Finding, SQLiResult, JSFinding, ParamResult, AIResult, DOMFinding, ScanRequest } from '../types'

// Pages
import Dashboard    from '../pages/Dashboard'
import TrafficLog   from '../pages/TrafficLog'
import Findings     from '../pages/Findings'
import SQLiModule   from '../pages/SQLiModule'
import JSAnalysis   from '../pages/JSAnalysis'
import DOMInvader   from '../pages/DOMInvader'
import ParamMiner   from '../pages/ParamMiner'
import AIAnalysis   from '../pages/AIAnalysis'
import SettingsPage from '../pages/Settings'

/**
 * Layout holds all real-time state in one place so that live WebSocket
 * events update every page simultaneously, regardless of which tab is active.
 */
export default function Layout() {
  const [wsConnected,  setWsConnected]  = useState(false)
  const [traffic,      setTraffic]      = useState<TrafficEntry[]>([])
  const [findings,     setFindings]     = useState<Finding[]>([])
  const [sqliResults,  setSQLiResults]  = useState<SQLiResult[]>([])
  const [jsFindings,   setJSFindings]   = useState<JSFinding[]>([])
  const [domFindings,  setDOMFindings]  = useState<DOMFinding[]>([])
  const [paramResults, setParamResults] = useState<ParamResult[]>([])
  const [aiResults,    setAIResults]    = useState<AIResult[]>([])
  const [scanRequests, setScanRequests] = useState<ScanRequest[]>([])

  const handleWS = useCallback((ev: WSEvent) => {
    switch (ev.type) {
      case '_connected':
        setWsConnected(true)
        break
      case '_disconnected':
        setWsConnected(false)
        break
      case 'pong':
        break
      case 'traffic': {
        const entry = (ev.data as { entry: TrafficEntry }).entry
        setTraffic(prev => [entry, ...prev].slice(0, 2000))
        break
      }
      case 'findings': {
        const items = (ev.data as { items: Finding[] }).items
        setFindings(prev => [...items, ...prev])
        break
      }
      case 'sqli_results': {
        const items = (ev.data as { items: SQLiResult[] }).items
        setSQLiResults(prev => [...items, ...prev])
        break
      }
      case 'js_findings': {
        const items = (ev.data as { items: JSFinding[] }).items
        setJSFindings(prev => [...items, ...prev].slice(0, 5000))
        break
      }
      case 'dom_findings': {
        const items = (ev.data as { items: DOMFinding[] }).items
        setDOMFindings(prev => [...items, ...prev])
        break
      }
      case 'param_results': {
        const items = (ev.data as { items: ParamResult[] }).items
        setParamResults(prev => [...items, ...prev])
        break
      }
      case 'ai_result': {
        const item = (ev.data as { item: AIResult }).item
        setAIResults(prev => [item, ...prev])
        break
      }
      case 'scan_request': {
        const item = (ev.data as { item: ScanRequest }).item
        setScanRequests(prev => [item, ...prev].slice(0, 500))
        break
      }
    }
  }, [])

  useWebSocket(handleWS)

  const jsHighCount   = jsFindings.filter(f => f.confidence === 'high' && !f.likely_false_positive).length
  const findingCount  = findings.filter(f => f.confidence === 'high').length
  const sqliCount     = sqliResults.filter(r => r.tier >= 2).length
  const domCount      = domFindings.filter(f => f.kind === 'sink').length
  const paramCount    = paramResults.length

  const sharedProps = {
    traffic, findings, sqliResults, jsFindings, domFindings, paramResults, aiResults,
  }

  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar
        wsConnected={wsConnected}
        jsHighCount={jsHighCount}
        findingCount={findingCount}
        sqliCount={sqliCount}
        domCount={domCount}
        paramCount={paramCount}
      />
      <main className="flex-1 overflow-hidden">
        <Routes>
          <Route path="/"        element={<Dashboard    {...sharedProps} />} />
          <Route path="/traffic" element={<TrafficLog   traffic={traffic} scanRequests={scanRequests} />} />
          <Route path="/findings"element={<Findings     findings={findings} traffic={traffic} />} />
          <Route path="/sqli"    element={<SQLiModule   sqliResults={sqliResults} traffic={traffic} />} />
          <Route path="/js"      element={<JSAnalysis   jsFindings={jsFindings} />} />
          <Route path="/dom"     element={<DOMInvader   domFindings={domFindings} />} />
          <Route path="/params"  element={<ParamMiner   paramResults={paramResults} traffic={traffic} />} />
          <Route path="/ai"      element={<AIAnalysis   aiResults={aiResults} traffic={traffic} />} />
          <Route path="/settings"element={<SettingsPage />} />
        </Routes>
      </main>
    </div>
  )
}

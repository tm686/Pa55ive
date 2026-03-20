import React, { useState, useCallback, useEffect } from 'react'
import { Routes, Route } from 'react-router-dom'
import Sidebar from './Sidebar'
import { useWebSocket } from '../hooks/useWebSocket'
import { api } from '../hooks/useApi'
import type { WSEvent, TrafficEntry, Finding, SQLiResult, JSFinding, ParamResult, AIResult, DOMFinding, ScanRequest, HostStack, BlindProbe, HarvestedEndpoint, ReflectionResult } from '../types'

// Pages
import Dashboard    from '../pages/Dashboard'
import TrafficLog   from '../pages/TrafficLog'
import Findings     from '../pages/Findings'
import SQLiModule   from '../pages/SQLiModule'
import JSAnalysis   from '../pages/JSAnalysis'
import DOMInvader   from '../pages/DOMInvader'
import ParamMiner   from '../pages/ParamMiner'
import AIAnalysis   from '../pages/AIAnalysis'
import SettingsPage  from '../pages/Settings'
import StackAdvisor       from '../pages/StackAdvisor'
import EndpointHarvester  from '../pages/EndpointHarvester'
import ReflectionProber   from '../pages/ReflectionProber'

/**
 * Layout holds all real-time state in one place so that live WebSocket
 * events update every page simultaneously, regardless of which tab is active.
 */
export interface ParamScanStatus {
  active:     boolean
  url:        string
  traffic_id: string
  found?:     number
  error?:     string
}

export default function Layout() {
  const [wsConnected,      setWsConnected]      = useState(false)
  const [traffic,          setTraffic]          = useState<TrafficEntry[]>([])
  const [findings,         setFindings]         = useState<Finding[]>([])
  const [sqliResults,      setSQLiResults]      = useState<SQLiResult[]>([])
  const [jsFindings,       setJSFindings]       = useState<JSFinding[]>([])
  const [domFindings,      setDOMFindings]      = useState<DOMFinding[]>([])
  const [paramResults,     setParamResults]     = useState<ParamResult[]>([])
  const [aiResults,        setAIResults]        = useState<AIResult[]>([])
  const [scanRequests,     setScanRequests]     = useState<ScanRequest[]>([])
  const [paramScanStatus,  setParamScanStatus]  = useState<ParamScanStatus | null>(null)
  const [scope,            setScope]            = useState<string[]>([])
  const [stackData,        setStackData]        = useState<Record<string, HostStack>>({})
  const [blindProbes,      setBlindProbes]      = useState<BlindProbe[]>([])
  const [blindProbeActive, setBlindProbeActive] = useState(false)
  const [harvestedEndpoints,   setHarvestedEndpoints]   = useState<HarvestedEndpoint[]>([])
  const [reflectionResults,    setReflectionResults]    = useState<ReflectionResult[]>([])
  const [reflectionActive,     setReflectionActive]     = useState(false)
  const [reflectionTrafficId,  setReflectionTrafficId]  = useState<string | null>(null)

  // Fetch scope on mount so TrafficLog can show in-scope indicators
  useEffect(() => {
    api.getScope().then((r: any) => setScope(r.scope ?? [])).catch(() => {})
  }, [])

  // Fetch existing stack data on mount (catches stacks from before page load)
  useEffect(() => {
    api.get('/stacks').then((r: any) => {
      if (r?.stacks) setStackData(r.stacks)
    }).catch(() => {})
  }, [])

  // Fetch existing harvested endpoints on mount
  useEffect(() => {
    api.get('/endpoints').then((r: any) => {
      if (r?.items) setHarvestedEndpoints(r.items)
    }).catch(() => {})
  }, [])

  // Fetch existing reflection results on mount
  useEffect(() => {
    api.get('/reflection').then((r: any) => {
      if (r?.items) setReflectionResults(r.items)
    }).catch(() => {})
  }, [])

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
      case 'param_scan_start': {
        const d = ev.data as { traffic_id: string; url: string; mode: string }
        setParamScanStatus({ active: true, url: d.url, traffic_id: d.traffic_id })
        break
      }
      case 'param_scan_done': {
        const d = ev.data as { traffic_id: string; url: string; found: number; error?: string }
        setParamScanStatus({ active: false, url: d.url, traffic_id: d.traffic_id, found: d.found, error: d.error })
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
      case 'blind_probe_start':
        setBlindProbeActive(true)
        break
      case 'blind_probe_result': {
        const item = (ev.data as { item: BlindProbe }).item
        setBlindProbes(prev => [...prev, item].slice(-1000))
        break
      }
      case 'blind_probe_done':
        setBlindProbeActive(false)
        break
      case 'stack_update': {
        const { host, hits, recs } = ev.data as { host: string; hits: any[]; recs: any[] }
        setStackData(prev => ({ ...prev, [host]: { hits, recs } }))
        break
      }
      case 'endpoint_harvested': {
        const item = (ev.data as { item: HarvestedEndpoint }).item
        setHarvestedEndpoints(prev => {
          if (prev.some(e => e.id === item.id)) return prev
          return [item, ...prev].slice(0, 5000)
        })
        break
      }
      case 'reflection_probe_start': {
        const d = ev.data as { traffic_id: string }
        setReflectionActive(true)
        setReflectionTrafficId(d.traffic_id)
        break
      }
      case 'reflection_probe_done': {
        setReflectionActive(false)
        break
      }
      case 'xss_probe_start':
        setReflectionActive(true)
        break
      case 'xss_probe_done':
        setReflectionActive(false)
        break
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
          <Route path="/traffic" element={<TrafficLog   traffic={traffic} scanRequests={scanRequests} scope={scope} />} />
          <Route path="/findings"element={<Findings     findings={findings} traffic={traffic} />} />
          <Route path="/sqli"    element={<SQLiModule   sqliResults={sqliResults} traffic={traffic} blindProbes={blindProbes} blindProbeActive={blindProbeActive} />} />
          <Route path="/js"      element={<JSAnalysis   jsFindings={jsFindings} />} />
          <Route path="/dom"     element={<DOMInvader   domFindings={domFindings} />} />
          <Route path="/params"  element={<ParamMiner   paramResults={paramResults} traffic={traffic} scanStatus={paramScanStatus} />} />
          <Route path="/ai"      element={<AIAnalysis   aiResults={aiResults} traffic={traffic} />} />
          <Route path="/stacks"     element={<StackAdvisor stackData={stackData} />} />
          <Route path="/endpoints"   element={<EndpointHarvester endpoints={harvestedEndpoints} />} />
          <Route path="/reflection"  element={
            <ReflectionProber
              reflectionResults={reflectionResults}
              traffic={traffic}
              probeActive={reflectionActive}
              activeTrafficId={reflectionTrafficId}
            />
          } />
          <Route path="/settings"   element={<SettingsPage scope={scope} onScopeChange={setScope} />} />
        </Routes>
      </main>
    </div>
  )
}

import React, { useEffect, useState } from 'react'
import { api } from '../hooks/useApi'
import { useTheme, THEMES } from '../hooks/useTheme'
import type { ModuleMap } from '../types'
import { Plus, X, Info, Download, Palette, RotateCcw } from 'lucide-react'

interface ToggleRowProps {
  name:        keyof ModuleMap
  label:       string
  description: string
  value:       boolean
  onChange:    (name: keyof ModuleMap, val: boolean) => void
  warn?:       string
}

function ToggleRow({ name, label, description, value, onChange, warn }: ToggleRowProps) {
  return (
    <div className="flex items-start justify-between py-3 border-b border-border/50">
      <div className="flex-1 pr-8">
        <p className="text-sm font-medium text-gray-200">{label}</p>
        <p className="text-xs text-muted mt-0.5">{description}</p>
        {warn && value && (
          <p className="text-xs text-amber-400 mt-1 flex items-center gap-1">
            <Info size={11} /> {warn}
          </p>
        )}
      </div>
      <button
        onClick={() => onChange(name, !value)}
        className={`relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors ${
          value ? 'bg-accent' : 'bg-border'
        }`}
      >
        <span className={`inline-block h-4 w-4 mt-0.5 rounded-full bg-white shadow transition-transform ${
          value ? 'translate-x-4' : 'translate-x-0.5'
        }`} />
      </button>
    </div>
  )
}

const MODULE_META: Array<{
  name:        keyof ModuleMap
  label:       string
  description: string
  warn?:       string
}> = [
  {
    name:        'logger',
    label:       'Traffic Logger',
    description: 'Capture all proxied request/response pairs. Cannot be disabled.',
  },
  {
    name:        'rule_engine',
    label:       'Rule Engine',
    description: 'Passively analyse each request/response for attack indicators.',
  },
  {
    name:        'js_analysis',
    label:       'JS Analysis',
    description: 'Passively analyse JavaScript responses for sources, sinks, secrets and attack surface.',
  },
  {
    name:        'sqli',
    label:       'SQL Injection Scanner',
    description: 'Enable Tier 1 (passive) and Tier 2 (error-based) SQLi detection.',
    warn:        'Only fires against in-scope hosts.',
  },
  {
    name:        'sqli_tier3',
    label:       'SQLi Tier 3 (Time-Based)',
    description: 'Enable timing-based blind SQLi. Significantly slower. Manual toggle required per scan.',
    warn:        'Only activates if Tier 2 finds nothing.',
  },
  {
    name:        'param_miner',
    label:       'Param Miner',
    description: 'Wordlist-based header and parameter guessing via response diffing.',
    warn:        'Only fires against in-scope hosts.',
  },
  {
    name:        'ai',
    label:       'AI Analysis (Ollama)',
    description: 'Send interesting requests to a local Ollama model for contextual analysis.',
    warn:        'Requires Ollama running on localhost:11434. All data stays local.',
  },
]

// Custom colour variables exposed in the theme customiser
const CUSTOM_VARS: Array<{ prop: string; label: string }> = [
  { prop: '--color-surface', label: 'Background'  },
  { prop: '--color-panel',   label: 'Panel'       },
  { prop: '--color-border',  label: 'Border'      },
  { prop: '--color-accent',  label: 'Accent'      },
  { prop: '--color-danger',  label: 'Danger'      },
  { prop: '--color-success', label: 'Success'     },
  { prop: '--color-warning', label: 'Warning'     },
  { prop: '--color-muted',   label: 'Muted text'  },
]

interface SettingsPageProps {
  scope:         string[]
  onScopeChange: (scope: string[]) => void
}

export default function SettingsPage({ scope, onScopeChange }: SettingsPageProps) {
  const [modules,   setModules]   = useState<Partial<ModuleMap>>({})
  const [newHost,   setNewHost]   = useState('')
  const [saving,    setSaving]    = useState(false)
  const [scopeErr,  setScopeErr]  = useState('')

  const { themeId, activeTheme, custom, selectTheme, setCustomVar, resetCustom } = useTheme()

  useEffect(() => {
    api.getModules().then((r: any) => setModules(r.modules ?? {}))
  }, [])

  const handleModuleToggle = async (name: keyof ModuleMap, val: boolean) => {
    if (name === 'logger') return
    setSaving(true)
    try {
      await api.setModule(name, val)
      setModules(prev => ({ ...prev, [name]: val }))
    } finally {
      setSaving(false)
    }
  }

  const handleAddScope = async () => {
    const host = newHost.trim()
    if (!host) return
    setScopeErr('')
    try {
      const r: any = await api.addScope(host)
      onScopeChange(r.scope ?? [])
      setNewHost('')
    } catch (e: any) {
      setScopeErr(e.message)
    }
  }

  const handleRemoveScope = async (host: string) => {
    const r: any = await api.removeScope(host)
    onScopeChange(r.scope ?? [])
  }

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-2xl mx-auto px-6 py-8 space-y-10">

        {/* Scope section */}
        <section>
          <h2 className="text-base font-semibold text-white mb-1">Scope</h2>
          <p className="text-xs text-muted mb-4">
            Only traffic matching these entries will be analysed. Supports path patterns — <span className="font-mono text-gray-400">example.com/api/*</span> restricts to that path prefix.
            Pattern matching is substring-based: <code className="text-accent">example.com</code> covers
            all subdomains.
          </p>

          <div className="flex gap-2 mb-3">
            <input
              value={newHost}
              onChange={e => setNewHost(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && handleAddScope()}
              placeholder="example.com  or  example.com/api/v1/*"
              className="filter-input flex-1"
            />
            <button
              onClick={handleAddScope}
              className="flex items-center gap-1 px-3 py-1.5 bg-accent hover:bg-blue-600 rounded text-sm transition-colors"
            >
              <Plus size={14} /> Add
            </button>
          </div>
          {scopeErr && <p className="text-xs text-red-400 mb-2">{scopeErr}</p>}

          <div className="space-y-1">
            {scope.length === 0 ? (
              <p className="text-muted text-xs">No scope defined.</p>
            ) : (
              scope.map(host => (
                <div key={host}
                     className="flex items-center justify-between px-3 py-1.5 bg-panel border border-border rounded text-sm font-mono text-gray-300">
                  <span>{host}</span>
                  <button onClick={() => handleRemoveScope(host)}
                          className="text-muted hover:text-red-400 transition-colors">
                    <X size={13} />
                  </button>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Module toggles */}
        <section>
          <h2 className="text-base font-semibold text-white mb-1">Modules</h2>
          <p className="text-xs text-muted mb-4">
            Toggle individual detection modules. Changes take effect immediately.
            {saving && <span className="ml-2 text-accent">Saving…</span>}
          </p>
          <div>
            {MODULE_META.map(m => (
              <ToggleRow
                key={m.name}
                name={m.name}
                label={m.label}
                description={m.description}
                value={m.name === 'logger' ? true : !!(modules[m.name])}
                onChange={handleModuleToggle}
                warn={m.warn}
              />
            ))}
          </div>
        </section>

        {/* Theme selector */}
        <section>
          <h2 className="text-base font-semibold text-white mb-1 flex items-center gap-2">
            <Palette size={15} /> Theme
          </h2>
          <p className="text-xs text-muted mb-4">
            Choose a built-in colour theme or fine-tune individual colours below.
            Changes apply instantly and persist across sessions.
          </p>

          {/* Built-in theme buttons */}
          <div className="flex flex-wrap gap-2 mb-6">
            {THEMES.map(t => (
              <button
                key={t.id}
                onClick={() => selectTheme(t.id)}
                className={`px-3 py-1.5 rounded text-sm border transition-colors ${
                  themeId === t.id
                    ? 'border-accent bg-accent/20 text-accent font-medium'
                    : 'border-border text-muted hover:border-accent/50 hover:text-gray-200'
                }`}
              >
                {t.name}
              </button>
            ))}
          </div>

          {/* Custom colour overrides */}
          <div className="space-y-3">
            <div className="flex items-center justify-between mb-1">
              <p className="text-xs text-muted font-medium uppercase tracking-wider">Custom colours</p>
              {Object.keys(custom).length > 0 && (
                <button
                  onClick={resetCustom}
                  className="flex items-center gap-1 text-xs text-muted hover:text-gray-200 transition-colors"
                >
                  <RotateCcw size={11} /> Reset to theme
                </button>
              )}
            </div>
            <div className="grid grid-cols-2 gap-3">
              {CUSTOM_VARS.map(({ prop, label }) => {
                const currentVal = custom[prop] ?? activeTheme.vars[prop] ?? '#ffffff'
                return (
                  <label key={prop} className="flex items-center gap-3 text-sm text-gray-300">
                    <input
                      type="color"
                      value={currentVal}
                      onChange={e => setCustomVar(prop, e.target.value)}
                      className="w-8 h-8 rounded border border-border bg-panel cursor-pointer"
                      title={prop}
                    />
                    <span className="text-sm">{label}</span>
                    {custom[prop] && (
                      <span className="text-xs text-accent ml-auto">{custom[prop]}</span>
                    )}
                  </label>
                )
              })}
            </div>
          </div>
        </section>

        {/* Export */}
        <section>
          <h2 className="text-base font-semibold text-white mb-1">Export</h2>
          <p className="text-xs text-muted mb-4">
            Download a report of all current findings. Data is only available while the backend is running.
            The <strong>HTML Report</strong> opens in your browser — use <kbd className="text-xs bg-panel border border-border rounded px-1 py-0.5">Ctrl+P</kbd> → <em>Save as PDF</em> to get a PDF.
          </p>
          <div className="flex flex-wrap gap-3">
            <a href="/api/export/html" target="_blank" rel="noreferrer"
               className="flex items-center gap-2 px-4 py-2 bg-accent/10 border border-accent hover:bg-accent/20 text-accent rounded text-sm transition-colors font-medium">
              <Download size={14} /> HTML Report (→ PDF)
            </a>
            <a href="/api/export/json" target="_blank" rel="noreferrer"
               className="flex items-center gap-2 px-4 py-2 bg-panel border border-border hover:border-accent rounded text-sm transition-colors">
              <Download size={14} /> JSON Report
            </a>
            <a href="/api/export/markdown" target="_blank" rel="noreferrer"
               className="flex items-center gap-2 px-4 py-2 bg-panel border border-border hover:border-accent rounded text-sm transition-colors">
              <Download size={14} /> Markdown Report
            </a>
          </div>
        </section>

      </div>
    </div>
  )
}

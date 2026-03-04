/**
 * Pa55ive Theme System
 * Applies colour themes via CSS custom properties on :root.
 * Settings are persisted in localStorage.
 */

import { useState, useEffect, useCallback } from 'react'

export interface Theme {
  id:       string
  name:     string
  vars:     Record<string, string>   // CSS custom property name → value
}

// ---------------------------------------------------------------------------
// Built-in themes
// ---------------------------------------------------------------------------
export const THEMES: Theme[] = [
  {
    id:   'dark',
    name: 'Dark (Default)',
    vars: {
      '--color-surface':  '#0f1117',
      '--color-panel':    '#161b27',
      '--color-border':   '#1e2535',
      '--color-muted':    '#8892a4',
      '--color-accent':   '#3b82f6',
      '--color-success':  '#22c55e',
      '--color-warning':  '#f59e0b',
      '--color-danger':   '#ef4444',
      '--color-text':     '#e2e8f0',
    },
  },
  {
    id:   'midnight',
    name: 'Midnight',
    vars: {
      '--color-surface':  '#05070d',
      '--color-panel':    '#0b0e1a',
      '--color-border':   '#151c30',
      '--color-muted':    '#6b7a99',
      '--color-accent':   '#818cf8',   // indigo
      '--color-success':  '#34d399',
      '--color-warning':  '#fbbf24',
      '--color-danger':   '#f87171',
      '--color-text':     '#c7d2fe',
    },
  },
  {
    id:   'dracula',
    name: 'Dracula',
    vars: {
      '--color-surface':  '#282a36',
      '--color-panel':    '#21222c',
      '--color-border':   '#44475a',
      '--color-muted':    '#6272a4',
      '--color-accent':   '#bd93f9',   // purple
      '--color-success':  '#50fa7b',
      '--color-warning':  '#f1fa8c',
      '--color-danger':   '#ff5555',
      '--color-text':     '#f8f8f2',
    },
  },
  {
    id:   'monokai',
    name: 'Monokai',
    vars: {
      '--color-surface':  '#1e1f1c',
      '--color-panel':    '#272822',
      '--color-border':   '#3e3d31',
      '--color-muted':    '#75715e',
      '--color-accent':   '#66d9e8',   // cyan
      '--color-success':  '#a6e22e',
      '--color-warning':  '#e6db74',
      '--color-danger':   '#f92672',
      '--color-text':     '#f8f8f2',
    },
  },
  {
    id:   'slate',
    name: 'Slate',
    vars: {
      '--color-surface':  '#0f172a',
      '--color-panel':    '#1e293b',
      '--color-border':   '#334155',
      '--color-muted':    '#64748b',
      '--color-accent':   '#38bdf8',   // sky
      '--color-success':  '#4ade80',
      '--color-warning':  '#fb923c',
      '--color-danger':   '#f43f5e',
      '--color-text':     '#e2e8f0',
    },
  },
]

const STORAGE_KEY = 'pa55ive-theme'

function applyTheme(theme: Theme, custom: Record<string, string> = {}) {
  const root = document.documentElement
  const merged = { ...theme.vars, ...custom }
  for (const [prop, val] of Object.entries(merged)) {
    root.style.setProperty(prop, val)
  }
}

export function useTheme() {
  const [themeId, setThemeId]   = useState<string>('dark')
  const [custom,  setCustom]    = useState<Record<string, string>>({})

  // Load saved theme on mount
  useEffect(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '{}')
      const tid = saved.themeId ?? 'dark'
      const cus = saved.custom  ?? {}
      setThemeId(tid)
      setCustom(cus)
      const base = THEMES.find(t => t.id === tid) ?? THEMES[0]
      applyTheme(base, cus)
    } catch {
      // ignore
    }
  }, [])

  const selectTheme = useCallback((id: string) => {
    const base = THEMES.find(t => t.id === id) ?? THEMES[0]
    setThemeId(id)
    applyTheme(base, custom)
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ themeId: id, custom }))
  }, [custom])

  const setCustomVar = useCallback((prop: string, value: string) => {
    const next = { ...custom, [prop]: value }
    setCustom(next)
    const base = THEMES.find(t => t.id === themeId) ?? THEMES[0]
    applyTheme(base, next)
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ themeId, custom: next }))
  }, [themeId, custom])

  const resetCustom = useCallback(() => {
    setCustom({})
    const base = THEMES.find(t => t.id === themeId) ?? THEMES[0]
    applyTheme(base, {})
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ themeId, custom: {} }))
  }, [themeId])

  const activeTheme = THEMES.find(t => t.id === themeId) ?? THEMES[0]

  return { themeId, activeTheme, custom, selectTheme, setCustomVar, resetCustom }
}

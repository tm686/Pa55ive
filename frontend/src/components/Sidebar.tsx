import React from 'react'
import { NavLink } from 'react-router-dom'
import {
  Activity, Shield, Database, FileCode2, Code2, Search,
  Cpu, Settings, Download, Radio, Layers, GitBranch, ScanLine,
} from 'lucide-react'

interface NavItem {
  to:       string
  icon:     React.ReactNode
  label:    string
  badgeProp?: string
}

interface SidebarProps {
  wsConnected:   boolean
  jsHighCount?:  number
  findingCount?: number
  sqliCount?:    number
  domCount?:     number
  paramCount?:   number
}

export default function Sidebar({
  wsConnected,
  jsHighCount  = 0,
  findingCount = 0,
  sqliCount    = 0,
  domCount     = 0,
  paramCount   = 0,
}: SidebarProps) {
  const nav: NavItem[] = [
    { to: '/',           icon: <Activity size={16} />,   label: 'Dashboard'   },
    { to: '/traffic',    icon: <Radio size={16} />,      label: 'Traffic Log' },
    { to: '/findings',   icon: <Shield size={16} />,     label: 'Findings',    badgeProp: 'findings' },
    { to: '/sqli',       icon: <Database size={16} />,   label: 'SQLi',        badgeProp: 'sqli'     },
    { to: '/js',         icon: <FileCode2 size={16} />,  label: 'JS Analysis', badgeProp: 'js'       },
    { to: '/dom',        icon: <Code2 size={16} />,      label: 'DOM Invader', badgeProp: 'dom'      },
    { to: '/params',     icon: <Search size={16} />,     label: 'Param Miner', badgeProp: 'params'   },
    { to: '/stacks',     icon: <Layers size={16} />,     label: 'Stack Advisor' },
    { to: '/endpoints',  icon: <GitBranch size={16} />,  label: 'Endpoints'    },
    { to: '/reflection', icon: <ScanLine size={16} />,   label: 'Reflection'   },
    { to: '/ai',         icon: <Cpu size={16} />,        label: 'AI Analysis' },
    { to: '/settings',   icon: <Settings size={16} />,   label: 'Settings'    },
  ]

  const badgeCounts: Record<string, number> = {
    js:       jsHighCount,
    findings: findingCount,
    sqli:     sqliCount,
    dom:      domCount,
    params:   paramCount,
  }

  return (
    <aside className="flex flex-col w-56 min-h-screen bg-panel border-r border-border shrink-0">
      {/* Logo */}
      <div className="px-5 py-4 border-b border-border">
        <div className="flex items-center gap-2">
          <span className="text-accent font-bold text-xl tracking-widest">Pa55ive</span>
        </div>
        <div className="flex items-center gap-1.5 mt-1">
          <span className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-success' : 'bg-danger'} animate-pulse`} />
          <span className="text-xs text-muted">
            {wsConnected ? 'Backend connected' : 'Backend offline'}
          </span>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 py-3 px-2 space-y-0.5">
        {nav.map(item => {
          const badgeCount = item.badgeProp ? (badgeCounts[item.badgeProp] ?? 0) : 0
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 rounded text-sm transition-colors ${
                  isActive
                    ? 'bg-accent/20 text-accent font-medium'
                    : 'text-muted hover:text-gray-200 hover:bg-border'
                }`
              }
            >
              {item.icon}
              {item.label}
              {badgeCount > 0 && (
                <span className="ml-auto text-xs bg-danger/80 text-white px-1.5 py-0.5 rounded-full">
                  {badgeCount}
                </span>
              )}
            </NavLink>
          )
        })}
      </nav>

      {/* Export links */}
      <div className="px-2 py-3 border-t border-border space-y-0.5">
        <a
          href="/api/export/json"
          target="_blank"
          rel="noreferrer"
          className="flex items-center gap-3 px-3 py-2 rounded text-sm text-muted hover:text-gray-200 hover:bg-border transition-colors"
        >
          <Download size={16} /> Export JSON
        </a>
        <a
          href="/api/export/markdown"
          target="_blank"
          rel="noreferrer"
          className="flex items-center gap-3 px-3 py-2 rounded text-sm text-muted hover:text-gray-200 hover:bg-border transition-colors"
        >
          <Download size={16} /> Export Markdown
        </a>
      </div>
    </aside>
  )
}

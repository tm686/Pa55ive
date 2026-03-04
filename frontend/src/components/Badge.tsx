import React from 'react'

interface BadgeProps {
  value: string
  className?: string
}

const CONF_MAP: Record<string, string> = {
  high:   'badge-high',
  medium: 'badge-medium',
  low:    'badge-low',
}

const STATUS_MAP: Record<number, string> = {
  200: 'text-green-400',
  201: 'text-green-400',
  204: 'text-green-400',
  301: 'text-blue-400',
  302: 'text-blue-400',
  304: 'text-blue-400',
  400: 'text-amber-400',
  401: 'text-amber-400',
  403: 'text-amber-400',
  404: 'text-slate-400',
  500: 'text-red-400',
  502: 'text-red-400',
  503: 'text-red-400',
}

export function ConfidenceBadge({ value }: BadgeProps) {
  const cls = CONF_MAP[value.toLowerCase()] ?? 'badge-info'
  return (
    <span className={`text-xs px-2 py-0.5 rounded font-semibold ${cls}`}>
      {value.toUpperCase()}
    </span>
  )
}

export function StatusBadge({ status }: { status: number }) {
  const cls = STATUS_MAP[status] ?? 'text-slate-400'
  return <span className={`font-mono font-bold ${cls}`}>{status}</span>
}

export function MethodBadge({ method }: { method: string }) {
  const colours: Record<string, string> = {
    GET:    'text-green-400',
    POST:   'text-blue-400',
    PUT:    'text-amber-400',
    PATCH:  'text-orange-400',
    DELETE: 'text-red-400',
    HEAD:   'text-slate-400',
    OPTIONS:'text-slate-400',
  }
  const cls = colours[method.toUpperCase()] ?? 'text-slate-400'
  return <span className={`font-mono font-bold text-xs ${cls}`}>{method}</span>
}

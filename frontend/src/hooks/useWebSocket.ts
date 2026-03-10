/**
 * useWebSocket
 * Maintains a persistent WebSocket connection to the Pa55ive backend.
 * Reconnects automatically with exponential back-off.
 * Dispatches incoming events to registered listeners.
 */

import { useEffect, useRef, useCallback } from 'react'
import type { WSEvent } from '../types'

type Listener = (event: WSEvent) => void

// Always connect to 127.0.0.1 — the backend only ever runs locally.
// Using window.location.hostname can break on Ubuntu where "localhost" resolves
// to ::1 (IPv6) but uvicorn only binds to 127.0.0.1 (IPv4).
const WS_URL = 'ws://127.0.0.1:8765/ws'

// Singleton connection shared across all hook instances
let ws: WebSocket | null = null
const listeners = new Set<Listener>()
let reconnectTimer: ReturnType<typeof setTimeout> | null = null
let delay = 1000  // ms, doubles on each failure up to 30 s

function connect() {
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return

  ws = new WebSocket(WS_URL)

  ws.onopen = () => {
    delay = 1000
    // Notify listeners that the connection is up
    listeners.forEach(fn => fn({ type: '_connected', data: {} }))
    // Send a heartbeat every 25 seconds to keep the connection alive
    const hb = setInterval(() => {
      if (ws && ws.readyState === WebSocket.OPEN) ws.send('ping')
      else clearInterval(hb)
    }, 25_000)
  }

  ws.onmessage = (ev) => {
    try {
      const event: WSEvent = JSON.parse(ev.data)
      listeners.forEach(fn => fn(event))
    } catch {
      // Ignore malformed messages
    }
  }

  ws.onclose = () => {
    ws = null
    // Notify listeners that the connection dropped
    listeners.forEach(fn => fn({ type: '_disconnected', data: {} }))
    if (reconnectTimer) clearTimeout(reconnectTimer)
    reconnectTimer = setTimeout(() => {
      delay = Math.min(delay * 2, 30_000)
      connect()
    }, delay)
  }

  ws.onerror = () => {
    ws?.close()
  }
}

// Kick off the connection immediately when the module loads
connect()

export function useWebSocket(onEvent: Listener) {
  const listenerRef = useRef(onEvent)
  listenerRef.current = onEvent   // Always call the latest version

  useEffect(() => {
    const handler: Listener = (ev) => listenerRef.current(ev)
    listeners.add(handler)
    // Ensure connection is up
    connect()
    return () => { listeners.delete(handler) }
  }, [])
}

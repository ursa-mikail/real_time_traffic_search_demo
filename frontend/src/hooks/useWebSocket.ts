import { useEffect, useRef, useState, useCallback } from 'react'
import { createWebSocket } from '../lib/api'
import type { WSMessage, TrafficCapture, TrafficStats } from '../lib/types'

interface WSState {
  connected: boolean
  liveCaptures: TrafficCapture[]
  stats: TrafficStats | null
}

export function useWebSocket(onCapture?: (c: TrafficCapture) => void) {
  const [state, setState] = useState<WSState>({
    connected: false,
    liveCaptures: [],
    stats: null,
  })
  const wsRef = useRef<WebSocket | null>(null)
  const reconnectTimer = useRef<ReturnType<typeof setTimeout>>()

  const connect = useCallback(() => {
    try {
      const ws = createWebSocket()
      wsRef.current = ws

      ws.onopen = () => setState(s => ({ ...s, connected: true }))

      ws.onmessage = (e) => {
        try {
          const msg: WSMessage = JSON.parse(e.data)
          if (msg.type === 'capture') {
            const capture = msg.payload
            setState(s => ({
              ...s,
              liveCaptures: [capture, ...s.liveCaptures].slice(0, 200),
            }))
            onCapture?.(capture)
          } else if (msg.type === 'stats') {
            setState(s => ({ ...s, stats: msg.payload }))
          }
        } catch {}
      }

      ws.onclose = () => {
        setState(s => ({ ...s, connected: false }))
        reconnectTimer.current = setTimeout(connect, 3000)
      }

      ws.onerror = () => ws.close()
    } catch {
      reconnectTimer.current = setTimeout(connect, 3000)
    }
  }, [onCapture])

  useEffect(() => {
    connect()
    return () => {
      clearTimeout(reconnectTimer.current)
      wsRef.current?.close()
    }
  }, [connect])

  return state
}

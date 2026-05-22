import type { TrafficCapture, CaptureTag, TrafficStats, Service, SearchParams, KeylogInfo } from './types'

const BASE = import.meta.env.VITE_API_URL || ''

async function get<T>(path: string, params?: Record<string, string | string[] | number | boolean | undefined>): Promise<T> {
  const url = new URL(BASE + path, window.location.origin)
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === '') continue
      if (Array.isArray(v)) {
        v.forEach(item => url.searchParams.append(k, item))
      } else {
        url.searchParams.set(k, String(v))
      }
    }
  }
  const res = await fetch(url)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function fetchCaptures(params: SearchParams) {
  return get<{ captures: TrafficCapture[]; total: number; limit: number; offset: number }>(
    '/api/captures',
    params as Record<string, string | string[] | number | boolean | undefined>
  )
}

export async function fetchAutocomplete(q: string): Promise<CaptureTag[]> {
  if (!q.trim()) return []
  return get<CaptureTag[]>('/api/autocomplete', { q })
}

export async function fetchStats(): Promise<TrafficStats> {
  return get<TrafficStats>('/api/stats')
}

export async function fetchServices(): Promise<Service[]> {
  return get<Service[]>('/api/services')
}

export async function fetchProtocols(): Promise<string[]> {
  return get<string[]>('/api/protocols')
}

export async function fetchKeylogInfo(): Promise<KeylogInfo> {
  return get<KeylogInfo>('/api/keylog/info')
}

export function keylogDownloadUrl(): string {
  return new URL(BASE + '/api/keylog/download', window.location.origin).toString()
}

export function exportCSVUrl(params: SearchParams): string {
  const url = new URL(BASE + '/api/captures', window.location.origin)
  url.searchParams.set('export', 'csv')
  if (params.q)         url.searchParams.set('q', params.q)
  if (params.protocol)  url.searchParams.set('protocol', params.protocol)
  if (params.encrypted !== undefined) url.searchParams.set('encrypted', params.encrypted)
  if (params.direction) url.searchParams.set('direction', params.direction)
  if (params.sniff_mode) url.searchParams.set('sniff_mode', params.sniff_mode)
  params.tags?.forEach(t => url.searchParams.append('tags', t))
  return url.toString()
}

export function createWebSocket(): WebSocket {
  const wsBase = (import.meta.env.VITE_WS_URL || '').replace(/^http/, 'ws')
  const proto  = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const host   = wsBase || `${proto}//${window.location.host}`
  return new WebSocket(`${host}/ws`)
}

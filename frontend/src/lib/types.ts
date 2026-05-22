export interface TrafficCapture {
  id: number
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  src_service_name: string
  dst_service_name: string
  protocol: string
  app_protocol: string
  encrypted: boolean
  payload_preview: string
  payload_size: number
  tcp_flags: string
  tags: string[]
  direction: string
  sniff_mode: string
  captured_at: string
}

export interface CaptureTag {
  tag: string
  count: number
  last_seen: string
}

export interface TrafficStats {
  total_packets: number
  encrypted_count: number
  unencrypted_count: number
  a_to_b: number
  b_to_a: number
  total_bytes: number
  encrypted_pct: number
}

export interface Service {
  id: number
  name: string
  ip_address: string
  description: string
  color: string
}

export interface SearchParams {
  q?: string
  protocol?: string
  encrypted?: string
  direction?: string
  sniff_mode?: string
  tags?: string[]
  limit?: number
  offset?: number
}

export interface KeylogInfo {
  exists: boolean
  path: string
  host_path: string
  size_bytes: number
  line_count: number
  modified_at: string | null
}

export type WSMessage =
  | { type: 'capture'; payload: TrafficCapture }
  | { type: 'stats'; payload: TrafficStats }

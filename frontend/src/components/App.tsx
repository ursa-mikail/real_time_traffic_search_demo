import { useState, useEffect, useRef, useCallback } from 'react'
import { fetchCaptures, fetchAutocomplete, fetchProtocols, exportCSVUrl, fetchKeylogInfo, keylogDownloadUrl } from '../lib/api'
import { useWebSocket } from '../hooks/useWebSocket'
import type { TrafficCapture, TrafficStats, SearchParams, CaptureTag, KeylogInfo } from '../lib/types'

// ─── helpers ────────────────────────────────────────────────────────────────

function fmtBytes(b: number) {
  if (!b) return '0B'
  if (b < 1024) return `${b}B`
  if (b < 1048576) return `${(b / 1024).toFixed(1)}KB`
  return `${(b / 1048576).toFixed(2)}MB`
}

function protocolColor(p: string): string {
  const map: Record<string, string> = {
    HTTP: '#facc15', HTTPS: '#4ade80', DNS: '#38bdf8', SSH: '#a78bfa',
    gRPC: '#fb923c', TCP: '#94a3b8', TLS: '#4ade80', SMTP: '#f472b6',
    MySQL: '#fb923c', PostgreSQL: '#60a5fa', Redis: '#f87171',
    Kafka: '#34d399', AMQP: '#fbbf24', UDP: '#94a3b8',
  }
  return map[p] || '#94a3b8'
}

function dirArrow(dir: string) {
  if (dir === 'A_TO_B') return '→'
  if (dir === 'B_TO_A') return '←'
  return '↔'
}

function hexDump(text: string): string {
  const bytes = Array.from(text).map(c => c.charCodeAt(0))
  const lines: string[] = []
  for (let i = 0; i < Math.min(bytes.length, 512); i += 16) {
    const chunk = bytes.slice(i, i + 16)
    const hex = chunk.map(b => b.toString(16).padStart(2, '0')).join(' ')
    const ascii = chunk.map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('')
    lines.push(`${i.toString(16).padStart(6, '0')}  ${hex.padEnd(47)}  │${ascii}│`)
  }
  if (bytes.length > 512) lines.push(`\n… ${bytes.length - 512} more bytes truncated`)
  return lines.join('\n')
}

// ─── types ───────────────────────────────────────────────────────────────────

type CaptureState = 'running' | 'paused' | 'stopped'
type CaptureMode  = 'passive' | 'mitm'

// ─── small components ────────────────────────────────────────────────────────

function StatCard({ label, value, sub, accent }: { label: string; value: string | number; sub?: string; accent?: string }) {
  return (
    <div className="stat-card">
      <div className="stat-label">{label}</div>
      <div className="stat-value" style={accent ? { color: accent } : undefined}>{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  )
}

function Badge({ text, color }: { text: string; color?: string }) {
  return (
    <span className="badge" style={{ borderColor: color || '#334155', color: color || '#94a3b8' }}>
      {text}
    </span>
  )
}

// ─── CaptureRow ──────────────────────────────────────────────────────────────

function CaptureRow({ cap, onClick, isNew, isSelected }: {
  cap: TrafficCapture; onClick: () => void; isNew: boolean; isSelected: boolean
}) {
  return (
    <tr className={`capture-row${isNew ? ' row-flash' : ''}${isSelected ? ' row-selected' : ''}`} onClick={onClick}>
      <td className="mono time-col">{new Date(cap.captured_at).toLocaleTimeString('en-US', { hour12: false })}</td>
      <td className="mono">
        <span className="dir-badge" style={{ color: cap.direction === 'A_TO_B' ? '#4ade80' : '#60a5fa' }}>
          {dirArrow(cap.direction)}
        </span>
      </td>
      <td className="mono ip-col">
        <span className="svc-name">{cap.src_service_name || cap.src_ip}</span>
        <span className="port-num">:{cap.src_port}</span>
      </td>
      <td className="mono ip-col">
        <span className="svc-name">{cap.dst_service_name || cap.dst_ip}</span>
        <span className="port-num">:{cap.dst_port}</span>
      </td>
      <td>
        <span className="proto-badge mono" style={{ color: protocolColor(cap.app_protocol || cap.protocol) }}>
          {cap.app_protocol || cap.protocol}
        </span>
      </td>
      <td>
        {cap.encrypted
          ? <span className="enc-badge enc-yes">🔒 TLS</span>
          : <span className="enc-badge enc-no">⚠ PLAIN</span>}
      </td>
      <td className="mono size-col">{fmtBytes(cap.payload_size)}</td>
      <td className="flags-col mono">{cap.tcp_flags}</td>
      <td className="tags-col">{cap.tags?.slice(0, 3).map(t => <Badge key={t} text={t} />)}</td>
    </tr>
  )
}

// ─── Mode selector ───────────────────────────────────────────────────────────

// ─── KeylogPanel ─────────────────────────────────────────────────────────────
// Shows TLS key log file status and lets the user download it for Wireshark.
//
// ⚠ WHAT IS BEING "TRACKED" HERE?
//   Nothing about the user. The keylog file contains TLS pre-master secrets
//   written by NetSniff's own demo HTTP client (a synthetic goroutine that
//   makes outbound HTTPS requests so developers have real key material to
//   practise with). No user keystrokes, clipboard, or browser data are involved.
//   SSLKEYLOGFILE is a standard NSS/Go mechanism — you opt in deliberately by
//   running this tool.
function KeylogPanel({ onClose }: { onClose: () => void }) {
  const [info, setInfo]     = useState<KeylogInfo | null>(null)
  const [loading, setLoading] = useState(true)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    setLoading(true)
    fetchKeylogInfo()
      .then(setInfo)
      .catch(() => setInfo(null))
      .finally(() => setLoading(false))
    const t = setInterval(() => {
      fetchKeylogInfo().then(setInfo).catch(() => {})
    }, 5000)
    return () => clearInterval(t)
  }, [])

  function copyPath() {
    const p = info?.host_path ?? './frontend/tmp/sslkeylog.log'
    navigator.clipboard.writeText(p).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    })
  }

  function fmtSize(b: number) {
    if (b < 1024) return `${b} B`
    return `${(b / 1024).toFixed(1)} KB`
  }

  return (
    <div className="keylog-overlay" onClick={onClose}>
      <div className="keylog-panel" onClick={e => e.stopPropagation()}>

        {/* ── Warning banner ─────────────────────────────────────── */}
        <div className="keylog-warning-banner">
          <span className="keylog-warn-icon">⚠</span>
          <div>
            <div className="keylog-warn-title">WHAT THIS FILE TRACKS — READ FIRST</div>
            <div className="keylog-warn-body">
              This file records TLS pre-master secrets from <strong>NetSniff's own demo HTTP client</strong> —
              a synthetic goroutine that makes outbound HTTPS requests so you have real key material
              to practise Wireshark decryption with.
              <br /><br />
              <strong>It does NOT capture your keystrokes, browser traffic, clipboard, or any user input.</strong>{' '}
              SSLKEYLOGFILE is an opt-in developer debugging mechanism built into Go's TLS stack.
              You are only here because you deliberately ran NetSniff.
            </div>
          </div>
        </div>

        {/* ── Header ─────────────────────────────────────────────── */}
        <div className="keylog-header">
          <span className="keylog-title mono">🔑 TLS KEY LOG</span>
          <button className="keylog-close" onClick={onClose}>✕</button>
        </div>

        {/* ── File status ────────────────────────────────────────── */}
        {loading ? (
          <div className="keylog-status mono">Checking file…</div>
        ) : !info ? (
          <div className="keylog-status mono" style={{ color: '#f87171' }}>Could not reach backend</div>
        ) : (
          <div className="keylog-body">

            <div className="keylog-row">
              <span className="keylog-label mono">STATUS</span>
              <span className="keylog-value" style={{ color: info.exists ? '#4ade80' : '#facc15' }}>
                {info.exists ? '● ACTIVE — keys are being written' : '○ File not yet created'}
              </span>
            </div>

            <div className="keylog-row">
              <span className="keylog-label mono">HOST PATH</span>
              <span className="keylog-value mono kl-path">{info.host_path}</span>
              <button className="kl-copy-btn mono" onClick={copyPath}>{copied ? '✓ copied' : 'copy'}</button>
            </div>

            <div className="keylog-row">
              <span className="keylog-label mono">SIZE</span>
              <span className="keylog-value mono">{fmtSize(info.size_bytes)}</span>
            </div>

            <div className="keylog-row">
              <span className="keylog-label mono">ENTRIES</span>
              <span className="keylog-value mono">{info.line_count} lines</span>
            </div>

            {info.modified_at && (
              <div className="keylog-row">
                <span className="keylog-label mono">LAST WRITE</span>
                <span className="keylog-value mono">{new Date(info.modified_at).toLocaleTimeString()}</span>
              </div>
            )}

            {/* ── Actions ── */}
            <div className="keylog-actions">
              <a className="kl-btn kl-btn-download" href={keylogDownloadUrl()} download="sslkeylog.log">
                ↓ Download for Wireshark
              </a>
            </div>

            {/* ── Instructions ── */}
            <div className="keylog-instructions">
              <div className="kl-inst-title mono">HOW TO USE IN WIRESHARK</div>
              <ol className="kl-steps">
                <li>Download the file above (or open <code className="kl-code">./frontend/tmp/sslkeylog.log</code> directly)</li>
                <li>In Wireshark: <code className="kl-code">Edit → Preferences → Protocols → TLS</code></li>
                <li>Set <em>Pre-Master-Secret log filename</em> to the downloaded file</li>
                <li>Reload the capture — HTTPS traffic will now show decrypted HTTP</li>
              </ol>
              <div className="kl-inst-title mono" style={{ marginTop: 12 }}>HOW TO USE IN YOUR OWN GO CLIENT</div>
              <pre className="kl-code-block">{`keyLogFile, _ := os.OpenFile("./sslkeylog.log",
    os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)

transport := &http.Transport{
    TLSClientConfig: &tls.Config{
        KeyLogWriter: keyLogFile, // writes CLIENT_RANDOM lines
    },
}
client := &http.Client{Transport: transport}`}</pre>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function ModeSelector({ mode, onChange }: { mode: CaptureMode; onChange: (m: CaptureMode) => void }) {
  return (
    <div className="mode-selector">
      <div className="mode-label mono">MODE</div>
      <div className="mode-options">
        <button
          className={`mode-btn${mode === 'passive' ? ' mode-active' : ''}`}
          onClick={() => onChange('passive')}
          title="Passive: sniff raw packets via BPF/pcap. Cannot read TLS payload."
        >
          <span className="mode-icon">👁</span>
          <div className="mode-text">
            <span className="mode-name">PASSIVE</span>
            <span className="mode-sub">BPF · read-only · no TLS payload</span>
          </div>
        </button>
        <button
          className={`mode-btn mode-btn-mitm${mode === 'mitm' ? ' mode-active-mitm' : ''}`}
          onClick={() => onChange('mitm')}
          title="MITM: intercept and decrypt TLS traffic. Requires CA cert on clients."
        >
          <span className="mode-icon">⚡</span>
          <div className="mode-text">
            <span className="mode-name">MITM PROXY</span>
            <span className="mode-sub">intercepts TLS · full payload</span>
          </div>
        </button>
      </div>
      {mode === 'mitm' && (
        <div className="mitm-warning mono">
          ⚠ MITM mode requires client trust of your CA cert — see README
        </div>
      )}
    </div>
  )
}

// ─── Capture controls ────────────────────────────────────────────────────────

function CaptureControls({ state, mode, onStart, onPause, onResume, onStop, liveCount }: {
  state: CaptureState; mode: CaptureMode
  onStart: () => void; onPause: () => void; onResume: () => void; onStop: () => void
  liveCount: number
}) {
  const stateLabel = state === 'running' ? (mode === 'mitm' ? 'INTERCEPTING' : 'SNIFFING')
                   : state === 'paused' ? 'PAUSED' : 'STOPPED'
  const stateColor = state === 'running' ? (mode === 'mitm' ? '#fb923c' : '#4ade80')
                   : state === 'paused' ? '#facc15' : '#58738a'

  return (
    <div className="capture-controls">
      <div className="ctrl-state">
        <span className="ctrl-dot" style={{ background: stateColor, boxShadow: state === 'running' ? `0 0 8px ${stateColor}` : 'none' }} />
        <span className="mono ctrl-state-label" style={{ color: stateColor }}>{stateLabel}</span>
        {state !== 'stopped' && (
          <span className="mono live-count">{liveCount.toLocaleString()} pkts</span>
        )}
      </div>

      <div className="ctrl-btns">
        {state === 'stopped' && (
          <button className={`ctrl-btn ctrl-start${mode === 'mitm' ? ' ctrl-start-mitm' : ''}`} onClick={onStart}>
            ▶ START {mode === 'mitm' ? 'MITM' : 'CAPTURE'}
          </button>
        )}
        {state === 'running' && (
          <>
            <button className="ctrl-btn ctrl-pause" onClick={onPause} title="Pause UI feed — backend keeps capturing">⏸ PAUSE</button>
            <button className="ctrl-btn ctrl-stop" onClick={onStop} title="Stop live feed">■ STOP</button>
          </>
        )}
        {state === 'paused' && (
          <>
            <button className="ctrl-btn ctrl-resume" onClick={onResume}>▶ RESUME</button>
            <button className="ctrl-btn ctrl-stop" onClick={onStop}>■ STOP</button>
          </>
        )}
      </div>
    </div>
  )
}

// ─── Payload Panel ───────────────────────────────────────────────────────────

function PayloadPanel({ cap, mode, onClose }: { cap: TrafficCapture; mode: CaptureMode; onClose: () => void }) {
  const [tab, setTab] = useState<'raw' | 'hex' | 'info'>('raw')
  const canDecrypt = mode === 'mitm'
  const hasPayload = !!cap.payload_preview

  return (
    <div className="payload-panel">
      {/* Panel header */}
      <div className="pp-header">
        <div className="pp-title-row">
          <span className="mono pp-id">PKT #{cap.id}</span>
          <span className="pp-flow mono">
            <span style={{ color: '#4ade80' }}>{cap.src_service_name || cap.src_ip}:{cap.src_port}</span>
            <span style={{ color: '#58738a' }}> {dirArrow(cap.direction)} </span>
            <span style={{ color: '#60a5fa' }}>{cap.dst_service_name || cap.dst_ip}:{cap.dst_port}</span>
          </span>
          <span className="proto-badge mono" style={{ color: protocolColor(cap.app_protocol || cap.protocol), marginLeft: 8 }}>
            {cap.app_protocol || cap.protocol}
          </span>
          {cap.encrypted
            ? <span className="enc-badge enc-yes" style={{ marginLeft: 6 }}>🔒 TLS</span>
            : <span className="enc-badge enc-no" style={{ marginLeft: 6 }}>⚠ PLAIN</span>}
          <span className="mono pp-meta">{fmtBytes(cap.payload_size)} · {cap.tcp_flags} · {new Date(cap.captured_at).toISOString()}</span>
        </div>
        <div className="pp-tabs-row">
          <div className="pp-tabs">
            {(['raw', 'hex', 'info'] as const).map(t => (
              <button key={t} className={`ptab${tab === t ? ' ptab-active' : ''}`} onClick={() => setTab(t)}>
                {t.toUpperCase()}
              </button>
            ))}
          </div>
          <div className="pp-tags">{cap.tags?.map(t => <Badge key={t} text={t} />)}</div>
          <button className="pp-close" onClick={onClose}>✕ CLOSE</button>
        </div>
      </div>

      {/* Panel body */}
      <div className="pp-body">
        {/* RAW tab */}
        {tab === 'raw' && (
          hasPayload ? (
            <pre className="payload-content">{cap.payload_preview}</pre>
          ) : cap.encrypted ? (
            <div className="payload-encrypted">
              <div className="pe-icon">🔒</div>
              <div className="pe-content">
                <div className="pe-title">Encrypted Payload — Not Readable in {mode === 'passive' ? 'Passive Mode' : 'Current State'}</div>
                {mode === 'passive' ? (
                  <>
                    <p className="pe-desc">Passive (BPF) sniffing captures raw packets but <strong>cannot decrypt TLS</strong>. The wire data is encrypted end-to-end.</p>
                    <div className="pe-options">
                      <div className="pe-option">
                        <span className="pe-opt-label">Option 1 — Switch to MITM mode</span>
                        <span className="pe-opt-desc">Route traffic through NetSniff's TLS proxy. Install the generated CA cert on both services. Full payload visible.</span>
                        <code className="pe-cmd">Set mode → MITM PROXY above, then restart capture</code>
                      </div>
                      <div className="pe-option">
                        <span className="pe-opt-label">Option 2 — SSLKEYLOGFILE (if you control the client)</span>
                        <span className="pe-opt-desc">Export TLS session keys from the client process. Works without modifying the network path.</span>
                        <code className="pe-cmd">export SSLKEYLOGFILE=/tmp/keys.log  # then load in Wireshark</code>
                      </div>
                      <div className="pe-option">
                        <span className="pe-opt-label">Option 3 — External MITM proxy</span>
                        <code className="pe-cmd">mitmproxy --mode transparent --listen-port 8443</code>
                      </div>
                    </div>
                  </>
                ) : (
                  <p className="pe-desc">MITM proxy is active but no decrypted payload was captured for this packet. Ensure the CA cert is trusted by both services.</p>
                )}
              </div>
            </div>
          ) : (
            <div className="payload-empty">No payload data — control packet or empty body.</div>
          )
        )}

        {/* HEX tab */}
        {tab === 'hex' && (
          hasPayload ? (
            <pre className="payload-content hex-view">{hexDump(cap.payload_preview)}</pre>
          ) : (
            <div className="payload-empty">
              {cap.encrypted ? `🔒 Encrypted — hex view unavailable in ${mode === 'passive' ? 'passive' : 'current'} mode` : 'No payload data'}
            </div>
          )
        )}

        {/* INFO tab */}
        {tab === 'info' && (
          <div className="info-grid">
            <InfoRow label="SOURCE"      value={`${cap.src_ip}:${cap.src_port}${cap.src_service_name ? ` (${cap.src_service_name})` : ''}`} mono />
            <InfoRow label="DESTINATION" value={`${cap.dst_ip}:${cap.dst_port}${cap.dst_service_name ? ` (${cap.dst_service_name})` : ''}`} mono />
            <InfoRow label="DIRECTION"   value={`${cap.direction} ${dirArrow(cap.direction)}`} mono />
            <InfoRow label="APP PROTOCOL" value={cap.app_protocol || cap.protocol} mono color={protocolColor(cap.app_protocol)} />
            <InfoRow label="TRANSPORT"   value={cap.protocol} mono />
            <InfoRow label="ENCRYPTION"  value={cap.encrypted ? '🔒 TLS encrypted' : '⚠ Plaintext'} />
            <InfoRow label="CAPTURE MODE" value={mode === 'mitm' ? '⚡ MITM Proxy (payload decrypted)' : '👁 Passive BPF (TLS opaque)'} />
            <InfoRow label="PAYLOAD VISIBLE" value={hasPayload ? `Yes — ${fmtBytes(cap.payload_size)}` : canDecrypt ? 'CA cert not trusted on endpoint' : 'No — switch to MITM mode'} />
            <InfoRow label="TCP FLAGS"   value={cap.tcp_flags || '—'} mono />
            <InfoRow label="PAYLOAD SIZE" value={`${fmtBytes(cap.payload_size)} (${cap.payload_size} bytes)`} mono />
            <InfoRow label="CAPTURED AT" value={new Date(cap.captured_at).toISOString()} mono />
            <InfoRow label="PACKET ID"   value={`#${cap.id}`} mono />
            <div className="info-row full">
              <span className="info-label">TAGS</span>
              <div className="tag-list">{cap.tags?.map(t => <Badge key={t} text={t} />)}</div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function InfoRow({ label, value, mono, color }: { label: string; value: string; mono?: boolean; color?: string }) {
  return (
    <div className="info-row">
      <span className="info-label">{label}</span>
      <span className={mono ? 'mono' : ''} style={color ? { color } : undefined}>{value}</span>
    </div>
  )
}

// ─── App ─────────────────────────────────────────────────────────────────────

export default function App() {
  const [captures, setCaptures]       = useState<TrafficCapture[]>([])
  const [total, setTotal]             = useState(0)
  const [loading, setLoading]         = useState(false)
  const [params, setParams]           = useState<SearchParams>({ limit: 50, offset: 0 })
  const [search, setSearch]           = useState('')
  const [suggestions, setSuggestions] = useState<CaptureTag[]>([])
  const [showSugg, setShowSugg]       = useState(false)
  const [protocols, setProtocols]     = useState<string[]>([])
  const [selectedCap, setSelectedCap] = useState<TrafficCapture | null>(null)
  const [newIds, setNewIds]           = useState<Set<number>>(new Set())
  const [wsStats, setWsStats]         = useState<TrafficStats | null>(null)
  const [captureState, setCaptureState] = useState<CaptureState>('running')
  const [captureMode, setCaptureMode]   = useState<CaptureMode>('passive')
  const [showKeylog, setShowKeylog]     = useState(false)
  const [liveCount, setLiveCount]     = useState(0)
  const [activeFilters, setActiveFilters] = useState<string[]>([])
  const autoTimer = useRef<ReturnType<typeof setTimeout>>()

  const { connected, stats } = useWebSocket(useCallback((cap: TrafficCapture) => {
    if (captureState !== 'running') return
    setCaptures(prev => prev.some(c => c.id === cap.id) ? prev : [cap, ...prev].slice(0, 500))
    setLiveCount(n => n + 1)
    setNewIds(prev => {
      const next = new Set(prev)
      next.add(cap.id)
      setTimeout(() => setNewIds(p => { const n = new Set(p); n.delete(cap.id); return n }), 1200)
      return next
    })
  }, [captureState]))

  useEffect(() => { if (stats) setWsStats(stats) }, [stats])

  useEffect(() => {
    loadCaptures(params)
    fetchProtocols().then(setProtocols).catch(() => {})
  }, [])

  async function loadCaptures(p: SearchParams) {
    setLoading(true)
    try {
      const res = await fetchCaptures(p)
      setCaptures(res.captures || [])
      setTotal(res.total)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    clearTimeout(autoTimer.current)
    if (!search.trim()) { setSuggestions([]); return }
    autoTimer.current = setTimeout(async () => {
      const tags = await fetchAutocomplete(search)
      setSuggestions(tags || [])
      setShowSugg(true)
    }, 150)
  }, [search])

  function applySearch(q: string) {
    const next = { ...params, q, offset: 0 }
    setParams(next); loadCaptures(next); setShowSugg(false); updateFilters(next)
  }

  function updateFilters(p: SearchParams) {
    const f: string[] = []
    if (p.q) f.push(`search: ${p.q}`)
    if (p.protocol) f.push(`proto: ${p.protocol}`)
    if (p.encrypted !== undefined) f.push(p.encrypted === 'true' ? 'encrypted' : 'plaintext')
    if (p.direction) f.push(`dir: ${p.direction}`)
    setActiveFilters(f)
  }

  function setFilter(key: keyof SearchParams, val: string | undefined) {
    const next = { ...params, [key]: val || undefined, offset: 0 }
    setParams(next); loadCaptures(next); updateFilters(next)
  }

  function clearFilters() {
    const next: SearchParams = { limit: 50, offset: 0 }
    setParams(next); setSearch(''); loadCaptures(next); setActiveFilters([])
  }

  function handleModeChange(m: CaptureMode) {
    if (captureState === 'running') {
      setCaptureState('stopped')
      setLiveCount(0)
    }
    setCaptureMode(m)
  }

  function handleStart()  { setCaptureState('running'); setLiveCount(0) }
  function handlePause()  { setCaptureState('paused') }
  function handleResume() { setCaptureState('running') }
  function handleStop()   { setCaptureState('stopped'); loadCaptures(params) }

  const ds = wsStats

  return (
    <div className="app">
      {/* ── Header ── */}
      <header className="app-header">
        <div className="header-left">
          <div className="logo">
            <span className="logo-icon">◈</span>
            <span className="logo-text">NET<span className="logo-accent">SNIFF</span></span>
          </div>
          <span className="header-tagline mono">// live traffic inspector</span>
        </div>
        <div className="header-right">
          <button
            className="kl-header-btn mono"
            onClick={() => setShowKeylog(v => !v)}
            title="TLS key log — for Wireshark decryption"
          >
            🔑 KEY LOG
          </button>
          <div className={`ws-status ${connected ? 'ws-live' : 'ws-dead'}`}>
            <span className={`ws-dot ${connected ? 'dot-live' : 'dot-dead'}`} />
            <span className="mono">{connected ? 'CONNECTED' : 'RECONNECTING'}</span>
          </div>
        </div>
      </header>

      {/* ── Stats bar ── */}
      {ds && (
        <div className="stats-bar">
          <StatCard label="TOTAL PACKETS" value={ds.total_packets.toLocaleString()} />
          <StatCard label="ENCRYPTED"     value={ds.encrypted_count.toLocaleString()} accent="#4ade80" sub={`${ds.encrypted_pct.toFixed(1)}%`} />
          <StatCard label="PLAINTEXT"     value={ds.unencrypted_count.toLocaleString()} accent="#facc15" />
          <StatCard label="A → B"         value={ds.a_to_b.toLocaleString()} accent="#4ade80" />
          <StatCard label="B → A"         value={ds.b_to_a.toLocaleString()} accent="#60a5fa" />
          <StatCard label="TOTAL BYTES"   value={fmtBytes(ds.total_bytes)} />
        </div>
      )}

      {/* ── Control bar: mode + capture controls + search + filters ── */}
      <div className="control-bar">
        {/* Row 1: mode selector + capture controls */}
        <div className="control-row-1">
          <ModeSelector mode={captureMode} onChange={handleModeChange} />
          <div className="control-divider" />
          <CaptureControls
            state={captureState} mode={captureMode}
            onStart={handleStart} onPause={handlePause}
            onResume={handleResume} onStop={handleStop}
            liveCount={liveCount}
          />
        </div>

        {/* Row 2: search + filters */}
        <div className="control-row-2">
          <div className="search-wrap">
            <span className="search-icon mono">⌕</span>
            <input
              className="search-input mono"
              placeholder="Search by IP, protocol, tag, payload… (autocomplete active)"
              value={search}
              onChange={e => setSearch(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter') applySearch(search); if (e.key === 'Escape') setShowSugg(false) }}
              onFocus={() => suggestions.length > 0 && setShowSugg(true)}
              onBlur={() => setTimeout(() => setShowSugg(false), 200)}
              autoComplete="off"
            />
            {search && <button className="clear-search" onClick={() => { setSearch(''); applySearch('') }}>✕</button>}
            {showSugg && suggestions.length > 0 && (
              <div className="suggestions">
                <div className="sugg-header mono">TAG SUGGESTIONS</div>
                {suggestions.map(s => (
                  <div key={s.tag} className="sugg-item" onMouseDown={() => { setSearch(s.tag); applySearch(s.tag) }}>
                    <span className="sugg-tag">{s.tag}</span>
                    <span className="sugg-count mono">{s.count.toLocaleString()} hits</span>
                  </div>
                ))}
              </div>
            )}
          </div>
          <button className="search-btn" onClick={() => applySearch(search)}>SEARCH</button>
          <a className="export-btn" href={exportCSVUrl(params)} download>↓ CSV</a>

          <div className="filter-sep" />
          <span className="filter-label mono">FILTER:</span>
          <select className="filter-select mono" value={params.protocol || ''} onChange={e => setFilter('protocol', e.target.value)}>
            <option value="">All Protocols</option>
            {protocols.map(p => <option key={p} value={p}>{p}</option>)}
          </select>
          <select className="filter-select mono" value={params.encrypted || ''} onChange={e => setFilter('encrypted', e.target.value)}>
            <option value="">Enc: Any</option>
            <option value="true">🔒 Encrypted</option>
            <option value="false">⚠ Plaintext</option>
          </select>
          <select className="filter-select mono" value={params.direction || ''} onChange={e => setFilter('direction', e.target.value)}>
            <option value="">Dir: Both</option>
            <option value="A_TO_B">→ A to B</option>
            <option value="B_TO_A">← B to A</option>
          </select>
          {activeFilters.length > 0 && (
            <>
              {activeFilters.map(f => <span key={f} className="active-filter mono">{f}</span>)}
              <button className="clear-filters mono" onClick={clearFilters}>CLEAR ALL</button>
            </>
          )}
        </div>
      </div>

      {/* ── Main: table + payload split ── */}
      <div className={`main-content${selectedCap ? ' split' : ''}`}>
        <div className="table-pane">
          <div className="table-header-row">
            <span className="mono table-count">{total.toLocaleString()} packets</span>
            {loading && <span className="loading-indicator mono">QUERYING…</span>}
            {captureState === 'paused' && <span className="state-chip paused-chip mono">⏸ PAUSED — backend still capturing</span>}
            {captureState === 'stopped' && <span className="state-chip stopped-chip mono">■ STOPPED — showing DB snapshot</span>}
          </div>
          <div className="table-scroll">
            <table className="capture-table">
              <thead>
                <tr>
                  {['TIME','DIR','SOURCE','DESTINATION','PROTOCOL','ENCRYPTION','SIZE','FLAGS','TAGS'].map(h => (
                    <th key={h} className="mono">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {captures.length === 0 && !loading && (
                  <tr><td colSpan={9} className="empty-state">
                    <div className="empty-inner">
                      <span className="empty-icon">◈</span>
                      <p>No packets captured yet.</p>
                      <p className="mono">Press START to begin {captureMode === 'mitm' ? 'MITM interception' : 'passive sniffing'}…</p>
                    </div>
                  </td></tr>
                )}
                {captures.map(cap => (
                  <CaptureRow
                    key={cap.id} cap={cap} isNew={newIds.has(cap.id)} isSelected={selectedCap?.id === cap.id}
                    onClick={() => setSelectedCap(prev => prev?.id === cap.id ? null : cap)}
                  />
                ))}
              </tbody>
            </table>
          </div>
          {total > (params.limit || 50) && (
            <div className="pagination">
              <button className="page-btn mono"
                disabled={(params.offset || 0) === 0}
                onClick={() => { const n = { ...params, offset: Math.max(0, (params.offset||0)-(params.limit||50)) }; setParams(n); loadCaptures(n) }}>
                ← PREV
              </button>
              <span className="mono page-info">
                {Math.floor((params.offset||0)/(params.limit||50))+1} / {Math.ceil(total/(params.limit||50))}
              </span>
              <button className="page-btn mono"
                disabled={(params.offset||0)+(params.limit||50) >= total}
                onClick={() => { const n = { ...params, offset: (params.offset||0)+(params.limit||50) }; setParams(n); loadCaptures(n) }}>
                NEXT →
              </button>
            </div>
          )}
        </div>

        {selectedCap && (
          <PayloadPanel cap={selectedCap} mode={captureMode} onClose={() => setSelectedCap(null)} />
        )}
      </div>

      {/* ── Help bar ── */}
      <div className="help-bar">
        <span className="help-item mono">💡 Click any row to open payload inspector</span>
        <span className="help-item mono">👁 Passive: sees headers, no TLS content&nbsp;&nbsp;⚡ MITM: full decrypted payload</span>
        <span className="help-item mono">▶ ⏸ ■ Start / Pause / Stop live capture</span>
        <span className="help-item mono">↓ CSV exports current filtered view (up to 10k rows)</span>
        <span className="help-item mono">🔑 KEY LOG → TLS session keys for Wireshark (demo client only — not your traffic)</span>
      </div>

      {/* ── Keylog panel overlay ── */}
      {showKeylog && <KeylogPanel onClose={() => setShowKeylog(false)} />}
    </div>
  )
}

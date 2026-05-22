# ◈ NetSniff — Live Traffic Inspector

A full-stack network traffic inspector with real-time UI, autocomplete search, and CSV export. Built with Go + PostgreSQL (backend) and React + TypeScript (frontend).

---

## Quick Start

```bash
./up.sh        # Build & start everything
./down.sh      # Stop containers (data preserved)
./clean.sh     # Full teardown + data wipe
```

| Service   | URL                          |
|-----------|------------------------------|
| UI        | http://localhost:3000        |
| API       | http://localhost:8080/api    |
| WebSocket | ws://localhost:8080/ws       |
| Postgres  | localhost:5432               |

---

## Architecture

```
┌─────────────────────┐        ┌──────────────────────┐
│   React Frontend    │◄──WS──►│    Go Backend         │
│   (Vite + TS)       │◄──REST─│    (Echo + gopacket)  │
│   Port 3000         │        │    Port 8080          │
└─────────────────────┘        └──────────┬───────────┘
                                           │
                                ┌──────────▼───────────┐
                                │     PostgreSQL        │
                                │   Port 5432          │
                                │   pg_trgm (fuzzy)     │
                                └──────────────────────┘
```

---

## UI Features

| Feature | Description |
|---|---|
| **Live stream** | WebSocket pushes new packets in real-time |
| **Pause/Resume** | Freeze the live feed without losing data |
| **Smart search** | Searches IPs, protocols, tags, and payload |
| **Autocomplete** | Suggests tags from DB as you type (150ms debounce) |
| **Filter bar** | Protocol, encryption, and direction filters |
| **Packet detail** | Click any row for full breakdown + payload preview |
| **CSV export** | Exports current filtered view (up to 10,000 rows) |
| **Stats bar** | Live totals: packets, bytes, encryption %, direction split |

---

## Enabling Real Packet Sniffing

By default, NetSniff runs in **demo mode** — it generates simulated traffic to let you explore the UI. To capture real packets:

### 1. Configure your target IPs
Edit `docker-compose.yml`:
```yaml
environment:
  TARGET_IPS: "192.168.1.100,10.0.0.50"  # Your actual service IPs
  NET_INTERFACE: "eth0"                   # Your network interface
  SNIFF_ENABLED: "true"
```

### 2. Enable raw socket capabilities
Uncomment in `docker-compose.yml`:
```yaml
cap_add:
  - NET_ADMIN
  - NET_RAW
# network_mode: host   # Uncomment to sniff host network
```

### 3. Rebuild
```bash
./up.sh
```

> **Note:** Real sniffing requires libpcap and root/CAP_NET_RAW. Passive sniffing **cannot decrypt TLS** — see below.

---

## Decrypting TLS Traffic

### Option A: SSLKEYLOGFILE (if you control the client)
```go
// In your Go HTTP client:
keyLogFile, _ := os.OpenFile("/tmp/sslkeylog.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
transport := &http.Transport{
    TLSClientConfig: &tls.Config{
        KeyLogWriter: keyLogFile,
    },
}
```
Then point Wireshark at the file: **Edit → Preferences → Protocols → TLS → Pre-Master-Secret log**.

### Option B: MITM Proxy (no source access needed)
```bash
# Install mitmproxy
pip install mitmproxy

# Transparent proxy on port 8443
mitmproxy --mode transparent --listen-port 8443

# Route traffic through it (iptables)
iptables -t nat -A PREROUTING -p tcp --dport 443 -j REDIRECT --to-port 8443

# Install mitmproxy CA cert on clients
# ~/.mitmproxy/mitmproxy-ca-cert.pem
```

### Option C: dime-a-tap (Go-native MITM)
```bash
go install github.com/syncsynchalt/dime-a-tap/cmds/dime-a-tap@latest
dime-a-tap ca-init /tmp/cadir
dime-a-tap -cadir /tmp/cadir -capturedir /tmp/captures 443
```

---

## Database Schema

```sql
traffic_captures     -- Every captured packet
  id, src_ip, dst_ip, src_port, dst_port
  src_service_id, dst_service_id   -- FK to services
  protocol, app_protocol           -- TCP/UDP + HTTP/HTTPS/gRPC/etc
  encrypted, payload_preview, payload_size
  tcp_flags, tags[], direction
  captured_at

services             -- Known services registry
  id, name, ip_address, description, color

capture_tags         -- Tag autocomplete index (with pg_trgm)
  tag, count, last_seen
```

---

## API Reference

| Endpoint | Description |
|---|---|
| `GET /api/captures` | Search captures (q, protocol, encrypted, direction, tags, limit, offset) |
| `GET /api/captures?export=csv` | Download filtered results as CSV |
| `GET /api/autocomplete?q=` | Tag autocomplete suggestions |
| `GET /api/stats` | Aggregate statistics |
| `GET /api/services` | Registered services |
| `GET /api/protocols` | Distinct protocols seen |
| `WS /ws` | Live packet stream + stats |

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | postgres://... | PostgreSQL DSN |
| `PORT` | `8080` | Backend HTTP port |
| `TARGET_IPS` | `192.168.1.100,10.0.0.50` | Comma-separated IPs to monitor |
| `NET_INTERFACE` | auto-detect | Network interface for sniffing |
| `SNIFF_ENABLED` | `false` | Enable real pcap capture |

---

## Tech Stack

- **Backend**: Go 1.22, Echo, gopacket, pgx/v5, gorilla/websocket
- **Frontend**: React 18, TypeScript, Vite, date-fns
- **Database**: PostgreSQL 16, pg_trgm extension
- **Infrastructure**: Docker Compose, Nginx (reverse proxy)

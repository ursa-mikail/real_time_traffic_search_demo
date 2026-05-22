#!/usr/bin/env bash
# =========================================================
# up.sh — Build & start NetSniff, then detach cleanly
# =========================================================
set -euo pipefail
cd "$(dirname "$0")"

MODE="${1:-passive}"   # passive | mitm

if [[ "$MODE" != "passive" && "$MODE" != "mitm" ]]; then
  echo "Usage: $0 [passive|mitm]"
  echo "  passive  — pcap read-only sniffing (default)"
  echo "  mitm     — intercept + decrypt via proxy"
  exit 1
fi

echo "╔══════════════════════════════════════╗"
echo "║       NetSniff — Starting up         ║"
echo "║       Mode: $MODE$(printf '%*s' $((25 - ${#MODE})) '')║"
echo "╚══════════════════════════════════════╝"
echo ""

# Export mode so docker-compose / backend can read it
export SNIFF_MODE="$MODE"

# Free ports if occupied
for PORT in 3000 8080 5432; do
  PID=$(lsof -ti tcp:"$PORT" 2>/dev/null || true)
  if [ -n "$PID" ]; then
    echo "  → Freeing port $PORT (PID $PID)..."
    kill -9 "$PID" 2>/dev/null || true
  fi
done

echo "  → Building & starting containers (mode=$MODE)..."
docker compose up --build -d

# Wait for backend health
echo "  → Waiting for backend..."
for i in $(seq 1 30); do
  if curl -sf http://localhost:8080/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# Wait for frontend
echo "  → Waiting for frontend..."
for i in $(seq 1 20); do
  if curl -sf http://localhost:3000 >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo ""
echo "╔══════════════════════════════════════════════════╗"
echo "║  ✅  NetSniff is ready!                          ║"
echo "╠══════════════════════════════════════════════════╣"
echo "║  UI         →  http://localhost:3000             ║"
echo "║  API        →  http://localhost:8080/api         ║"
echo "║  WebSocket  →  ws://localhost:8080/ws            ║"
echo "║  Postgres   →  localhost:5432  (db: netsniff)    ║"
echo "╠══════════════════════════════════════════════════╣"
printf "║  Mode       →  %-34s║\n" "$MODE"
echo "║  CSV tag    →  sniff_mode column in export       ║"
echo "╠══════════════════════════════════════════════════╣"
echo "║  Logs:   docker compose logs -f                  ║"
echo "║  Stop:   ./down.sh                               ║"
echo "║  Wipe:   ./clean.sh                              ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""

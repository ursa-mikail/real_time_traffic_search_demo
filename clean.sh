#!/usr/bin/env bash
set -euo pipefail

echo "╔══════════════════════════════════════╗"
echo "║       NetSniff — Full cleanup        ║"
echo "╚══════════════════════════════════════╝"

read -p "  This will DELETE all captured data. Continue? [y/N] " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
  echo "  Aborted."
  exit 0
fi

# Stop and remove containers + volumes
docker compose down -v --remove-orphans

# Remove built images
docker rmi netsniff-backend netsniff-frontend 2>/dev/null || true

# Release ports
for PORT in 3000 8080 5432; do
  PID=$(lsof -ti tcp:$PORT 2>/dev/null || true)
  if [ -n "$PID" ]; then
    echo "  → Releasing port $PORT..."
    kill -9 $PID 2>/dev/null || true
  fi
done

echo ""
echo "✓ Clean complete — all data and images removed."

#!/usr/bin/env bash
set -euo pipefail

echo "╔══════════════════════════════════════╗"
echo "║       NetSniff — Shutting down       ║"
echo "╚══════════════════════════════════════╝"

docker compose down

echo ""
echo "✓ All containers stopped."
echo "  (Data is preserved in Docker volume)"
echo "  To also remove data, run: ./clean.sh"

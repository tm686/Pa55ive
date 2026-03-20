#!/usr/bin/env bash
# Pa55ive - Start Script
# Starts the FastAPI backend and React frontend in parallel.
# Kill with Ctrl+C – both processes are stopped cleanly.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[Pa55ive]${NC} $*"; }
warn()  { echo -e "${YELLOW}[Pa55ive]${NC} $*"; }
die()   { echo -e "${RED}[Pa55ive] FATAL:${NC} $*"; exit 1; }

JSANALYZIZ_DIR="${JSANALYZIZ_DIR:-/home/kali/JSAnalyziz}"

# =============================================================================
# Pre-flight checks
# =============================================================================

# Node.js — must be >= 18
if ! command -v node >/dev/null 2>&1; then
    die "node not found. Install Node.js 18+ (https://nodejs.org)"
fi
NODE_MAJOR=$(node -e 'process.stdout.write(String(process.versions.node.split(".")[0]))')
if [ "$NODE_MAJOR" -lt 18 ]; then
    die "Node.js $NODE_MAJOR detected — Pa55ive requires Node 18+. Please upgrade."
fi

# Python 3
if ! command -v python3 >/dev/null 2>&1; then
    die "python3 not found. Install Python 3.10+."
fi

# Frontend node_modules
if [ ! -d "$SCRIPT_DIR/frontend/node_modules" ]; then
    warn "frontend/node_modules missing — running npm install..."
    cd "$SCRIPT_DIR/frontend" && npm install --silent
    cd "$SCRIPT_DIR"
fi

# Ports — warn early if something is already listening
for port in 8765 5173 43110; do
    if ss -tlnH "sport = :$port" 2>/dev/null | grep -q "$port" || \
       lsof -iTCP:"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
        warn "Port $port is already in use — the service on that port may conflict."
    fi
done

# =============================================================================
# Shutdown handler
# =============================================================================

PIDS=()
cleanup() {
    info "Shutting down..."
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    info "All processes stopped. All session data has been cleared."
    exit 0
}
trap cleanup INT TERM

# =============================================================================
# JSAnalyziz (optional — AST-based JS analysis)
# =============================================================================

if [ -f "$JSANALYZIZ_DIR/package.json" ]; then
    info "Starting JSAnalyziz AST bridge on http://127.0.0.1:43110"
    cd "$JSANALYZIZ_DIR"
    # Use node directly (avoids ESM symlink resolution bug on Node 18 / Ubuntu)
    node src/cli.js serve --host 127.0.0.1 --port 43110 &
    PIDS+=($!)
    cd "$SCRIPT_DIR"
else
    warn "JSAnalyziz not found at $JSANALYZIZ_DIR — JS analysis will use built-in regex only."
    warn "  To enable AST analysis: set JSANALYZIZ_DIR or install to $JSANALYZIZ_DIR"
fi

# =============================================================================
# Backend (FastAPI)
# =============================================================================

info "Starting FastAPI backend on http://127.0.0.1:8765"
cd "$SCRIPT_DIR/backend"
python3 -m uvicorn main:app --host 127.0.0.1 --port 8765 --log-level warning &
PIDS+=($!)
cd "$SCRIPT_DIR"

# Give the backend a moment to bind before the frontend tries to proxy it
sleep 1

# =============================================================================
# Frontend (Vite / React)
# =============================================================================

info "Starting React frontend on http://localhost:5173"
cd "$SCRIPT_DIR/frontend"

# Node 18 on Ubuntu has a bug where following .bin/ symlinks loses the package's
# "type":"module" context, causing an ESM SyntaxError. Invoking the Vite entry
# point directly via `node` bypasses the symlink entirely and works on all
# platforms (Kali, Ubuntu, macOS).
if [ -f "node_modules/vite/bin/vite.js" ]; then
    node node_modules/vite/bin/vite.js --host 127.0.0.1 &
else
    # Fallback: try npm run dev (works on newer npm / non-Ubuntu systems)
    npm run dev -- --host 127.0.0.1 &
fi
PIDS+=($!)
cd "$SCRIPT_DIR"

# =============================================================================
# Ready
# =============================================================================

echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  Pa55ive is running${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo "  Dashboard:    http://localhost:5173"
echo "  Backend API:  http://127.0.0.1:8765"
echo "  JSAnalyziz:   http://127.0.0.1:43110 (AST bridge)"
echo ""
echo "  Next steps:"
echo "    1. Load extension/Pa55ive.jar into Burp Suite"
echo "       (Extensions → Add → Java → Pa55ive.jar)"
echo "    2. Add your target to scope in Settings"
echo "    3. Browse your target through Burp"
echo ""
echo "  Press Ctrl+C to stop and clear all session data."
echo ""

wait

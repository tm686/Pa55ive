#!/usr/bin/env bash
# Pa55ive - Start Script
# Starts the FastAPI backend and React frontend in parallel.
# Kill with Ctrl+C – both processes are stopped cleanly.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info() { echo -e "${GREEN}[Pa55ive]${NC} $*"; }

# Track child PIDs for clean shutdown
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

# ---- Backend ---------------------------------------------------------------
info "Starting FastAPI backend on http://127.0.0.1:8765"
cd "$SCRIPT_DIR/backend"
python3 -m uvicorn main:app --host 127.0.0.1 --port 8765 --log-level warning &
PIDS+=($!)
cd "$SCRIPT_DIR"

# Give the backend a moment to bind
sleep 1

# ---- Frontend --------------------------------------------------------------
info "Starting React frontend on http://localhost:5173"
cd "$SCRIPT_DIR/frontend"
npm run dev -- --host 127.0.0.1 &
PIDS+=($!)
cd "$SCRIPT_DIR"

echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  Pa55ive is running${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo "  Dashboard:   http://localhost:5173"
echo "  Backend API: http://127.0.0.1:8765"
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

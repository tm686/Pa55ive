#!/usr/bin/env bash
# Pa55ive - One-time Setup Script
# Installs all dependencies for the backend and frontend.
# Run once after cloning. Does NOT start any services.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[setup]${NC} $*"; }
warn()  { echo -e "${YELLOW}[setup]${NC} $*"; }
error() { echo -e "${RED}[setup]${NC} $*" >&2; exit 1; }

# ---- Check prerequisites ---------------------------------------------------
command -v python3 >/dev/null 2>&1 || error "python3 not found"
command -v pip3    >/dev/null 2>&1 || error "pip3 not found"
command -v node    >/dev/null 2>&1 || error "node not found"
command -v npm     >/dev/null 2>&1 || error "npm not found"
command -v java    >/dev/null 2>&1 || error "java not found"
command -v javac   >/dev/null 2>&1 || error "javac not found"

info "Java: $(java -version 2>&1 | head -1)"
info "Python: $(python3 --version)"
info "Node: $(node --version)"

# ---- Backend dependencies --------------------------------------------------
info "Installing Python backend dependencies..."
pip3 install -r "$SCRIPT_DIR/backend/requirements.txt" --quiet
info "Backend dependencies installed."

# ---- Frontend dependencies -------------------------------------------------
info "Installing frontend dependencies..."
cd "$SCRIPT_DIR/frontend"
npm install --silent
info "Frontend dependencies installed."
cd "$SCRIPT_DIR"

# ---- Build Burp extension --------------------------------------------------
info "Building Burp extension..."
bash "$SCRIPT_DIR/extension/build.sh"
info "Burp extension built: extension/Pa55ive.jar"

echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  Pa55ive setup complete!${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo "  Start the full stack:"
echo "    ./start.sh"
echo ""
echo "  Or start each component manually:"
echo "    Backend:  cd backend && uvicorn main:app --host 127.0.0.1 --port 8765"
echo "    Frontend: cd frontend && npm run dev"
echo ""
echo "  Load into Burp:"
echo "    Extensions → Add → Java → extension/Pa55ive.jar"
echo ""

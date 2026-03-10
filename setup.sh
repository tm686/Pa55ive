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
command -v python3 >/dev/null 2>&1 || error "python3 not found. Install: sudo apt-get install python3"
command -v node    >/dev/null 2>&1 || error "node not found. Install Node 18+: curl -fsSL https://deb.nodesource.com/setup_18.x | sudo -E bash - && sudo apt-get install -y nodejs"
NODE_VER=$(node --version | sed 's/v//' | cut -d'.' -f1)
if [[ "$NODE_VER" -lt 18 ]]; then
    error "Node.js 18+ required (found v$(node --version | sed 's/v//')). Vite requires Node 18+.
  Upgrade: curl -fsSL https://deb.nodesource.com/setup_18.x | sudo -E bash - && sudo apt-get install -y nodejs"
fi
command -v npm     >/dev/null 2>&1 || error "npm not found. Install: sudo apt-get install npm"
command -v java    >/dev/null 2>&1 || error "java not found. Install: sudo apt-get install openjdk-17-jdk"
command -v javac   >/dev/null 2>&1 || error "javac not found. Install: sudo apt-get install openjdk-17-jdk"

# Install pip3 if missing (common on minimal Ubuntu installs)
if ! command -v pip3 >/dev/null 2>&1; then
    warn "pip3 not found — installing python3-pip..."
    sudo apt-get install -y python3-pip || error "Failed to install python3-pip. Run: sudo apt-get install python3-pip"
fi

info "Java: $(java -version 2>&1 | head -1)"
info "Python: $(python3 --version)"
info "Node: $(node --version)"

# ---- Backend dependencies --------------------------------------------------
info "Installing Python backend dependencies..."
# --break-system-packages required on Ubuntu 23.04+ and Kali (PEP 668)
pip3 install -r "$SCRIPT_DIR/backend/requirements.txt" --quiet --break-system-packages 2>/dev/null \
    || pip3 install -r "$SCRIPT_DIR/backend/requirements.txt" --quiet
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
echo "    Backend:  cd backend && python3 -m uvicorn main:app --host 127.0.0.1 --port 8765"
echo "    Frontend: cd frontend && npm run dev"
echo ""
echo "  Load into Burp:"
echo "    Extensions → Add → Java → extension/Pa55ive.jar"
echo ""

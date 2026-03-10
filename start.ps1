# Pa55ive - Start Script (Windows PowerShell)
# ─────────────────────────────────────────────────────────────────────────────
# Requirements:
#   Python 3.10+  → https://python.org         (check "Add Python to PATH")
#   Node.js 18+   → https://nodejs.org
#   JDK 17+       → https://adoptium.net       (for building the extension)
#
# First-time setup:
#   cd backend && pip install -r requirements.txt
#   cd frontend && npm install
#
# Usage:
#   Right-click → "Run with PowerShell"
#   OR from a terminal: powershell -ExecutionPolicy Bypass -File start.ps1
# ─────────────────────────────────────────────────────────────────────────────

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

function Write-Pa5  { param([string]$Msg) Write-Host "[Pa55ive] $Msg" -ForegroundColor Green  }
function Write-Warn { param([string]$Msg) Write-Host "[Pa55ive] $Msg" -ForegroundColor Yellow }
function Fail       { param([string]$Msg) Write-Host "[Pa55ive] ERROR: $Msg" -ForegroundColor Red; Read-Host "Press Enter to exit"; exit 1 }

# ── Detect Python 3 ──────────────────────────────────────────────────────────
$PythonCmd = $null
foreach ($cmd in @("python3", "python")) {
    try {
        $ver = & $cmd --version 2>&1
        if ($ver -match "Python 3") { $PythonCmd = $cmd; break }
    } catch { }
}
if (-not $PythonCmd) {
    Fail "Python 3 not found.`nInstall from https://python.org and check 'Add Python to PATH'."
}

# ── Detect npm / Node 18+ ────────────────────────────────────────────────────
$NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
if (-not $NpmCmd) {
    Fail "npm not found.`nInstall Node.js 18+ from https://nodejs.org"
}
try {
    $nodeVer = (& node --version 2>&1) -replace 'v', ''
    $nodeMajor = [int](($nodeVer -split '\.')[0])
    if ($nodeMajor -lt 18) {
        Fail "Node.js $nodeVer is too old. Pa55ive requires Node 18+.`nDownload from https://nodejs.org"
    }
} catch {
    Fail "Could not determine Node.js version. Install Node 18+ from https://nodejs.org"
}

Write-Pa5 "Python: $PythonCmd  |  Node: $(node --version)  |  npm: $(npm --version)"

# ── Ensure backend dependencies are installed ─────────────────────────────────
if (-not (Test-Path "$ScriptDir\backend\__pycache__") -and
    -not (Test-Path "$ScriptDir\backend\venv")) {
    Write-Warn "Backend dependencies may not be installed. Run: cd backend && pip install -r requirements.txt"
}

# ── Ensure frontend dependencies are installed ────────────────────────────────
if (-not (Test-Path "$ScriptDir\frontend\node_modules")) {
    Write-Pa5 "Frontend dependencies not found — running npm install..."
    & cmd /c "cd `"$ScriptDir\frontend`" && npm install"
    if ($LASTEXITCODE -ne 0) { Fail "npm install failed in frontend/. Check Node.js installation." }
}

# ── Start backend ─────────────────────────────────────────────────────────────
Write-Pa5 "Starting FastAPI backend on http://127.0.0.1:8765 ..."
$BackendProc = Start-Process `
    -FilePath $PythonCmd `
    -ArgumentList @("-m", "uvicorn", "main:app",
                    "--host", "127.0.0.1", "--port", "8765",
                    "--log-level", "warning") `
    -WorkingDirectory "$ScriptDir\backend" `
    -PassThru `
    -WindowStyle Hidden

# Give the backend a moment to bind
Start-Sleep -Seconds 2

# ── Start frontend ────────────────────────────────────────────────────────────
# Use cmd.exe to invoke npm so .cmd extension is handled correctly on Windows
Write-Pa5 "Starting React frontend on http://127.0.0.1:5173 ..."
$FrontendProc = Start-Process `
    -FilePath "cmd.exe" `
    -ArgumentList @("/c", "npm", "run", "dev", "--", "--host", "127.0.0.1") `
    -WorkingDirectory "$ScriptDir\frontend" `
    -PassThru

Write-Host ""
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Green
Write-Host "  Pa55ive is running" -ForegroundColor Green
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Green
Write-Host ""
Write-Host "  Dashboard:   http://localhost:5173"
Write-Host "  Backend API: http://127.0.0.1:8765"
Write-Host ""
Write-Host "  Next steps:"
Write-Host "    1. Load extension\Pa55ive.jar into Burp Suite"
Write-Host "       (Extensions -> Add -> Java -> Pa55ive.jar)"
Write-Host "    2. Add your target to scope in Settings"
Write-Host "    3. Browse your target through Burp"
Write-Host ""
Write-Host "  Press Ctrl+C to stop all processes."
Write-Host ""

# ── Wait and clean up on Ctrl+C ───────────────────────────────────────────────
try {
    while ($true) {
        # Exit loop if either process dies unexpectedly
        if ($BackendProc.HasExited -or $FrontendProc.HasExited) { break }
        Start-Sleep -Milliseconds 500
    }
} finally {
    Write-Warn "Shutting down..."
    if ($BackendProc  -and -not $BackendProc.HasExited)  {
        Stop-Process -Id $BackendProc.Id  -Force -ErrorAction SilentlyContinue
    }
    if ($FrontendProc -and -not $FrontendProc.HasExited) {
        Stop-Process -Id $FrontendProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Pa5 "All processes stopped. All session data has been cleared."
}

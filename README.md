# Pa55ive

A passive traffic analysis tool for Burp Suite that automatically surfaces security findings as you browse — XSS candidates with exploitability scoring, CSRF, SQLi, path traversal, SSRF indicators, JS secrets, DOM sinks, and more.

Works alongside Burp Suite Pro. Does not replace it.

---

## Components

| Component | Tech | Purpose |
|---|---|---|
| Burp Extension | Java (Montoya API) | Intercepts proxy traffic, forwards to backend |
| Backend | Python FastAPI | Runs detection rules, stores findings |
| Frontend | React + Vite | Real-time dashboard at `localhost:5173` |

---

## Quick Start

### Linux / Kali / Ubuntu

```bash
# 1. Install Python dependencies
pip3 install -r backend/requirements.txt --break-system-packages

# 2. Install frontend dependencies
cd frontend && npm install && cd ..

# 3. Build the Burp extension (requires JDK 11+)
cd extension && bash build.sh && cd ..

# 4. Start everything
bash start.sh
```

### Windows 11

```
1. Install JDK 11+  →  https://adoptium.net
2. Install Node.js  →  https://nodejs.org
3. Install Python   →  https://python.org

# In PowerShell:
pip install -r backend\requirements.txt
cd frontend && npm install && cd ..
cd extension && .\build.bat && cd ..
.\start.bat
```

---

## Setup in Burp Suite

1. Open Burp Suite Pro
2. Extensions → Add → Java → select `extension/Pa55ive.jar`
3. Confirm the Pa55ive tab shows **Connected**
4. Open the dashboard: `http://localhost:5173`
5. Go to Settings → add your target to scope

---

## Modules

| Module | Default | Description |
|---|---|---|
| Rule Engine | ON | Passive detection (XSS, CSRF, CORS, JWT, etc.) |
| JS Analysis | ON | Secrets, endpoints, DOM sinks in JS files |
| SQLi | OFF | Active scan — enable per-request |
| Param Miner | OFF | Hidden param/header discovery |
| AI | OFF | Requires local Ollama on port 11434 |

---

## Detection Coverage

See [WORKFLOW.md](WORKFLOW.md) for the full SRT payout reference and phase-by-phase testing workflow.

See [USAGE.md](USAGE.md) for detailed feature documentation.

---

## Requirements

- Python 3.10+
- Node.js 18+
- JDK 11+ (for building the extension)
- Burp Suite Pro (Community edition does not support extensions)

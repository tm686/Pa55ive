# Pa55ive

A passive traffic analysis tool for Burp Suite that automatically surfaces security findings as you browse — XSS candidates with exploitability scoring, CSRF, SQLi, path traversal, SSRF indicators, JS secrets, DOM sinks, tech stack fingerprinting, endpoint harvesting, active reflection/SSTI probing, and more.

Works alongside Burp Suite Pro. Does not replace it.

---
![alt text](image.png)

## Components

| Component | Tech | Purpose |
|---|---|---|
| Burp Extension | Java (Montoya API) | Intercepts proxy traffic, forwards to backend |
| Backend | Python FastAPI | Runs detection rules, stores findings |
| Frontend | React + Vite | Real-time dashboard at `localhost:5173` |

Optional: [JSAnalyziz](../JSAnalyziz) running on port 43110 enables deeper AST-based JS analysis alongside the built-in Python analyzer.

---

## Quick Start

### Linux / Kali / Ubuntu

```bash
# 1. Install Python dependencies
pip3 install -r backend/requirements.txt --break-system-packages

# 2. Install frontend dependencies
cd frontend && npm install && cd ..

# 3. Build the Burp extension (requires JDK 17+)
cd extension && bash build.sh && cd ..

# 4. Start everything
bash start.sh
```

### Windows 11

```
1. Install JDK 17+  →  https://adoptium.net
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

| Module | Default | Type | Description |
|---|---|---|---|
| Rule Engine | ON | Passive | XSS, CSRF, CORS, JWT, XXE, SSRF, SQLi errors, and more |
| JS Analysis | ON | Passive | Secrets, endpoints, DOM sinks in JS — regex + optional AST via JSAnalyziz |
| Stack Advisor | ON | Passive | Fingerprints tech stack; generates prioritised attack recommendations |
| Endpoint Harvester | ON | Passive | Collects API, auth, GraphQL, OAuth, debug endpoints from all traffic |
| SQLi (Tier 2) | OFF | Active | Error-based injection testing; trigger per-request from Traffic Log |
| SQLi Tier 3 | OFF | Active | Time-based blind SQLi; slow — enable only when Tier 2 finds nothing |
| Param Miner | OFF | Active | Hidden header and parameter discovery via response diffing |
| AI Analysis | OFF | Active | Contextual analysis via local Ollama model (no data leaves machine) |

### On-demand tools (no module toggle required)

| Tool | Trigger | Description |
|---|---|---|
| Reflection Prober | Traffic Log → detail pane | Canary-based reflection scan across all params; fires XSS + engine-aware SSTI payloads |
| HTTP Method Switcher | Traffic Log → detail pane | Replays request across all 7 HTTP methods; flags unexpected allowed methods |
| Send to Burp Repeater | Traffic Log → detail pane | Queues request for the Burp extension to open in Repeater |
| Send to Burp Intruder | Traffic Log → detail pane | Queues request for the Burp extension to open in Intruder |

---

## JS Deobfuscation

Before JS analysis runs, Pa55ive automatically detects and partially unpacks:
- Dean Edwards `p,a,c,k,e,r` (lookup-table unpack)
- `eval(atob(...))` — base64 decode
- Hex / unicode escape runs (`\x41\x42`, `\u0041`)
- `String.fromCharCode(...)` chains
- Source map URL extraction
- JSFuck / AAencode detection (flagged, not reversed)

---

## JSAnalyziz Integration

When [JSAnalyziz](../JSAnalyziz) is running (`npm run serve` on port 43110), Pa55ive's JS bridge automatically forwards every JS response to the AST engine. Both analyzers run in parallel — Pa55ive merges and deduplicates the results. If JSAnalyziz is offline the built-in Python analyzer runs solo with no config change required.

```bash
# Start JSAnalyziz alongside Pa55ive
cd ~/JSAnalyziz && npm run serve &
cd ~/Pa55ive    && bash start.sh
```

---

## Detection Coverage

See [WORKFLOW.md](WORKFLOW.md) for the full SRT payout reference and phase-by-phase testing workflow.

See [USAGE.md](USAGE.md) for detailed feature documentation.

---

## Requirements

- Python 3.10+
- Node.js 18+
- JDK 17+ (for building the extension)
- Burp Suite Pro (Community edition does not support extensions)

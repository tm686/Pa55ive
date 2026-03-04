# Pa55ive – Usage Guide

Pa55ive is a **passive** bug bounty toolkit that observes your Burp Suite proxy traffic and automatically surfaces attack surface, without ever modifying a request or blocking your proxy.

---

## Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Burp Suite Pro/Community | Any recent | Free edition works |
| Java (JDK) | 11+ | `java -version` to check |
| Python | 3.10+ | For the backend |
| Node.js | 18+ | For the dashboard |
| npm | 9+ | Bundled with Node |

---

## Setup (one time)

```bash
cd /home/kali/Pa55ive
bash setup.sh
```

`setup.sh` will:
1. Install Python dependencies (`fastapi`, `uvicorn`, `httpx`, etc.)
2. Install Node.js frontend dependencies
3. Download the Montoya API JAR and compile the Burp extension

---

## Starting Pa55ive

```bash
cd /home/kali/Pa55ive
bash start.sh
```

This starts:
- **Backend** on `http://127.0.0.1:8765`
- **Dashboard** on `http://localhost:5173`

Press **Ctrl+C** to stop both and wipe all session data.

---

## Loading the Burp Extension

1. Open Burp Suite
2. Go to **Extensions** → **Add**
3. Extension type: **Java**
4. Extension file: `/home/kali/Pa55ive/extension/Pa55ive.jar`
5. Click **Next** — the Pa55ive tab appears in the Burp toolbar

You should see:
- The **Pa55ive** tab in Burp with a green "Backend connected" status
- `Pa55ive loaded. Forwarding traffic to http://127.0.0.1:8765` in the output log

---

## Configuring Scope

Before active modules will fire, add your target to scope:

1. Open the **Pa55ive dashboard** at `http://localhost:5173`
2. Go to **Settings → Scope**
3. Enter your target: `example.com` (covers all subdomains)
4. Click **Add**

> Passive modules (Traffic Logger, Rule Engine, JS Analysis) run on **all** traffic regardless of scope.
> Active modules (SQLi, Param Miner) only fire against **in-scope** hosts.

---

## Browsing Your Target

Simply browse your target normally through Burp's proxy. Pa55ive automatically:

- Captures every request/response pair
- Runs the rule engine passively
- Analyses JavaScript responses for sources, sinks, and secrets
- Detects DOM source/sink patterns

No configuration needed beyond scope — just browse and watch the dashboard update in real time.

---

## Dashboard Pages

### Dashboard (/)
Overview with stat cards:
- **Requests Logged** – total proxy traffic captured
- **Findings** – rule engine detections (high/medium/low)
- **SQLi Results** – confirmed injection points (Tier 2+)
- **JS Findings** – JavaScript security surface
- **DOM Findings** – DOM source/sink detections
- **Param Results** – hidden parameter discoveries

### Traffic Log (/traffic)
Browse all captured requests with filters:
- Filter by host, method, status code, content-type, or parameter name
- Click any row to open the detail pane with full request/response, headers, and action buttons

### Findings (/findings)
All rule engine detections sorted by confidence (high → low):
- **XSS / SSTI** – reflected parameter values
- **IDOR** – numeric identifiers in URLs
- **Cache Poisoning** – cache-related headers present
- **Open Redirect / SSRF** – redirect parameter names
- **SQL Injection** – SQL error strings in responses
- **JWT Attack** – JWT tokens detected
- **XXE** – XML bodies or content-types
- **GraphQL** – GraphQL endpoints
- **Unrestricted File Upload** – multipart/form-data
- **Tech Fingerprint** – server/framework identification

### SQLi (/sqli)
SQL injection detection results:
- **Tier 1** – Passive flag (numeric params, reflected strings)
- **Tier 2** – Error-based active testing (injects `'`, `"`, etc.)
- **Tier 3** – Time-based blind (SLEEP/WAITFOR payloads)

To trigger: Click a request in Traffic Log → detail pane → **Scan for SQLi**.

Enable Tier 3 in **Settings → Modules → SQLi Tier 3 (Time-Based)**.

### JS Analysis (/js)
JavaScript security surface:
- **Sources** – user-controlled inputs (`location.hash`, `document.URL`, etc.)
- **Sinks** – dangerous operations (`innerHTML`, `eval`, etc.)
- **Secrets** – hardcoded credentials (AWS keys, GitHub tokens, JWTs, etc.)
- **Network** – IDOR endpoints, GraphQL, WebSocket, CORS issues
- **Auth** – authentication bypasses, credential storage
- **Libraries** – framework fingerprints with version info

Findings have a **score (0–100)** and a **confidence** level. Items below score 25 are flagged as likely false positives.

### DOM Invader (/dom)
Dedicated DOM source/sink analysis from JavaScript responses:
- **Sources** – entry points for attacker-controlled data
- **Sinks** – dangerous assignment/execution targets
- **postMessage** – message event handlers

Click any row to see the code snippet with line numbers.

### Param Miner (/params)
Hidden header and parameter discovery:
- Compares baseline responses against responses with candidate params/headers injected
- A "hit" means the response changed when a candidate was added — indicating it's processed

To trigger: Click a request in Traffic Log → detail pane → **Mine Params**.

Enable in **Settings → Modules → Param Miner** first.

### AI Analysis (/ai)
Contextual analysis via a local Ollama model (default: `mistral`):
- No data leaves your machine
- Requires [Ollama](https://ollama.ai) running on `localhost:11434`
- Enable in **Settings → Modules → AI Analysis (Ollama)**
- Trigger per-request: Traffic Log → detail pane → **Analyse with AI**

### Settings (/settings)
- **Scope** – add/remove target hosts
- **Modules** – toggle active modules
- **Theme** – dark, cyberpunk, ocean, forest, or custom
- **Export** – download JSON or Markdown reports

---

## Module Reference

| Module | Default | Type | Scope-gated | Description |
|---|---|---|---|---|
| Traffic Logger | ON | Passive | No | Captures all proxy traffic |
| Rule Engine | ON | Passive | No | 10 passive detection rules |
| JS Analysis | ON | Passive | No | JS regex + scoring analysis |
| SQLi (Tier 2) | OFF | Active | YES | Error-based injection testing |
| SQLi Tier 3 | OFF | Active | YES | Time-based blind injection |
| Param Miner | OFF | Active | YES | Header/param guessing |
| AI Analysis | OFF | Active | No | Ollama contextual analysis |

---

## Exporting Reports

From the sidebar or Settings → Export:
- **JSON Report** – all findings in machine-readable format
- **Markdown Report** – human-readable summary for bug reports

Reports are only available while the backend is running.

---

## Rebuilding the Burp Extension

After any Java code changes:

```bash
cd /home/kali/Pa55ive/extension
bash build.sh
```

Then reload the extension in Burp: Extensions → Pa55ive → Remove → Add again.

---

## Tips

- **No scope = no active modules.** The dashboard shows a warning if scope is empty.
- **Passive analysis is always on.** Findings accumulate while you browse normally.
- **Data is ephemeral.** Export your report before closing the backend — all data clears on shutdown.
- **High-confidence JS findings** show a red badge on the JS Analysis sidebar link.
- **The Pa55ive Burp tab** polls the backend every 5 seconds and shows live counts.
- **DOM findings** now populate automatically when JS responses are analysed.
- **SQLi Tier 3** is slow (5s+ per payload). Only enable it when Tier 2 finds nothing and you want maximum coverage.

---

## Architecture

```
Burp Proxy → ProxyHandler.java → POST /api/traffic
                                 ↓
                   FastAPI backend (127.0.0.1:8765)
                   ├── rule_engine  (passive)
                   ├── js_analyzer  (passive, JS responses)
                   ├── dom_analyzer (passive, JS responses)
                   ├── sqli_detector (active, manual trigger)
                   ├── param_miner  (active, manual trigger)
                   └── ai_layer     (optional, manual trigger)
                                 ↓ WebSocket
                   React dashboard (localhost:5173)
```

All data stays on your machine. The backend binds only to `127.0.0.1`.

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

### Optional: deeper JS analysis with JSAnalyziz

Start JSAnalyziz before or after Pa55ive — the bridge auto-detects it:

```bash
cd ~/JSAnalyziz && npm run serve &   # port 43110
cd ~/Pa55ive    && bash start.sh
```

When JSAnalyziz is online, Pa55ive forwards every JS response to its Babel AST engine and merges the results with the built-in Python analyzer. If it is offline nothing changes.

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

> Passive modules (Traffic Logger, Rule Engine, JS Analysis, Stack Advisor, Endpoint Harvester) run on **all** traffic regardless of scope.
> Active modules (SQLi, Param Miner) only fire against **in-scope** hosts.
> The Traffic Log in-scope dot indicator updates immediately when you add or remove scope.

---

## Browsing Your Target

Simply browse your target normally through Burp's proxy. Pa55ive automatically:

- Captures every request/response pair
- Runs the rule engine passively
- Fingerprints the tech stack and generates attack recommendations
- Analyses JavaScript responses for sources, sinks, and secrets (with deobfuscation)
- Forwards JS to JSAnalyziz for AST-based analysis if available
- Detects DOM source/sink patterns
- Harvests interesting API, auth, GraphQL, OAuth, and debug endpoints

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
- An in-scope dot indicator shows which hosts match your current scope (updates live)
- Click any row to open the detail pane with full request/response, headers, and action buttons

**Action buttons in the detail pane:**
- **Scan for SQLi** — runs Tier 2 error-based SQLi against all parameters
- **Mine Params** — runs Param Miner against this request
- **Probe Reflections** — runs the Reflection Prober (canary + XSS/SSTI payloads)
- **Switch Methods** — runs the HTTP Method Switcher across all 7 HTTP methods
- **Analyse with AI** — sends to the local Ollama model
- **Send to Repeater** — queues the request for Burp Repeater (picked up by the extension)
- **Send to Intruder** — queues the request for Burp Intruder (picked up by the extension)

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
- **Tier 3** – Time-based blind (SLEEP/WAITFOR payloads); fires payloads across every parameter and captures response timing for side-by-side comparison

To trigger: Click a request in Traffic Log → detail pane → **Scan for SQLi**.

Enable Tier 3 in **Settings → Modules → SQLi Tier 3 (Time-Based)**.

### JS Analysis (/js)
JavaScript security surface:
- **Sources** – user-controlled inputs (`location.hash`, `document.URL`, etc.)
- **Sinks** – dangerous operations (`innerHTML`, `eval`, etc.)
- **Secrets** – hardcoded credentials (AWS keys, GitHub tokens, JWTs, etc.)
- **Network** – IDOR endpoints, GraphQL, WebSocket, CORS issues, SSRF candidates, upload surfaces
- **Auth** – authentication bypasses, credential storage
- **Libraries** – framework fingerprints with version info

Findings have a **score (0–100)** and a **confidence** level. Items below score 25 are flagged as likely false positives.

Pa55ive automatically deobfuscates JS before analysis (Dean Edwards packer, `eval(atob(...))`, hex/unicode escapes, `String.fromCharCode`, source map extraction). Deobfuscation flags appear on findings where unpacking was applied.

When JSAnalyziz is running, results from its Babel AST engine are merged in automatically — AST-sourced findings are labelled accordingly.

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

### Stack Advisor (/stacks)
Automatic tech stack fingerprinting with prioritised attack guidance:
- Detects server, language, framework, CMS, database, WAF, CDN, and JS library from HTTP headers, cookies, and response body — entirely passive, fires on every response
- Detected techs are shown per host with evidence (which header/cookie/pattern triggered it)
- For each detected tech, Pa55ive generates a prioritised attack recommendation table:
  - **High priority** — most likely exploitable based on the detected stack
  - **Medium priority** — worth testing given the tech
  - **Low priority** — possible but less common

Detected stacks include: PHP, ASP.NET, Java/Spring, Ruby on Rails, Django, Flask, Node.js, WordPress, Laravel, and more. WAF and CDN detection helps set expectations before active testing.

Use Stack Advisor to decide which active modules to enable and which payloads to try first.

### Endpoint Harvester (/endpoints)
Passive collection of interesting API and security-relevant endpoints from all traffic:
- Runs on every request, regardless of scope
- Tags endpoints automatically: `api`, `graphql`, `salesforce`, `oauth`, `auth`, `debug`, `versioned`
- For versioned API paths (e.g. `/api/v2/users`), suggests alternate versions to test (`v0`, `v1`, `v3`, `beta`, `alpha`, `internal`, `latest`)
- Detects GraphQL introspection queries and marks those endpoints accordingly
- Deduplicates by `method + host + path` — shows hit count and last-seen time
- Copy URL or send to Repeater/Intruder directly from the table

Tag colour guide:
- **api** (blue) — REST/RPC API paths
- **graphql** (purple) — GraphQL endpoints; orange badge if introspection was observed
- **salesforce** (amber) — Salesforce Aura/REST/Apex endpoints
- **oauth** (orange) — OAuth flows (`response_type=code|token`)
- **auth** (green) — login, SSO, SAML endpoints
- **debug** (red) — Swagger, OpenAPI, Actuator, metrics, phpinfo
- **versioned** (cyan) — paths with version segment (`/v1/`, `/v2/`)

### Reflection Prober (/reflection)
Active canary-based reflection scanner with XSS and SSTI payload firing:

**Phase 1 – Canary probe:** Pa55ive extracts every injectable parameter from the selected request (URL query params, form-encoded body, JSON fields, injectable headers, cookies) and sends a unique canary string per parameter. Redirects are followed manually up to 5 hops, checking each hop for reflection.

**Reflection context classification:**
- `HTML body` — canary appears in raw HTML — primary XSS surface
- `JS context` — canary appears inside a `<script>` block — JS XSS or SSTI surface
- `Attribute` — canary appears in an HTML attribute value
- `URL attribute` — canary appears in `href`, `src`, `action`, `formaction` — potential URL-based XSS or open redirect

**Phase 2 – XSS + SSTI payloads:** For each reflected parameter, Pa55ive fires:
- 5 XSS payloads (`<script>`, `<img onerror>`, `<svg/onload>`, etc.)
- Engine-aware SSTI payloads based on Stack Advisor detections — if Flask is detected, Jinja2 payloads (`{{7*7}}`) are tried first; if Java/Spring, Thymeleaf and EL payloads are used; falls back to a generic multi-engine sweep if stack is unknown

Supported SSTI engines: Jinja2, Django, Tornado, Twig, Pebble, Mako, Cheetah, Freemarker, Velocity, Thymeleaf, EL, ERB, Razor, Smarty, Groovy.

To trigger: Traffic Log → click a request → **Probe Reflections**.

Results show per-parameter: location, reflection context, redirect chain, response snippet, XSS/SSTI hit status.

### AI Analysis (/ai)
Contextual analysis via a local Ollama model (default: `mistral`):
- No data leaves your machine
- Requires [Ollama](https://ollama.ai) running on `localhost:11434`
- Enable in **Settings → Modules → AI Analysis (Ollama)**
- Trigger per-request: Traffic Log → detail pane → **Analyse with AI**

### Settings (/settings)
- **Scope** – add/remove target hosts; changes propagate instantly to all pages including the Traffic Log in-scope indicators
- **Modules** – toggle active modules
- **Theme** – dark, cyberpunk, ocean, forest, or custom
- **Export** – download HTML (→ PDF via Ctrl+P), JSON, or Markdown reports

---

## Module Reference

| Module | Default | Type | Scope-gated | Description |
|---|---|---|---|---|
| Traffic Logger | ON | Passive | No | Captures all proxy traffic |
| Rule Engine | ON | Passive | No | Passive detection: XSS, CSRF, CORS, SSRF, JWT, XXE, SQLi errors, etc. |
| JS Analysis | ON | Passive | No | JS regex + scoring + deobfuscation + optional JSAnalyziz AST |
| Stack Advisor | ON | Passive | No | Tech stack fingerprinting + prioritised attack recommendations |
| Endpoint Harvester | ON | Passive | No | API/auth/GraphQL/debug endpoint collection with version enumeration |
| SQLi (Tier 2) | OFF | Active | YES | Error-based injection testing |
| SQLi Tier 3 | OFF | Active | YES | Time-based blind injection |
| Param Miner | OFF | Active | YES | Header/param guessing via response diffing |
| AI Analysis | OFF | Active | No | Ollama contextual analysis |

---

## On-Demand Tools Reference

These are triggered per-request from the Traffic Log detail pane — no Settings toggle needed.

| Tool | What it does |
|---|---|
| **Reflection Prober** | Injects unique canaries into all parameters; classifies reflection context; fires XSS and engine-aware SSTI payloads against reflected params |
| **HTTP Method Switcher** | Fires all 7 HTTP methods (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS) concurrently against the same URL; flags methods that return unexpected responses (not 405/501) |
| **Send to Burp Repeater** | Queues request in Pa55ive's Repeater queue; the Burp extension drains it and opens the request in Burp Repeater automatically |
| **Send to Burp Intruder** | Same as above but queues for Burp Intruder |
| **Scan for SQLi** | Runs Tier 2 error-based SQLi on this request; Tier 3 runs if enabled in Settings |
| **Mine Params** | Runs Param Miner on this request (requires Param Miner module ON) |
| **Analyse with AI** | Sends this request to the local Ollama model (requires AI module ON + Ollama running) |

---

## Exporting Reports

From the sidebar or Settings → Export:
- **HTML Report** — opens in browser; use Ctrl+P → Save as PDF for a polished PDF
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

- **No scope = no active modules.** Passive modules always run; active modules require at least one scope entry.
- **Scope changes take effect immediately** across all dashboard pages — the Traffic Log in-scope dot updates without a reload.
- **Stack Advisor fires automatically** — check it after browsing a new host to see what attacks to prioritise.
- **Endpoint Harvester runs on all traffic** — check it for debug/Actuator/Swagger endpoints that are easy wins.
- **Reflection Prober is SSTI-aware** — if Stack Advisor detected Flask/Django/etc., the prober uses the correct template engine payloads automatically.
- **JS deobfuscation is automatic** — Pa55ive unpacks packed or base64-encoded JS before analysis; findings show a flag when unpacking was applied.
- **JSAnalyziz runs silently** — start it before Pa55ive for better JS coverage; no config needed.
- **Data is ephemeral.** Export your report before closing the backend — all data clears on shutdown.
- **High-confidence JS findings** show a red badge on the JS Analysis sidebar link.
- **SQLi Tier 3** is slow (5s+ per payload). Only enable it when Tier 2 finds nothing and you want maximum coverage.

---

## Architecture

```
Burp Proxy → ProxyHandler.java → POST /api/traffic
                                 ↓
                   FastAPI backend (127.0.0.1:8765)
                   ├── rule_engine        (passive, all traffic)
                   ├── stack_detector     (passive, all traffic)
                   ├── endpoint_harvester (passive, all traffic)
                   ├── js_analyzer        (passive, JS responses)
                   │   ├── js_deobfuscator  (auto-runs before analysis)
                   │   └── jsanalyziz_bridge (AST analysis, if available)
                   ├── dom_analyzer       (passive, JS responses)
                   ├── sqli_detector      (active, manual trigger + scope-gated)
                   ├── blind_repeater     (active, Tier 3 SQLi)
                   ├── param_miner        (active, manual trigger + scope-gated)
                   ├── reflection_detector (active, manual trigger)
                   ├── method_switcher    (active, manual trigger)
                   ├── queue              (Repeater/Intruder send-to-Burp)
                   └── ai_layer           (optional, manual trigger)
                                 ↓ WebSocket
                   React dashboard (localhost:5173)

Optional parallel:
                   JSAnalyziz (127.0.0.1:43110)
                   ← bridge polls on each JS response
```

All data stays on your machine. The backend binds only to `127.0.0.1`.

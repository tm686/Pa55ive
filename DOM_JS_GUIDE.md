# DOM Invader & JS Analysis — Triage Guide

How to read the two passive analysis tabs in Pa55ive, decide what is worth investigating, and turn a hit into a confirmed finding.

---

## DOM Invader Tab

### What it shows

Pa55ive's DOM analyzer scans every JavaScript response for client-side data-flow paths. Three kinds of hits are reported:

| Kind | Colour | Meaning |
|------|--------|---------|
| **source** | blue | A place where attacker-controlled data enters the DOM (e.g. `location.hash`, `document.URL`, `postMessage`) |
| **sink** | red | A place where data is written to a dangerous DOM API (e.g. `innerHTML`, `eval`, `document.write`) |
| **postMessage** | amber | A `window.addEventListener('message', …)` handler — potential message-origin confusion |

A finding with both **source → sink** in the same script is the highest-value target: it means there is a data-flow path that you can attempt to exploit as reflected/stored DOM XSS.

### Columns

- **Kind** — source / sink / postMessage
- **Name** — the exact API involved (`innerHTML`, `location.hash`, etc.)
- **Attack** — Pa55ive's suggested attack class (e.g. `dom-xss`, `postmessage-origin-bypass`)
- **Confidence** — `high` when source and sink are in the same script, `medium` otherwise
- **Line** — approximate line number in the minified/bundled JS
- **Script** — URL of the JS file; click to copy

### Valid finding vs. false positive

| Signal | Weight |
|--------|--------|
| Source and sink both in the same script file | **Strong — investigate** |
| Sink is `innerHTML` and source is `location.hash / search / pathname` | **High — likely exploitable** |
| Sink is `document.write` with no obvious source nearby | Low — often benign framework code |
| Sink inside a library (jQuery, lodash path contains `/node_modules/`) | **Skip — FP** |
| `postMessage` handler does `e.origin` check with strict equality | Low — mitigated |
| `postMessage` handler reads `e.data` and passes to `innerHTML`/`eval` | **High — investigate** |
| Line number is in a `.min.js` or bundle > 500 kB | Harder to verify; use browser DevTools source-map |

### Verification steps

1. Open browser DevTools → Sources tab → find the JS file
2. Search for the sink (e.g. `innerHTML`) and the source (e.g. `location.hash`) near each other
3. Try a simple payload in the URL fragment: `https://target.com/page#<img src=x onerror=alert(1)>`
4. If the app strips `<>`, try encoded forms: `%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E`
5. For `postMessage`: open an iframe to the target page and `postMessage` a payload, then check if it appears in a dangerous sink

---

## JS Analysis Tab

### What it shows

The JS analyzer scans every JavaScript response for secrets, dangerous patterns, and API surface. Each finding belongs to one of these types:

| Type | What was found | Default priority |
|------|---------------|-----------------|
| **secret** | Hardcoded key, token, or password (API key, AWS key, private key, JWT, etc.) | Critical |
| **endpoint** | API path discovered from string literals or fetch/XHR calls | High |
| **auth** | Authentication/session logic (token storage, cookie manipulation) | High |
| **sink** | Dangerous function call that processes external data | High |
| **source** | External input read into JS variables | Medium |
| **network** | HTTP call targets (fetch/XHR/axios calls) | Medium |
| **library** | Known library with version; check for known CVEs | Low |
| **obfuscation** | Packed/encoded JS was detected and automatically deobfuscated | Informational |

### Reading the snippet viewer

Each finding shows a code snippet. Lines are formatted as `→ N | code`:

- The **arrow line** (`→`) is the matched line — highlighted in amber
- The **red underline** inside that line is the exact regex match (the specific string/pattern that triggered the rule)
- Lines above and below give context (3–5 lines either side)
- The copy button (appears on hover) copies the full snippet to clipboard

### Inline preview

In the collapsed list view, a short one-liner appears under the finding type badge. It shows the most relevant piece: the exact match string, the endpoint path, or the first arrow line from the snippet. This lets you triage without expanding every row.

### Files view

Toggle the **Layers icon** (top right) to switch to a file-grouped view. Useful when one JS file has many findings — you can see the breakdown by type (secret / endpoint / sink / …) for each file at a glance, then expand individual files.

### Sourcemap badge

If a finding has a **sourcemap** badge, the source was extracted from a `.js.map` file rather than the compiled bundle. This is the original pre-minification source — much easier to read. It is not visible to users but is served by the CDN/server. Treat sourcemap findings as highly reliable.

### Verification hints (expand a row)

Expanding a finding opens a panel that includes **Verification Steps** specific to the finding type. These are 3-step checklists tailored to the attack class:

- **AWS key** → test with `aws sts get-caller-identity`
- **JWT secret** → test weak HMAC in jwt.io
- **GraphQL endpoint** → send an introspection query
- **SSRF sink** → try `fetch('http://169.254.169.254/latest/meta-data/')`

### Valid finding vs. false positive

#### Secrets
| Signal | Weight |
|--------|--------|
| AWS key (`AKIA…`) in production JS | **Critical — report immediately** |
| Generic `apiKey: "…"` with a long random string | High — validate the key with the relevant service |
| `apiKey: "YOUR_API_KEY_HERE"` or `"placeholder"` | **FP — placeholder** |
| Key in a test/spec file path (`*.test.js`, `/fixtures/`) | Low — likely test fixture |
| Key inside a comment block | Low — may be example/docs |
| `password: ""` (empty string) | **FP** |
| Entropy > 4.5 bits/char AND length ≥ 20 | Strong signal |

#### Endpoints
| Signal | Weight |
|--------|--------|
| Endpoint not visible in normal browsing | **High — hidden surface** |
| Endpoint with `/admin`, `/internal`, `/debug` | **High — attack surface** |
| Endpoint with `v1` alongside a `v2` in traffic (version confusion) | Medium |
| Endpoint is a relative path like `/api/…` (not `/api/undefined`) | Valid |
| Endpoint is `undefined`, `null`, or empty string | **FP** |
| Endpoint inside dead code / polyfill | Low |
| `has_auth: true` badge — endpoint sends auth headers | Indicates authenticated context |
| `sensitive: true` badge — endpoint path contains sensitive keywords | Investigate parameters |

#### Sinks & Sources
| Signal | Weight |
|--------|--------|
| `eval(userInput)` or `eval(location.search)` | **Critical** |
| `innerHTML = …` where `…` contains a variable from URL/cookie | **High** |
| `new Function(…)` | **High** |
| `setTimeout(string, …)` | **Medium** |
| Sink is inside a framework's internal file (React internals, webpack runtime) | **FP** |
| Source is `document.referrer` written to `innerHTML` | **High** |

#### Obfuscation
An **obfuscation** finding means Pa55ive detected and unwrapped packed/encoded JS (p,a,c,k,e,r; eval(atob()); JSFuck; hex escapes) before running all other rules. The deobfuscated source is what all other findings on that script refer to. No manual action needed; the obfuscation flag itself is informational.

---

## Practical workflow

1. **Start with secrets** — filter to type `secret`, sort by confidence. Any `high` confidence secret in a production domain needs validation immediately.
2. **Look at endpoints** — filter to `endpoint`, especially those with `sensitive: true`. Cross-reference with the Endpoint Harvester tab to see if they appear in traffic.
3. **DOM Invader sinks with sources** — check that both source and sink are in the same file. Open the originating URL in a browser and try a basic XSS payload in the matching source (URL fragment, query param, etc.).
4. **postMessage handlers** — look for handlers that don't do strict `e.origin` checking and pass `e.data` to a sink.
5. **Libraries** — note the detected versions, then check them at [snyk.io/vuln](https://snyk.io/vuln) or the NVD for public CVEs.
6. **If you find something worth reporting**, use the **Send to Repeater** button on the Traffic Log or Findings tab to send the originating request to Burp Repeater for manual exploitation.

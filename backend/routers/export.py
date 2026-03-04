"""
Pa55ive - Export Router
Generates JSON, Markdown, and self-contained HTML reports.
"""

import json
from datetime import datetime, timezone
from fastapi import APIRouter
from fastapi.responses import Response
import state

router = APIRouter(prefix="/api/export", tags=["export"])


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@router.get("/json")
async def export_json():
    """Export all findings as a JSON report."""
    payload = {
        "generated_at":   _now(),
        "traffic_count":  len(state.traffic),
        "findings":       state.findings,
        "sqli_results":   state.sqli_results,
        "js_findings":    state.js_findings,
        "dom_findings":   state.dom_findings,
        "param_results":  state.param_results,
        "ai_results":     state.ai_results,
    }
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="pa55ive-report.json"'},
    )


@router.get("/markdown")
async def export_markdown():
    """Export findings as a Markdown report."""
    lines = [
        "# Pa55ive Security Report",
        f"**Generated:** {_now()}",
        f"**Traffic entries:** {len(state.traffic)}",
        "",
        "---",
        "",
    ]

    # --- Findings --------------------------------------------------------
    lines += ["## Rule Engine Findings", ""]
    if state.findings:
        conf_order = {"high": 0, "medium": 1, "low": 2}
        sorted_findings = sorted(state.findings,
                                  key=lambda f: conf_order.get(f["confidence"], 9))
        for f in sorted_findings:
            entry = next((e for e in state.traffic if e["id"] == f["traffic_id"]), {})
            lines += [
                f"### [{f['confidence'].upper()}] {f['attack']}",
                f"- **URL:** `{entry.get('url', f['traffic_id'])}`",
                f"- **Reason:** {f['reason']}",
            ]
            if f.get("details"):
                lines.append(f"- **Details:** `{json.dumps(f['details'])}`")
            lines.append("")
    else:
        lines += ["*No findings.*", ""]

    # --- SQLi Results ----------------------------------------------------
    lines += ["## SQL Injection Results", ""]
    if state.sqli_results:
        for r in state.sqli_results:
            tier_label = {1: "Passive Flag", 2: "Error-Based", 3: "Time-Based"}
            lines += [
                f"- **Tier {r['tier']} ({tier_label.get(r['tier'], '?')})** | "
                f"Param: `{r['param']}` | "
                f"Payload: `{r['payload'] or 'N/A'}` | "
                f"DB: `{r['db_type'] or 'unknown'}` | "
                f"Confidence: {r['confidence']}",
            ]
        lines.append("")
    else:
        lines += ["*No SQLi results.*", ""]

    # --- JS Analysis Findings --------------------------------------------
    lines += ["## JS Analysis Findings", ""]
    real_js = [f for f in state.js_findings if not f.get("likely_false_positive")]
    if real_js:
        for d in sorted(real_js, key=lambda x: -x.get("score", 0)):
            src_badge = "AST" if d.get("source") == "jsanalyziz" else "regex"
            lines += [
                f"- **[{d['confidence'].upper()} · {src_badge}]** `{d['name']}` "
                f"→ {d['attack']} (score {d.get('score', 0)}, "
                f"Line {d['line']}, {d['source_url'][:80]})",
            ]
        lines.append("")
    else:
        lines += ["*No JS findings.*", ""]

    # --- DOM Findings ----------------------------------------------------
    lines += ["## DOM Invader Findings", ""]
    if state.dom_findings:
        for d in state.dom_findings:
            lines += [
                f"- **[{d['kind'].upper()} · {d['confidence'].upper()}]** "
                f"`{d['name']}` → {d['attack']} "
                f"(Line {d['line']}, {d['source_url'][:80]})",
            ]
        lines.append("")
    else:
        lines += ["*No DOM findings.*", ""]

    # --- Param Miner -----------------------------------------------------
    lines += ["## Param Miner Results", ""]
    if state.param_results:
        for p in state.param_results:
            lines += [
                f"- **[{p['kind'].upper()}]** `{p['name']}` on `{p['url'][:80]}` "
                f"| baseline {p['baseline_status']}/{p['baseline_length']}B "
                f"→ candidate {p['candidate_status']}/{p['candidate_length']}B",
            ]
        lines.append("")
    else:
        lines += ["*No param miner results.*", ""]

    md = "\n".join(lines)
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="pa55ive-report.md"'},
    )


# ---------------------------------------------------------------------------
# HTML export (open in browser → Print → Save as PDF)
# ---------------------------------------------------------------------------

def _h(text: str) -> str:
    """HTML-escape a string."""
    return (str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


def _badge(confidence: str) -> str:
    colours = {"high": "#dc2626", "medium": "#d97706", "low": "#6b7280"}
    c = colours.get(confidence, "#6b7280")
    return f'<span class="badge" style="background:{c}">{_h(confidence.upper())}</span>'


@router.get("/html")
async def export_html():
    """Self-contained HTML report — open in browser and print to PDF."""
    now    = _now()
    tmap   = {e["id"]: e for e in state.traffic}
    conf_o = {"high": 0, "medium": 1, "low": 2}

    # ── Findings HTML ────────────────────────────────────────────────────
    findings_sorted = sorted(
        [f for f in state.findings if not f.get("false_positive")],
        key=lambda f: conf_o.get(f["confidence"], 9),
    )
    finding_rows = ""
    for f in findings_sorted:
        entry = tmap.get(f["traffic_id"], {})
        url   = _h(entry.get("url", ""))
        det   = _h(json.dumps(f.get("details", {}))) if f.get("details") else ""
        finding_rows += f"""
        <div class="card">
          <div class="card-head">{_badge(f['confidence'])} <strong>{_h(f['attack'])}</strong></div>
          <p class="reason">{_h(f['reason'])}</p>
          {f'<p class="url"><code>{url}</code></p>' if url else ''}
          {f'<p class="detail"><code>{det}</code></p>' if det else ''}
        </div>"""

    # ── SQLi HTML ────────────────────────────────────────────────────────
    sqli_rows = ""
    tier_lbl  = {1: "Passive", 2: "Error-Based", 3: "Time-Based"}
    for r in state.sqli_results:
        sqli_rows += f"""
        <tr>
          <td>{r['tier']} – {tier_lbl.get(r['tier'], '?')}</td>
          <td><code>{_h(r.get('param',''))}</code></td>
          <td><code>{_h(r.get('payload') or '—')}</code></td>
          <td>{_h(r.get('db_type') or '?')}</td>
          <td>{_badge(r['confidence'])}</td>
        </tr>"""

    # ── JS findings HTML ─────────────────────────────────────────────────
    js_rows = ""
    for d in sorted([f for f in state.js_findings if not f.get("likely_false_positive")],
                    key=lambda x: -x.get("score", 0)):
        src = "AST" if d.get("source") == "jsanalyziz" else "regex"
        js_rows += f"""
        <tr>
          <td>{_badge(d['confidence'])} <span class="src-badge">{src}</span></td>
          <td><code>{_h(d['name'])}</code></td>
          <td>{_h(d['attack'])}</td>
          <td>{d.get('score', 0)}</td>
          <td class="small">{_h(d['source_url'][:80])}</td>
        </tr>"""

    # ── DOM findings HTML ────────────────────────────────────────────────
    dom_rows = ""
    for d in state.dom_findings:
        dom_rows += f"""
        <tr>
          <td><code class="kind">{_h(d['kind'])}</code></td>
          <td><code>{_h(d['name'])}</code></td>
          <td>{_h(d['attack'])}</td>
          <td>{_badge(d['confidence'])}</td>
          <td class="small">{_h(d['source_url'][:80])}:{d['line']}</td>
        </tr>"""

    # ── Param miner HTML ─────────────────────────────────────────────────
    param_rows = ""
    for p in state.param_results:
        kind_cls = "hdr" if p['kind'] == 'header' else "par"
        param_rows += f"""
        <tr>
          <td><span class="kind {kind_cls}">{_h(p['kind'])}</span></td>
          <td><code>{_h(p['name'])}</code></td>
          <td>{_h(p['method'])}</td>
          <td>{p['baseline_status']} / {p['baseline_length']}B</td>
          <td class="diff">{p['candidate_status']} / {p['candidate_length']}B</td>
          <td class="small">{_h(p['url'][:80])}</td>
        </tr>"""

    # ── Summary counts ───────────────────────────────────────────────────
    high_count = sum(1 for f in state.findings if f['confidence'] == 'high' and not f.get('false_positive'))
    med_count  = sum(1 for f in state.findings if f['confidence'] == 'medium' and not f.get('false_positive'))
    low_count  = sum(1 for f in state.findings if f['confidence'] == 'low' and not f.get('false_positive'))

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pa55ive Report — {now}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
      color:#1f2937;background:#f3f4f6;padding:2rem 2.5rem;font-size:14px}}
h1{{font-size:1.4rem;font-weight:700;color:#111;margin-bottom:.2rem}}
.meta{{color:#6b7280;font-size:.78rem;margin-bottom:1.5rem}}
h2{{font-size:.95rem;font-weight:600;color:#111;margin:1.8rem 0 .6rem;
    padding-bottom:.35rem;border-bottom:2px solid #e5e7eb}}
.summary{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));
           gap:.6rem;margin-bottom:2rem}}
.stat{{background:#fff;border:1px solid #e5e7eb;border-radius:8px;
        padding:.8rem;text-align:center}}
.stat .n{{font-size:1.6rem;font-weight:700;color:#111}}
.stat .l{{font-size:.7rem;color:#6b7280;margin-top:.15rem}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:6px;
        padding:.65rem .9rem;margin-bottom:.45rem;break-inside:avoid}}
.card-head{{display:flex;align-items:center;gap:.4rem;margin-bottom:.3rem}}
.badge{{display:inline-block;font-size:.62rem;font-weight:700;padding:2px 6px;
         border-radius:3px;color:#fff}}
.reason{{font-size:.78rem;color:#374151}}
.url{{margin-top:.25rem}} .url code,.detail code{{font-size:.7rem;color:#2563eb;word-break:break-all}}
.detail code{{color:#6b7280}}
table{{width:100%;border-collapse:collapse;font-size:.78rem;margin-bottom:1.5rem}}
th{{background:#f9fafb;text-align:left;padding:.4rem .65rem;
    border-bottom:2px solid #e5e7eb;font-weight:600}}
td{{padding:.35rem .65rem;border-bottom:1px solid #f3f4f6;vertical-align:top}}
tr:hover td{{background:#fafafa}}
code{{font-family:'SF Mono','Fira Code',monospace;font-size:.85em}}
.small{{color:#6b7280;font-size:.72rem}}
.diff{{color:#d97706;font-weight:500}}
.src-badge{{font-size:.6rem;background:#e5e7eb;color:#374151;
             padding:1px 5px;border-radius:3px;margin-left:4px}}
.kind{{font-size:.68rem;padding:2px 6px;border-radius:3px;font-weight:600}}
.kind.hdr{{background:#ede9fe;color:#7c3aed}}
.kind.par{{background:#cffafe;color:#0e7490}}
.empty{{color:#9ca3af;font-style:italic;font-size:.82rem}}
.print-btn{{position:fixed;top:1rem;right:1rem;padding:.45rem 1rem;
             background:#2563eb;color:#fff;border:none;border-radius:6px;
             cursor:pointer;font-size:.82rem;box-shadow:0 1px 4px rgba(0,0,0,.15)}}
.print-btn:hover{{background:#1d4ed8}}
@media print{{
  .print-btn{{display:none}}
  body{{background:#fff;padding:1.5rem}}
  .card{{break-inside:avoid}}
}}
</style>
</head>
<body>
<button class="print-btn" onclick="window.print()">⬇ Print / Save as PDF</button>
<h1>Pa55ive Security Report</h1>
<p class="meta">Generated: {now} &nbsp;·&nbsp; Traffic entries captured: {len(state.traffic)}</p>

<div class="summary">
  <div class="stat"><div class="n" style="color:#dc2626">{high_count}</div><div class="l">HIGH findings</div></div>
  <div class="stat"><div class="n" style="color:#d97706">{med_count}</div><div class="l">MEDIUM findings</div></div>
  <div class="stat"><div class="n" style="color:#6b7280">{low_count}</div><div class="l">LOW findings</div></div>
  <div class="stat"><div class="n">{len(state.sqli_results)}</div><div class="l">SQLi results</div></div>
  <div class="stat"><div class="n">{len([f for f in state.js_findings if not f.get('likely_false_positive')])}</div><div class="l">JS findings</div></div>
  <div class="stat"><div class="n">{len(state.dom_findings)}</div><div class="l">DOM findings</div></div>
  <div class="stat"><div class="n">{len(state.param_results)}</div><div class="l">Param results</div></div>
</div>

<h2>Rule Engine Findings</h2>
{finding_rows or "<p class='empty'>No findings.</p>"}

<h2>SQL Injection Results</h2>
{f'<table><thead><tr><th>Tier</th><th>Param</th><th>Payload</th><th>DB</th><th>Confidence</th></tr></thead><tbody>{sqli_rows}</tbody></table>' if sqli_rows else "<p class='empty'>No SQLi results.</p>"}

<h2>JS Analysis Findings</h2>
{f'<table><thead><tr><th>Confidence</th><th>Name</th><th>Attack</th><th>Score</th><th>Source</th></tr></thead><tbody>{js_rows}</tbody></table>' if js_rows else "<p class='empty'>No JS findings.</p>"}

<h2>DOM Invader Findings</h2>
{f'<table><thead><tr><th>Kind</th><th>Name</th><th>Attack</th><th>Confidence</th><th>Location</th></tr></thead><tbody>{dom_rows}</tbody></table>' if dom_rows else "<p class='empty'>No DOM findings.</p>"}

<h2>Param Miner Results</h2>
{f'<table><thead><tr><th>Kind</th><th>Name</th><th>Method</th><th>Baseline</th><th>Candidate</th><th>URL</th></tr></thead><tbody>{param_rows}</tbody></table>' if param_rows else "<p class='empty'>No param miner results.</p>"}

</body></html>"""

    return Response(
        content=html,
        media_type="text/html",
        headers={"Content-Disposition": 'inline; filename="pa55ive-report.html"'},
    )

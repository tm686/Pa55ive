"""
Pa55ive - Traffic Logger Router
Receives request/response pairs from the Burp extension and stores them
in memory. Each new entry is run through the rule engine and JS analyser,
then broadcast to all connected WebSocket clients.
"""

import asyncio
import re
import uuid as _uuid
from datetime import datetime, timezone
from urllib.parse import urljoin
from fastapi import APIRouter, Query
from pydantic import BaseModel
import httpx
import state
from ws.manager import manager
from modules.rule_engine import run_rules
from modules.js_analyzer import analyze_js as py_analyze_js
from modules.jsanalyziz_bridge import analyze as bridge_analyze
from modules.dom_analyzer import analyze_js as dom_analyze_js
from modules.js_deobfuscator import deobfuscate, extract_sourcemap_url
from modules.stack_detector import detect_stack, get_recommendations
from modules.endpoint_harvester import harvest as harvest_endpoint

router = APIRouter(prefix="/api/traffic", tags=["traffic"])

# Content-type patterns that indicate JavaScript
_JS_CT = re.compile(r'javascript|ecmascript|text/js', re.I)
_JS_URL = re.compile(r'\.m?js(\?|#|$)', re.I)

# Limit concurrent JS analysis tasks to prevent memory exhaustion on
# sites that serve hundreds of JS bundles
_JS_SEM = asyncio.Semaphore(8)


def _is_javascript(content_type: str, url: str) -> bool:
    return bool(_JS_CT.search(content_type) or _JS_URL.search(url))


# ---------------------------------------------------------------------------
# Pydantic model for the inbound payload from the Burp extension
# ---------------------------------------------------------------------------

class TrafficEntry(BaseModel):
    host:             str
    method:           str
    url:              str
    path:             str
    status:           int
    content_type:     str = ""
    request_headers:  dict[str, str] = {}
    response_headers: dict[str, str] = {}
    request_body:     str = ""
    response_body:    str = ""


# ---------------------------------------------------------------------------
# POST /api/traffic
# ---------------------------------------------------------------------------

@router.post("")
async def ingest(entry: TrafficEntry):
    """
    Accept a new traffic entry from the Burp extension.
    Runs passive analysis modules, stores results, and broadcasts via WS.
    """
    async with state._lock:
        record = {
            "id":               state.new_id(),
            "timestamp":        datetime.now(timezone.utc).isoformat(),
            "host":             entry.host,
            "method":           entry.method,
            "url":              entry.url,
            "path":             entry.path,
            "status":           entry.status,
            "content_type":     entry.content_type,
            "request_headers":  entry.request_headers,
            "response_headers": entry.response_headers,
            "request_body":     entry.request_body,
            "response_body":    entry.response_body[:65536],
        }
        state.traffic.insert(0, record)
        # Keep memory bounded
        if len(state.traffic) > state.MAX_TRAFFIC:
            del state.traffic[state.MAX_TRAFFIC:]

        new_findings: list[dict] = []

        # ---- Endpoint Harvester (runs for all traffic, not scope-gated) --
        new_ep = harvest_endpoint(record)

        # ---- Rule engine -----------------------------------------------
        if state.modules.get("rule_engine") and state.is_in_scope(entry.host, entry.path):
            new_findings.extend(run_rules(record))
            # Stamp host/url on every finding so the UI can show/filter by host
            for f in new_findings:
                f.setdefault("host", record["host"])
                f.setdefault("url",  record["url"])
            state.findings.extend(new_findings)

        # ---- Stack detection (fast regex, runs for all traffic) ----------
        stack_broadcast: dict | None = None
        new_stack_hits = detect_stack(record)
        if new_stack_hits:
            host = record["host"]
            existing   = state.host_stacks.get(host, {"hits": [], "recs": []})
            seen_techs = {h["tech"] for h in existing["hits"]}
            added      = [h for h in new_stack_hits if h["tech"] not in seen_techs]
            if added:
                all_hits = existing["hits"] + added
                all_recs = get_recommendations(all_hits)
                state.host_stacks[host] = {"hits": all_hits, "recs": all_recs}
                stack_broadcast = {"host": host, "hits": all_hits, "recs": all_recs}

    # Broadcast traffic immediately (before slower JS analysis)
    broadcast_record = {k: v for k, v in record.items() if k != "response_body"}
    await manager.broadcast("traffic", {"entry": broadcast_record})

    if new_findings:
        await manager.broadcast("findings", {"items": new_findings})

    if stack_broadcast:
        await manager.broadcast("stack_update", stack_broadcast)

    if new_ep:
        await manager.broadcast("endpoint_harvested", {"item": new_ep})

    # ---- JS Analysis (runs outside the lock – can be slow) ---------------
    if state.modules.get("js_analysis") and _is_javascript(entry.content_type, entry.url) and state.is_in_scope(entry.host, entry.path):
        asyncio.create_task(_run_js_analysis(
            entry.response_body, entry.url, record["id"]
        ))

    return {"id": record["id"], "findings": len(new_findings)}


async def _run_js_analysis(js_body: str, source_url: str, traffic_id: str) -> None:
    """
    Run all JS analysis concurrently: Python regex analyzer, JSAnalyziz bridge,
    and DOM source/sink analyzer. Store combined results and broadcast to dashboard.

    Before analysis: deobfuscate/unpack the JS so analyzers see cleaner code.
    After analysis: fetch and analyse embedded source map if present.

    Semaphore-gated to max 8 concurrent tasks to prevent OOM on JS-heavy sites.
    """
    async with _JS_SEM:
        # ---- Step 1: Deobfuscate -----------------------------------------------
        processed_js, deob_flags = await asyncio.to_thread(deobfuscate, js_body)

        # ---- Step 2: Run analyzers concurrently --------------------------------
        py_task     = asyncio.to_thread(py_analyze_js, processed_js, source_url, traffic_id,
                                        state.js_score_threshold)
        bridge_task = bridge_analyze(js_body, source_url, traffic_id)
        dom_task    = asyncio.to_thread(dom_analyze_js, processed_js, source_url, traffic_id)

        py_hits, bridge_hits, dom_hits = await asyncio.gather(
            py_task, bridge_task, dom_task, return_exceptions=True
        )

        # ---- JS findings (py + bridge) -----------------------------------------
        combined: list[dict] = []
        if isinstance(py_hits, list):
            for f in py_hits:
                f.setdefault("source", "python")
            combined.extend(py_hits)
        if isinstance(bridge_hits, list):
            combined.extend(bridge_hits)

        if deob_flags:
            combined.append({
                "id":                    str(_uuid.uuid4()),
                "traffic_id":            traffic_id,
                "type":                  "obfuscation",
                "name":                  "Obfuscated JavaScript",
                "attack":                deob_flags[0],
                "description":           " | ".join(deob_flags),
                "confidence":            "high",
                "score":                 80,
                "likely_false_positive": False,
                "source_url":            source_url,
                "line":                  0,
                "snippet":               "",
                "source":                "python",
            })

        if combined:
            async with state._lock:
                state.js_findings.extend(combined)
            await manager.broadcast("js_findings", {"items": combined})

        # ---- DOM findings -------------------------------------------------------
        if isinstance(dom_hits, list) and dom_hits:
            async with state._lock:
                state.dom_findings.extend(dom_hits)
            await manager.broadcast("dom_findings", {"items": dom_hits})

        # ---- Step 3: Source map -------------------------------------------------
        sm_url = extract_sourcemap_url(js_body)
        if sm_url and not sm_url.startswith("data:"):
            if not sm_url.startswith("http"):
                sm_url = urljoin(source_url, sm_url)
            asyncio.create_task(_fetch_and_analyze_sourcemap(sm_url, source_url, traffic_id))


async def _fetch_and_analyze_sourcemap(map_url: str, source_url: str, traffic_id: str) -> None:
    """
    Fetch a JS source map and run the Python analyzer on each original source
    file embedded in sourcesContent[]. Findings are tagged with the original
    source file name so the analyst can see the un-minified call site.
    """
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            resp = await client.get(map_url, headers={"User-Agent": "Pa55ive/1.0"})
        if resp.status_code != 200:
            return
        sm = resp.json()
    except Exception:
        return

    sources_content: list[str] = sm.get("sourcesContent") or []
    sources_names:   list[str] = sm.get("sources") or []
    if not sources_content:
        return

    combined: list[dict] = []
    for i, src in enumerate(sources_content):
        if not isinstance(src, str) or len(src) < 20:
            continue
        src_name = sources_names[i] if i < len(sources_names) else f"source[{i}]"
        tag_url  = f"{source_url}#sourcemap:{src_name}"
        hits = await asyncio.to_thread(
            py_analyze_js, src, tag_url, traffic_id, state.js_score_threshold
        )
        if isinstance(hits, list):
            for f in hits:
                f.setdefault("source", "python")
                # Mark that this came from the source map so the UI can surface it
                f["raw"] = {**(f.get("raw") or {}), "from_sourcemap": True, "sourcemap_url": map_url}
            combined.extend(hits)

    if combined:
        async with state._lock:
            state.js_findings.extend(combined)
        await manager.broadcast("js_findings", {"items": combined})


# ---------------------------------------------------------------------------
# GET /api/traffic
# ---------------------------------------------------------------------------

@router.get("")
async def get_traffic(
    host:         str | None = Query(None),
    method:       str | None = Query(None),
    status:       int | None = Query(None),
    content_type: str | None = Query(None),
    param:        str | None = Query(None),
    limit:        int        = Query(200, le=1000),
    offset:       int        = Query(0, ge=0),
):
    """Return a filtered, paginated list of traffic entries."""
    items = state.traffic

    if host:
        items = [e for e in items if host.lower() in e["host"].lower()]
    if method:
        items = [e for e in items if e["method"].upper() == method.upper()]
    if status:
        items = [e for e in items if e["status"] == status]
    if content_type:
        items = [e for e in items if content_type.lower() in e["content_type"].lower()]
    if param:
        p = param.lower()
        items = [e for e in items if p in e["url"].lower() or p in e["request_body"].lower()]

    total = len(items)
    page  = items[offset: offset + limit]
    return {"total": total, "offset": offset, "limit": limit, "items": page}


@router.delete("")
async def clear_traffic():
    async with state._lock:
        state.traffic.clear()
    return {"cleared": True}

"""
Pa55ive - JSAnalyziz Bridge
Calls the JSAnalyziz Node.js API server (port 43110) when it is running.
Falls back silently to the built-in Python analyzer if JSAnalyziz is offline.

JSAnalyziz performs Babel AST-based analysis which is significantly more
accurate than regex-only approaches (true taint tracking, no string-in-comment
false positives, etc.). Running both gives the best coverage.

Start JSAnalyziz:
    cd /home/kali/JSAnalyziz && npm run serve
"""

import httpx
import asyncio
import state

JSANALYZIZ_URL  = "http://127.0.0.1:43110"
_AVAILABLE: bool | None = None   # None = not checked yet
_CHECK_LOCK = asyncio.Lock()


async def _check_available() -> bool:
    """Probe the JSAnalyziz health endpoint. Result is cached per session."""
    global _AVAILABLE
    if _AVAILABLE is not None:
        return _AVAILABLE
    async with _CHECK_LOCK:
        if _AVAILABLE is not None:
            return _AVAILABLE
        try:
            async with httpx.AsyncClient(timeout=1.5) as client:
                r = await client.get(f"{JSANALYZIZ_URL}/health")
                _AVAILABLE = r.status_code == 200
        except Exception:
            _AVAILABLE = False
        return _AVAILABLE


def _normalise(raw: dict, traffic_id: str, source_url: str) -> list[dict]:
    """
    Convert JSAnalyziz descriptor format into Pa55ive's finding format.
    """
    results = []
    descriptors = raw.get("finding", {}).get("descriptors", [])
    for d in descriptors:
        risk_score  = d.get("risk_score", 0)
        confidence  = d.get("risk_confidence", "low").lower()
        likely_fp   = d.get("likely_false_positive", risk_score < 25)

        # Map JSAnalyziz types to Pa55ive types
        type_map = {
            "dangerous_sink":      "sink",
            "dom_source":          "source",
            "network":             "network",
            "auth_indicator":      "auth",
            "mutation_merge":      "sink",
            "ssrf_indicator":      "network",
            "file_upload":         "network",
            "secret_indicator":    "secret",
            "library_fingerprint": "library",
        }
        finding_type = type_map.get(d.get("type", ""), d.get("type", "general"))

        # Build a human-readable name
        name = (
            d.get("sink")        or
            d.get("name")        or
            d.get("library")     or
            d.get("secret_type") or
            d.get("key")         or
            d.get("category")    or
            finding_type
        )

        # Attack category
        category = d.get("category", "General")

        loc  = d.get("evidence", {})
        line = loc.get("line", d.get("loc", {}).get("line", 0))
        snippet_lines = loc.get("snippet", [])
        snippet = "\n".join(
            f"{'→' if s.get('highlight') else ' '} {s.get('line', 0):4d} | {s.get('text', '')}"
            for s in snippet_lines
        ) if snippet_lines else ""

        results.append({
            "id":                state.new_id(),
            "traffic_id":        traffic_id,
            "source":            "jsanalyziz",          # Marks origin for UI badge
            "type":              finding_type,
            "name":              str(name)[:80],
            "attack":            category,
            "description":       category,
            "confidence":        confidence,
            "score":             risk_score,
            "likely_false_positive": likely_fp,
            "source_url":        source_url,
            "line":              line,
            "snippet":           snippet,
            # Pass through extra fields for the detail panel
            "raw":               {k: v for k, v in d.items()
                                  if k not in ("evidence",)},
        })
    return results


async def analyze(js_content: str, source_url: str, traffic_id: str) -> list[dict]:
    """
    Try to call JSAnalyziz. Returns normalised findings, or [] if unavailable.
    Never raises – errors are swallowed so the fallback analyzer runs instead.
    """
    if not await _check_available():
        return []

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(
                f"{JSANALYZIZ_URL}/analyze",
                json={"source": source_url, "script": js_content},
            )
            if resp.status_code != 200:
                return []
            data = resp.json()
        return _normalise(data, traffic_id, source_url)
    except Exception:
        global _AVAILABLE
        _AVAILABLE = None   # Reset so next request re-probes
        return []


async def is_running() -> bool:
    """Public helper used by the health/status endpoint."""
    return await _check_available()

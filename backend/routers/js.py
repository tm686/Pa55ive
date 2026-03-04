"""
Pa55ive - JavaScript Analysis Router
Returns findings from both the built-in Python JS analyzer
and the optional JSAnalyziz AST bridge.

GET /api/js/findings         – filtered list of JS analysis findings
GET /api/js/status           – whether JSAnalyziz bridge is reachable
POST /api/js/threshold       – update the score threshold for false-positive filtering
DELETE /api/js/findings      – clear all findings
"""

from fastapi import APIRouter, Query
from pydantic import BaseModel
import state
from modules.jsanalyziz_bridge import is_running

router = APIRouter(prefix="/api/js", tags=["js_analysis"])


@router.get("/status")
async def get_status():
    """Return the status of the JSAnalyziz bridge and current settings."""
    jsanalyziz_up = await is_running()
    return {
        "js_analysis_enabled":  state.modules.get("js_analysis", True),
        "jsanalyziz_bridge":    jsanalyziz_up,
        "jsanalyziz_url":       "http://127.0.0.1:43110",
        "score_threshold":      state.js_score_threshold,
        "total_findings":       len(state.js_findings),
    }


class ThresholdUpdate(BaseModel):
    threshold: int  # 0-100


@router.post("/threshold")
async def set_threshold(body: ThresholdUpdate):
    """Update the false-positive score threshold (0-100)."""
    state.js_score_threshold = max(0, min(100, body.threshold))
    return {"score_threshold": state.js_score_threshold}


@router.get("/findings")
async def get_findings(
    type:       str | None = Query(None),   # source|sink|secret|network|auth|library
    attack:     str | None = Query(None),
    min_score:  int        = Query(0),
    hide_fp:    bool       = Query(False),  # Hide likely false positives
    source:     str | None = Query(None),   # "jsanalyziz" | "python"
    traffic_id: str | None = Query(None),
    limit:      int        = Query(500, le=2000),
    offset:     int        = Query(0, ge=0),
):
    """Return filtered JS analysis findings."""
    items = state.js_findings

    if type:
        items = [f for f in items if f.get("type") == type]
    if attack:
        items = [f for f in items if attack.lower() in f.get("attack", "").lower()]
    if min_score > 0:
        items = [f for f in items if f.get("score", 0) >= min_score]
    if hide_fp:
        items = [f for f in items if not f.get("likely_false_positive", False)]
    if source:
        items = [f for f in items if f.get("source", "python") == source]
    if traffic_id:
        items = [f for f in items if f.get("traffic_id") == traffic_id]

    total = len(items)
    # Sort by score descending
    page = sorted(items, key=lambda f: f.get("score", 0), reverse=True)
    page = page[offset: offset + limit]
    return {"total": total, "offset": offset, "limit": limit, "items": page}


@router.delete("/findings")
async def clear_findings():
    async with state._lock:
        state.js_findings.clear()
    return {"cleared": True}

"""
Pa55ive - DOM Invader Router
Returns JS source/sink findings collected passively from traffic.
"""

from fastapi import APIRouter, Query
import state

router = APIRouter(prefix="/api/dom", tags=["dom"])


@router.get("/findings")
async def get_findings(
    kind:       str | None = Query(None),   # "source" | "sink" | "postmessage_handler"
    traffic_id: str | None = Query(None),
    attack:     str | None = Query(None),
    limit:      int        = Query(500, le=2000),
    offset:     int        = Query(0, ge=0),
):
    items = state.dom_findings
    if kind:
        items = [f for f in items if f["kind"] == kind]
    if traffic_id:
        items = [f for f in items if f["traffic_id"] == traffic_id]
    if attack:
        items = [f for f in items if attack.lower() in f["attack"].lower()]
    total = len(items)
    return {"total": total, "offset": offset, "limit": limit,
            "items": items[offset: offset + limit]}


@router.delete("/findings")
async def clear_findings():
    async with state._lock:
        state.dom_findings.clear()
    return {"cleared": True}

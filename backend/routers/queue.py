"""
Pa55ive - Send-to-Burp Queue Router

The frontend POSTs a traffic entry to /api/queue/repeater or /api/queue/intruder.
The Burp extension polls GET /api/queue/repeater (or intruder) to drain the queue
and send the request to the appropriate Burp tool via the Montoya API.

Each queue item:
  { id, host, port, https, method, url, headers, body }
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import state

router = APIRouter(prefix="/api/queue", tags=["queue"])


class QueueItem(BaseModel):
    host:    str
    port:    int   = 443
    https:   bool  = True
    method:  str
    url:     str
    path:    str   = "/"
    headers: dict[str, str] = {}
    body:    str   = ""


@router.post("/repeater")
async def add_to_repeater(item: QueueItem):
    """Add a request to the Repeater queue (polled by the Burp extension)."""
    rec = {
        "id":      state.new_id(),
        "host":    item.host,
        "port":    item.port,
        "https":   item.https,
        "method":  item.method,
        "url":     item.url,
        "path":    item.path,
        "headers": item.headers,
        "body":    item.body,
    }
    async with state._lock:
        state.repeater_queue.append(rec)
    return {"queued": True, "id": rec["id"]}


@router.post("/intruder")
async def add_to_intruder(item: QueueItem):
    """Add a request to the Intruder queue (polled by the Burp extension)."""
    rec = {
        "id":      state.new_id(),
        "host":    item.host,
        "port":    item.port,
        "https":   item.https,
        "method":  item.method,
        "url":     item.url,
        "path":    item.path,
        "headers": item.headers,
        "body":    item.body,
    }
    async with state._lock:
        state.intruder_queue.append(rec)
    return {"queued": True, "id": rec["id"]}


@router.get("/repeater")
async def drain_repeater():
    """Return and clear the Repeater queue. Called by the Burp extension."""
    async with state._lock:
        items = list(state.repeater_queue)
        state.repeater_queue.clear()
    return {"items": items}


@router.get("/intruder")
async def drain_intruder():
    """Return and clear the Intruder queue. Called by the Burp extension."""
    async with state._lock:
        items = list(state.intruder_queue)
        state.intruder_queue.clear()
    return {"items": items}


@router.get("/scan-requests")
async def get_scan_requests(
    traffic_id: str | None = None,
    module:     str | None = None,
    limit:      int        = 200,
):
    """Return recent probe requests from active scan modules."""
    items = state.scan_requests
    if traffic_id:
        items = [r for r in items if r["traffic_id"] == traffic_id]
    if module:
        items = [r for r in items if r["module"] == module]
    return {"total": len(items), "items": items[:limit]}

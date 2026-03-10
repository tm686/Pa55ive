"""
Pa55ive - SQLi Router
Triggers the SQL injection detection module against a stored traffic entry.
All active scans are scope-gated.
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
import state
from modules.sqli_detector import run_sqli_scan
from modules.blind_repeater import run_blind_probes
from ws.manager import manager

router = APIRouter(prefix="/api/sqli", tags=["sqli"])


class ScanRequest(BaseModel):
    traffic_id: str


async def _run_and_store(entry: dict) -> None:
    """Background task: run the scan and broadcast results."""
    results = await run_sqli_scan(entry)
    if results:
        async with state._lock:
            state.sqli_results.extend(results)
        await manager.broadcast("sqli_results", {"items": results})


@router.post("/scan")
async def trigger_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    """
    Queue a SQLi scan against the given traffic entry.
    The scan runs in the background; results are pushed via WebSocket.
    """
    if not state.modules.get("sqli"):
        raise HTTPException(status_code=403, detail="SQLi module is disabled")

    # Find the stored traffic entry
    entry = next((e for e in state.traffic if e["id"] == req.traffic_id), None)
    if not entry:
        raise HTTPException(status_code=404, detail="Traffic entry not found")

    if not state.is_in_scope(entry.get("host", "")):
        raise HTTPException(status_code=403,
                            detail=f"Host '{entry['host']}' is not in scope")

    background_tasks.add_task(_run_and_store, entry)
    return {"queued": True, "traffic_id": req.traffic_id}


@router.get("/results")
async def get_results(
    traffic_id: str | None = None,
    tier:       int | None = None,
):
    """Return stored SQLi scan results, optionally filtered."""
    items = state.sqli_results
    if traffic_id:
        items = [r for r in items if r["traffic_id"] == traffic_id]
    if tier is not None:
        items = [r for r in items if r["tier"] == tier]
    return {"total": len(items), "items": items}


@router.delete("/results")
async def clear_results():
    async with state._lock:
        state.sqli_results.clear()
    return {"cleared": True}


# ---------------------------------------------------------------------------
# Blind repeater endpoints
# ---------------------------------------------------------------------------

class RepeaterRequest(BaseModel):
    traffic_id:    str
    payload:       str
    sleep_seconds: int = 7


@router.post("/repeater")
async def trigger_repeater(req: RepeaterRequest, background_tasks: BackgroundTasks):
    """
    Fire a payload across every parameter in the given traffic entry.
    Results are pushed to the frontend via WebSocket as they arrive.
    """
    entry = next((e for e in state.traffic if e["id"] == req.traffic_id), None)
    if not entry:
        raise HTTPException(status_code=404, detail="Traffic entry not found")

    background_tasks.add_task(run_blind_probes, entry, req.payload, req.sleep_seconds)
    return {"queued": True, "traffic_id": req.traffic_id}


@router.get("/repeater")
async def get_repeater_probes(traffic_id: str | None = None):
    """Return stored blind probe results."""
    items = state.blind_probes
    if traffic_id:
        items = [p for p in items if p["traffic_id"] == traffic_id]
    return {"total": len(items), "items": items}


@router.delete("/repeater")
async def clear_repeater():
    async with state._lock:
        state.blind_probes.clear()
    return {"cleared": True}

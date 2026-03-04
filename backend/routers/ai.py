"""
Pa55ive - AI Layer Router
Sends a traffic entry + its findings to Ollama for contextual analysis.
Disabled by default; must be toggled on in Settings.
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
import state
from modules.ai_layer import analyze, DEFAULT_MODEL, OLLAMA_BASE
from ws.manager import manager

router = APIRouter(prefix="/api/ai", tags=["ai"])


class AIRequest(BaseModel):
    traffic_id: str
    model:      str = DEFAULT_MODEL
    ollama_url: str = OLLAMA_BASE


async def _run_and_store(entry: dict, findings: list[dict],
                          model: str, ollama_url: str) -> None:
    try:
        result = await analyze(entry, findings, model=model, ollama_base=ollama_url)
        async with state._lock:
            state.ai_results.append(result)
        await manager.broadcast("ai_result", {"item": result})
    except Exception as e:
        await manager.broadcast("ai_error", {"traffic_id": entry["id"],
                                               "error": str(e)})


@router.post("/analyze")
async def trigger_analysis(req: AIRequest, background_tasks: BackgroundTasks):
    """Queue an AI analysis for a traffic entry."""
    if not state.modules.get("ai"):
        raise HTTPException(status_code=403, detail="AI module is disabled")

    entry = next((e for e in state.traffic if e["id"] == req.traffic_id), None)
    if not entry:
        raise HTTPException(status_code=404, detail="Traffic entry not found")

    # Gather findings for this entry to include in the prompt
    findings = [f for f in state.findings if f["traffic_id"] == req.traffic_id]

    background_tasks.add_task(_run_and_store, entry, findings, req.model, req.ollama_url)
    return {"queued": True, "traffic_id": req.traffic_id}


@router.get("/results")
async def get_results(traffic_id: str | None = None):
    items = state.ai_results
    if traffic_id:
        items = [r for r in items if r["traffic_id"] == traffic_id]
    return {"total": len(items), "items": items}


@router.delete("/results")
async def clear_results():
    async with state._lock:
        state.ai_results.clear()
    return {"cleared": True}

"""
Pa55ive - Param Miner Router
"""

import shutil
import subprocess
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
import state
from modules.param_miner import run_param_miner, _load_wordlist, wordlist_from_url
from ws.manager import manager

router = APIRouter(prefix="/api/params", tags=["params"])


class MineRequest(BaseModel):
    traffic_id:  str
    wordlist:    list[str] | None = None   # custom words (applies to both unless mode set)
    mode:        str = "both"              # "params" | "headers" | "both"


class CewlRequest(BaseModel):
    url:             str
    depth:           int = 2
    min_word_length: int = 5
    binary_path:     str = ""   # optional path to cewl binary if not in PATH


async def _run_and_store(entry: dict, wordlist: list[str] | None, mode: str) -> None:
    await manager.broadcast("param_scan_start", {
        "traffic_id": entry["id"],
        "url":        entry["url"],
        "mode":       mode,
    })
    try:
        results = await run_param_miner(
            entry,
            param_wordlist=wordlist,
            header_wordlist=wordlist,
            mode=mode,
        )
    except Exception as exc:
        await manager.broadcast("param_scan_done", {
            "traffic_id": entry["id"],
            "url":        entry["url"],
            "found":      0,
            "error":      str(exc),
        })
        return

    if results:
        async with state._lock:
            state.param_results.extend(results)
        await manager.broadcast("param_results", {"items": results})

    await manager.broadcast("param_scan_done", {
        "traffic_id": entry["id"],
        "url":        entry["url"],
        "found":      len(results),
    })


@router.post("/mine")
async def trigger_mine(req: MineRequest, background_tasks: BackgroundTasks):
    """Queue a param-miner run against the given traffic entry."""
    if not state.modules.get("param_miner"):
        raise HTTPException(status_code=403, detail="Param Miner module is disabled")

    entry = next((e for e in state.traffic if e["id"] == req.traffic_id), None)
    if not entry:
        raise HTTPException(status_code=404, detail="Traffic entry not found")

    if not state.is_in_scope(entry.get("host", "")):
        raise HTTPException(status_code=403,
                            detail=f"Host '{entry['host']}' is not in scope")

    background_tasks.add_task(_run_and_store, entry, req.wordlist, req.mode)
    return {"queued": True, "traffic_id": req.traffic_id, "mode": req.mode,
            "wordlist_size": len(req.wordlist) if req.wordlist else None}


@router.get("/wordlist-info")
async def wordlist_info():
    """Return the sizes of the bundled default wordlists."""
    return {
        "params":  len(_load_wordlist("params.txt")),
        "headers": len(_load_wordlist("headers.txt")),
    }


@router.post("/cewl")
async def run_cewl(req: CewlRequest):
    """
    Generate a wordlist from a URL.
    Uses cewl binary if found in PATH or at the provided binary_path.
    Falls back to the built-in Python scraper otherwise.
    Response includes a 'method' field: 'cewl' | 'python-scraper'.
    """
    import os
    cewl_bin = (
        req.binary_path.strip()
        or shutil.which("cewl")
        or None
    )
    # Validate custom path exists and is executable
    if cewl_bin and not (os.path.isfile(cewl_bin) and os.access(cewl_bin, os.X_OK)):
        raise HTTPException(status_code=400,
                            detail=f"CeWL binary not found or not executable: {cewl_bin}")

    if cewl_bin:
        # ── Native cewl ──────────────────────────────────────────────────────
        try:
            proc = subprocess.run(
                [cewl_bin, req.url,
                 "-d", str(req.depth),
                 "-m", str(req.min_word_length),
                 "--lowercase"],
                capture_output=True, text=True, timeout=120,
            )
            words = [
                w.strip() for w in proc.stdout.splitlines()
                if w.strip() and not w.lower().startswith("cewl")
            ]
            return {"words": words, "count": len(words),
                    "url": req.url, "method": "cewl"}
        except subprocess.TimeoutExpired:
            raise HTTPException(status_code=408, detail="CeWL timed out (120 s)")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    else:
        # ── Python scraper fallback (Windows / any platform without cewl) ────
        try:
            words = await wordlist_from_url(req.url, req.depth, req.min_word_length)
            return {"words": words, "count": len(words),
                    "url": req.url, "method": "python-scraper"}
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Scraper error: {e}")


@router.get("/results")
async def get_results(traffic_id: str | None = None, kind: str | None = None):
    items = state.param_results
    if traffic_id:
        items = [r for r in items if r["traffic_id"] == traffic_id]
    if kind:
        items = [r for r in items if r["kind"] == kind]
    return {"total": len(items), "items": items}


@router.delete("/results")
async def clear_results():
    async with state._lock:
        state.param_results.clear()
    return {"cleared": True}

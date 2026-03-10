"""
Pa55ive – HTTP Method Switcher Router
POST /api/method-switch  { traffic_id: str }
  → fires the stored traffic entry across all 7 HTTP methods
  → returns { results: MethodSwitchResult[] }
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import state
from modules.method_switcher import run_method_switch

router = APIRouter(prefix="/api/method-switch", tags=["method-switch"])


class MethodSwitchRequest(BaseModel):
    traffic_id: str


@router.post("")
async def method_switch(req: MethodSwitchRequest):
    # Look up the traffic entry
    entry = next((e for e in state.traffic if e['id'] == req.traffic_id), None)
    if entry is None:
        raise HTTPException(status_code=404, detail="Traffic entry not found")

    results = await run_method_switch(entry)
    return {"results": results}

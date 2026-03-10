"""
Pa55ive – Endpoint Harvester Router
GET  /api/endpoints   – list all harvested endpoints (optional ?tag= filter)
DELETE /api/endpoints – clear all harvested endpoints
"""

from fastapi import APIRouter, Query
import state

router = APIRouter(prefix="/api/endpoints", tags=["endpoints"])


@router.get("")
async def get_endpoints(tag: str | None = Query(None)):
    """Return all harvested endpoints, optionally filtered by tag."""
    items = [
        {k: v for k, v in ep.items() if k != '_key'}
        for ep in state.harvested_endpoints
    ]
    if tag:
        items = [ep for ep in items if tag in ep.get('tags', [])]
    return {"total": len(items), "items": items}


@router.delete("")
async def clear_endpoints():
    async with state._lock:
        state.harvested_endpoints.clear()
    return {"cleared": True}

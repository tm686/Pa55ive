"""
Pa55ive - Tech Stack Router
Returns detected technology stacks and attack recommendations per host.
"""

from fastapi import APIRouter
import state

router = APIRouter(prefix="/api/stacks", tags=["stacks"])


@router.get("")
async def get_stacks():
    """Return all detected tech stacks keyed by host."""
    return {"stacks": state.host_stacks}


@router.get("/{host:path}")
async def get_host_stack(host: str):
    """Return tech stack + recommendations for a specific host."""
    data = state.host_stacks.get(host)
    if data is None:
        return {"host": host, "hits": [], "recs": []}
    return {"host": host, **data}

"""
Pa55ive - Scope Router
Manages the list of in-scope hosts. Active modules only fire against scoped targets.
"""

from fastapi import APIRouter
from pydantic import BaseModel
import state

router = APIRouter(prefix="/api/scope", tags=["scope"])


class ScopeEntry(BaseModel):
    host: str   # e.g. "example.com" or "*.example.com"


@router.get("")
async def get_scope():
    """Return the current scope list."""
    return {"scope": sorted(state.scope)}


@router.post("")
async def add_scope(entry: ScopeEntry):
    """Add a host pattern to scope."""
    state.scope.add(entry.host.strip())
    return {"scope": sorted(state.scope)}


@router.delete("")
async def remove_scope(entry: ScopeEntry):
    """Remove a host pattern from scope."""
    state.scope.discard(entry.host.strip())
    return {"scope": sorted(state.scope)}


@router.delete("/all")
async def clear_scope():
    """Remove all scope entries."""
    state.scope.clear()
    return {"scope": []}

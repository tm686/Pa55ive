"""
Pa55ive - Module Toggle Router
Controls which detection modules are active. Each module can be toggled
independently from the dashboard without restarting anything.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import state

router = APIRouter(prefix="/api/modules", tags=["modules"])


class ModuleToggle(BaseModel):
    name: str
    enabled: bool


@router.get("")
async def get_modules():
    """Return the enabled/disabled state of every module."""
    return {"modules": state.modules}


@router.post("")
async def toggle_module(toggle: ModuleToggle):
    """Enable or disable a named module."""
    if toggle.name not in state.modules:
        raise HTTPException(status_code=404, detail=f"Unknown module: {toggle.name}")
    state.modules[toggle.name] = toggle.enabled
    return {"modules": state.modules}

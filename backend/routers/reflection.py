"""
Pa55ive – Reflection Detector Router

POST /api/reflection/probe     { traffic_id }  → probe all params for reflection
POST /api/reflection/xss-probe { traffic_id }  → fire XSS/SSTI on reflected params
GET  /api/reflection                           → list all stored sessions
DELETE /api/reflection                         → clear all sessions
"""

import datetime
import uuid

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import state
from modules.reflection_detector import run_reflection_probe, run_xss_ssti_probes
from ws.manager import manager

router = APIRouter(prefix="/api/reflection", tags=["reflection"])


class TrafficIdRequest(BaseModel):
    traffic_id: str


class BulkProbeRequest(BaseModel):
    traffic_ids: list[str]


# ---------------------------------------------------------------------------
# POST /api/reflection/probe
# ---------------------------------------------------------------------------

@router.post("/probe")
async def probe_reflection(req: TrafficIdRequest):
    entry = next((e for e in state.traffic if e['id'] == req.traffic_id), None)
    if entry is None:
        raise HTTPException(status_code=404, detail="Traffic entry not found")

    async def broadcast(event: dict):
        await manager.broadcast(event)

    params = await run_reflection_probe(entry, broadcast=broadcast)

    result = {
        'id':              str(uuid.uuid4()),
        'traffic_id':      req.traffic_id,
        'url':             entry.get('url', ''),
        'host':            entry.get('host', ''),
        'method':          entry.get('method', 'GET'),
        'timestamp':       datetime.datetime.utcnow().isoformat(),
        'params':          params,
        'reflected_count': sum(1 for p in params if p['reflected']),
        'xss_probes':      [],
        'xss_probe_done':  False,
    }

    state.reflection_results.append(result)
    # Cap store size
    if len(state.reflection_results) > state.MAX_REFLECTION_RESULTS:
        state.reflection_results[:] = state.reflection_results[-state.MAX_REFLECTION_RESULTS:]

    return result


# ---------------------------------------------------------------------------
# POST /api/reflection/xss-probe
# ---------------------------------------------------------------------------

@router.post("/xss-probe")
async def xss_probe(req: TrafficIdRequest):
    entry = next((e for e in state.traffic if e['id'] == req.traffic_id), None)
    if entry is None:
        raise HTTPException(status_code=404, detail="Traffic entry not found")

    # Find most recent probe session for this traffic entry
    result = next(
        (r for r in reversed(state.reflection_results)
         if r['traffic_id'] == req.traffic_id),
        None,
    )

    reflected_params = [
        p for p in (result['params'] if result else [])
        if p.get('reflected')
    ]
    if not reflected_params:
        return {'probes': [], 'message': 'No reflected parameters to probe.'}

    # Gather detected stack tech for engine selection
    host_stack = state.host_stacks.get(entry.get('host', ''), {})
    stack_hits = host_stack.get('hits', [])

    async def broadcast(event: dict):
        await manager.broadcast(event)

    probes = await run_xss_ssti_probes(
        entry,
        reflected_params,
        stack_hits=stack_hits,
        broadcast=broadcast,
    )

    if result is not None:
        result['xss_probes']    = probes
        result['xss_probe_done'] = True

    return {'probes': probes}


# ---------------------------------------------------------------------------
# POST /api/reflection/bulk-probe
# ---------------------------------------------------------------------------

@router.post("/bulk-probe")
async def bulk_probe(req: BulkProbeRequest):
    """
    Probe multiple traffic entries for reflection in sequence.
    Called by the Findings page "Probe Reflections" button.
    Capped at 30 entries to avoid overwhelming the target.
    """
    probed    = 0
    reflected = 0

    async def broadcast(event: dict):
        await manager.broadcast(event)

    for tid in req.traffic_ids[:30]:
        entry = next((e for e in state.traffic if e['id'] == tid), None)
        if entry is None:
            continue

        params = await run_reflection_probe(entry, broadcast=broadcast)

        result = {
            'id':              str(uuid.uuid4()),
            'traffic_id':      tid,
            'url':             entry.get('url', ''),
            'host':            entry.get('host', ''),
            'method':          entry.get('method', 'GET'),
            'timestamp':       datetime.datetime.utcnow().isoformat(),
            'params':          params,
            'reflected_count': sum(1 for p in params if p['reflected']),
            'xss_probes':      [],
            'xss_probe_done':  False,
        }
        state.reflection_results.append(result)
        if len(state.reflection_results) > state.MAX_REFLECTION_RESULTS:
            state.reflection_results[:] = state.reflection_results[-state.MAX_REFLECTION_RESULTS:]

        probed    += 1
        reflected += result['reflected_count']

    return {'probed': probed, 'reflected': reflected}


# ---------------------------------------------------------------------------
# GET /api/reflection
# ---------------------------------------------------------------------------

@router.get("")
async def get_reflection_results():
    return {'items': list(reversed(state.reflection_results))}


# ---------------------------------------------------------------------------
# DELETE /api/reflection
# ---------------------------------------------------------------------------

@router.delete("")
async def clear_reflection_results():
    state.reflection_results.clear()
    return {'ok': True}

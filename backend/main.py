"""
Pa55ive - FastAPI Backend
Binds on localhost:8765 by default.
All data is held in RAM only and cleared on shutdown.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

import state
from ws.manager import manager
from routers import traffic, findings, scope, modules, sqli, params, ai, export, js, dom, queue, stacks, endpoints, method_switcher, reflection


# ---------------------------------------------------------------------------
# Lifespan – clear state on shutdown
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: nothing to do (state initialises at import time)
    yield
    # Shutdown: wipe all in-memory data
    state.clear_all()


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Pa55ive",
    description="Bug bounty toolkit backend. All data is ephemeral.",
    version="1.0.0",
    lifespan=lifespan,
)

# Allow the React dev server (Vite default: 5173) and any localhost origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

app.include_router(traffic.router)
app.include_router(findings.router)
app.include_router(scope.router)
app.include_router(modules.router)
app.include_router(sqli.router)
app.include_router(params.router)
app.include_router(ai.router)
app.include_router(js.router)
app.include_router(dom.router)
app.include_router(queue.router)
app.include_router(stacks.router)
app.include_router(endpoints.router)
app.include_router(method_switcher.router)
app.include_router(reflection.router)
app.include_router(export.router)


# ---------------------------------------------------------------------------
# WebSocket endpoint
# ---------------------------------------------------------------------------

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # Keep the connection alive; clients can send pings if desired
            data = await websocket.receive_text()
            # Echo back a pong so the client knows we're alive
            if data == "ping":
                await websocket.send_text('{"type":"pong"}')
    except WebSocketDisconnect:
        await manager.disconnect(websocket)


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/api/health")
async def health():
    return {
        "status":           "ok",
        "traffic":          len(state.traffic),
        "findings":         len(state.findings),
        "js_findings":      len(state.js_findings),
        "dom_findings":     len(state.dom_findings),
        "sqli_results":     len(state.sqli_results),
        "param_results":    len(state.param_results),
        "connections":      manager.connection_count,
        "modules":          state.modules,
        "scope":            sorted(state.scope),
        "js_threshold":     state.js_score_threshold,
    }

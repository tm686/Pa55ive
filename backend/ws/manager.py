"""
Pa55ive - WebSocket Connection Manager
Broadcasts JSON events to all connected dashboard clients in real time.
"""

import json
import asyncio
from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        # All active WebSocket connections
        self._connections: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.append(websocket)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            try:
                self._connections.remove(websocket)
            except ValueError:
                pass

    async def broadcast(self, event_type: str, payload: dict) -> None:
        """
        Send a JSON message to every connected client.
        Silently drops dead connections.
        """
        message = json.dumps({"type": event_type, "data": payload})
        dead: list[WebSocket] = []

        async with self._lock:
            targets = list(self._connections)

        for ws in targets:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)

        if dead:
            async with self._lock:
                for ws in dead:
                    try:
                        self._connections.remove(ws)
                    except ValueError:
                        pass

    @property
    def connection_count(self) -> int:
        return len(self._connections)


# Singleton – imported everywhere that needs to broadcast
manager = ConnectionManager()

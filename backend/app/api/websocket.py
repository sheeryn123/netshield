"""WebSocket endpoint for real-time traffic updates."""

import asyncio
import json
from datetime import datetime, timezone
from typing import Set

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Depends
from fastapi.websockets import WebSocketState
import structlog

from app.core.security import decode_access_token

logger = structlog.get_logger(__name__)

router = APIRouter()


class ConnectionManager:
    """Manage active WebSocket connections and broadcast messages."""

    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self.active_connections.add(websocket)
        logger.info("websocket_connected", total=len(self.active_connections))

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self.active_connections.discard(websocket)
        logger.info("websocket_disconnected", total=len(self.active_connections))

    async def broadcast(self, message: dict) -> None:
        """Send a message to all connected clients."""
        async with self._lock:
            stale = set()
            for ws in self.active_connections:
                try:
                    if ws.client_state == WebSocketState.CONNECTED:
                        await ws.send_json(message)
                except Exception:
                    stale.add(ws)
            self.active_connections -= stale

    async def send_to(self, websocket: WebSocket, message: dict) -> None:
        """Send a message to a specific client."""
        try:
            if websocket.client_state == WebSocketState.CONNECTED:
                await websocket.send_json(message)
        except Exception:
            await self.disconnect(websocket)

    @property
    def connection_count(self) -> int:
        return len(self.active_connections)


manager = ConnectionManager()


def authenticate_ws(token: str) -> bool:
    """Validate a JWT token from the WebSocket query parameter."""
    if not token:
        return False
    payload = decode_access_token(token)
    return payload is not None


@router.websocket("/traffic")
async def traffic_ws(websocket: WebSocket):
    """
    Real-time traffic feed over WebSocket.

    Connect with: ws://host/ws/traffic?token=<jwt>

    Sends JSON messages with shape:
    {
        "type": "traffic_update" | "alert" | "stats",
        "data": { ... }
    }
    """
    token = websocket.query_params.get("token", "")
    if not authenticate_ws(token):
        await websocket.close(code=4001, reason="Unauthorized")
        return

    await manager.connect(websocket)

    try:
        # Send initial connection confirmation
        await manager.send_to(websocket, {
            "type": "connected",
            "data": {
                "message": "Connected to NetShield traffic feed",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "active_connections": manager.connection_count,
            },
        })

        # Keep connection alive and listen for client messages
        while True:
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                data = json.loads(raw)

                msg_type = data.get("type", "")
                if msg_type == "ping":
                    await manager.send_to(websocket, {
                        "type": "pong",
                        "data": {"timestamp": datetime.now(timezone.utc).isoformat()},
                    })
                elif msg_type == "subscribe":
                    channel = data.get("channel", "all")
                    await manager.send_to(websocket, {
                        "type": "subscribed",
                        "data": {"channel": channel},
                    })

            except asyncio.TimeoutError:
                # Send keepalive ping
                await manager.send_to(websocket, {
                    "type": "keepalive",
                    "data": {"timestamp": datetime.now(timezone.utc).isoformat()},
                })
            except json.JSONDecodeError:
                await manager.send_to(websocket, {
                    "type": "error",
                    "data": {"message": "Invalid JSON"},
                })

    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.error("websocket_error", error=str(e))
    finally:
        await manager.disconnect(websocket)


async def broadcast_traffic_update(packet_data: dict) -> None:
    """Called by the capture pipeline to push real-time updates to all clients."""
    await manager.broadcast({
        "type": "traffic_update",
        "data": packet_data,
    })


async def broadcast_alert(alert_data: dict) -> None:
    """Called by the alerting pipeline to push new alerts to all clients."""
    await manager.broadcast({
        "type": "alert",
        "data": alert_data,
    })


async def broadcast_stats(stats_data: dict) -> None:
    """Push periodic stats summaries to all clients."""
    await manager.broadcast({
        "type": "stats",
        "data": stats_data,
    })

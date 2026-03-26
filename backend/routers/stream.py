"""routers/stream.py — Server-Sent Events for real-time dashboard updates."""
import asyncio
import json
from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from core.state import app_state

router = APIRouter()


@router.get("/events")
async def event_stream():
    """
    SSE endpoint. Clients connect here and receive real-time security events.
    Event types: log, anomaly, attack_chain
    """
    queue: asyncio.Queue = asyncio.Queue(maxsize=200)
    app_state.sse_queues.append(queue)

    async def generator():
        try:
            # Send current stats immediately on connect
            yield "data: " + json.dumps({"type": "connected", "data": {
                "total_logs": app_state.total_logs,
                "total_anomalies": app_state.total_anomalies,
            }}) + "\n\n"

            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield "data: " + json.dumps(event, default=str) + "\n\n"
                except asyncio.TimeoutError:
                    # Send keepalive ping
                    yield ": ping\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            try:
                app_state.sse_queues.remove(queue)
            except ValueError:
                pass

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )

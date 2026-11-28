"""WebSocket hub: pushes live messages (new events, alerts, case changes) to signed-in browsers."""
import asyncio
import json

from fastapi import WebSocket


class Hub:
    def __init__(self):
        self.clients: set[WebSocket] = set()
        self.loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, socket: WebSocket):
        await socket.accept()
        self.clients.add(socket)

    def disconnect(self, socket: WebSocket):
        self.clients.discard(socket)

    def publish(self, message: dict):
        """Safe to call from normal (non-async) code running in a worker thread."""
        if self.loop is None or not self.clients:
            return
        asyncio.run_coroutine_threadsafe(self._broadcast(message), self.loop)

    async def _broadcast(self, message: dict):
        text = json.dumps(message)
        for socket in list(self.clients):
            try:
                await socket.send_text(text)
            except Exception:
                self.clients.discard(socket)


hub = Hub()

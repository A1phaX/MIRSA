"""MIRSA backend entry point.

Run from the backend folder:   uvicorn app.main:app --reload
API docs (try the API in your browser):   http://localhost:8000/docs
"""
import asyncio
import secrets
from contextlib import asynccontextmanager

import jwt
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from . import config, security
from .db import init_db, now, session
from .hub import hub
from .routers import auth, companies, ingest, monitor, response
from .seed import seed_accounts

VERSION = "0.1.0"


def create_first_admin():
    """On the very first start there are no users. Create one admin so you can sign in."""
    with session() as conn:
        if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
        password = config.ADMIN_PASSWORD or secrets.token_urlsafe(12)
        conn.execute("INSERT INTO users (username, password_hash, role, created) VALUES (?,?,?,?)",
                     (config.ADMIN_USERNAME, security.hash_password(password), "admin", now()))
        print("\n" + "=" * 62)
        print(" First start: admin account created.")
        print("   username: " + config.ADMIN_USERNAME)
        if config.ADMIN_PASSWORD:
            print("   password: (the one you set in MIRSA_ADMIN_PASSWORD)")
        else:
            print("   password: " + password + "   <- shown once, change it after signing in")
        print("=" * 62 + "\n")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    create_first_admin()
    seed_accounts()
    hub.loop = asyncio.get_running_loop()
    if config.SECRET_IS_TEMPORARY:
        print("WARNING: MIRSA_SECRET is not set. Using a temporary secret; sign-ins end when the server restarts.")
    yield


app = FastAPI(title="MIRSA API", version=VERSION, lifespan=lifespan)

app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type", "X-API-Key"])

for module in (auth, ingest, monitor, response, companies):
    app.include_router(module.router)


@app.get("/api/v1/health", tags=["system"])
def health():
    return {"status": "ok", "version": VERSION}


@app.websocket("/ws")
async def live_feed(socket: WebSocket, token: str = ""):
    """Live updates. Connect with  ws://localhost:8000/ws?token=<login token>."""
    try:
        payload = security.decode_token(token)
    except jwt.PyJWTError:
        await socket.close(code=4401)
        return
    await hub.connect(socket)
    await socket.send_text('{"type":"hello","data":{"user":"' + payload["sub"] + '"}}')
    try:
        while True:
            await socket.receive_text()   # we ignore anything the browser sends; this just keeps the connection open
    except WebSocketDisconnect:
        hub.disconnect(socket)


# Serve the dashboard from the same address, so one command runs everything.
if config.FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(config.FRONTEND_DIR), html=True), name="frontend")

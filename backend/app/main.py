"""MIRSA backend entry point.

Run from the backend folder:   uvicorn app.main:app --reload
API docs (try the API in your browser):   http://localhost:8000/docs
"""
import asyncio
import os
import secrets
from contextlib import asynccontextmanager

import jwt
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import time

from starlette.middleware.base import BaseHTTPMiddleware

from . import config, security
from .db import init_db, now, session
from .hub import hub
from .routers import auth, companies, drills, ingest, monitor, ops, response
from .seed import seed_accounts

VERSION = "1.13.0"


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


async def background_jobs():
    """Every hour: back up the database when due, and send weekly client reports when a week has passed."""
    last_backup = 0.0
    while True:
        try:
            if config.BACKUP_EVERY_HOURS > 0 and time.time() - last_backup >= config.BACKUP_EVERY_HOURS * 3600:
                await asyncio.to_thread(lambda: (ops.make_backup(config.BACKUP_DIR), ops.prune_backups(config.BACKUP_DIR, config.BACKUP_KEEP)))
                last_backup = time.time()
            if config.WEEKLY_REPORTS:
                await asyncio.to_thread(ops.run_weekly_reports)
        except Exception as exc:   # a failed job must never stop the server
            print("background job error:", exc)
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    create_first_admin()
    seed_accounts()
    hub.loop = asyncio.get_running_loop()
    config.STARTED = now()
    if config.SECRET_IS_TEMPORARY:
        print("WARNING: MIRSA_SECRET is not set. Using a temporary secret; sign-ins end when the server restarts.")
    if not config.PERSISTENT_DB:
        print("NOTE: the database is on temporary storage. Attach a disk or download backups, or data is lost on restart.")
    task = asyncio.create_task(background_jobs()) if os.environ.get("MIRSA_JOBS", "1") == "1" else None
    yield
    if task:
        task.cancel()


app = FastAPI(title="MIRSA API", version=VERSION, lifespan=lifespan)

app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type", "X-API-Key"])

class SecurityHeaders(BaseHTTPMiddleware):
    """Browser protections on every response, and no stale copies of the website after a new deploy."""
    CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; "
           "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https":
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        path = request.url.path
        if not path.startswith(("/docs", "/redoc", "/openapi.json")):
            h["Content-Security-Policy"] = self.CSP
        if not path.startswith("/api/"):
            h["Cache-Control"] = "no-cache"   # the browser re-checks with the server each time, so new versions show at once
        else:
            h["Cache-Control"] = "no-store"
        return response


app.add_middleware(SecurityHeaders)

for module in (auth, ingest, monitor, response, companies, ops, drills):
    app.include_router(module.router)


@app.get("/api/v1/health", tags=["system"])
def health():
    return {"status": "ok", "version": VERSION, "commit": config.COMMIT, "persistent": config.PERSISTENT_DB}


@app.websocket("/ws")
async def live_feed(socket: WebSocket, token: str = ""):
    """Live updates. Connect with  ws://localhost:8000/ws?token=<login token>."""
    try:
        payload = security.decode_token(token)
    except jwt.PyJWTError:
        await socket.close(code=4401)
        return
    with session() as conn:   # a signed-out or disabled account must not be able to listen in
        row = conn.execute("SELECT active, token_version, role FROM users WHERE username = ?", (payload["sub"],)).fetchone()
    if row is None or not row["active"] or row["token_version"] != payload.get("tv", 0) or row["role"] == "client":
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

"""Acme Lab - a deliberately small fake company website used as the thing MIRSA protects.

It has a login, a search box, an upload form and an admin page, and it writes two log files that
a MIRSA agent watches:
  logs/access.log  (web server "combined" format)
  logs/auth.log    (LOGIN_OK / LOGIN_FAIL / ROLE_CHANGE lines; also copied into access.log so one agent sees everything)
It also honours logs/blocklist.txt, which the MIRSA agent fills when you approve "block IP":
a blocked address gets HTTP 403 on every request.

It holds only made-up data. Run:  uvicorn app:app --port 9100   (from lab/acme)
"""
import os
import time
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

HERE = Path(__file__).parent
LOGS = Path(os.environ.get("ACME_LOGS", HERE / "logs"))
LOGS.mkdir(parents=True, exist_ok=True)
ACCESS, AUTH, BLOCK = LOGS / "access.log", LOGS / "auth.log", LOGS / "blocklist.txt"

def _h(p): return hashlib.sha256(("acme-lab:" + p).encode()).hexdigest()
USERS = {   # made-up accounts; passwords are lab-only and intentionally weak so the drill has something to find
    "admin": {"pw": _h("Summer2024"), "role": "admin"},
    "maria": {"pw": _h("maria123"), "role": "staff"},
    "bob": {"pw": _h("bobpass"), "role": "staff"},
}
DOCS = ["Q3 price list", "Staff holiday calendar", "Supplier contacts", "Press kit", "Office floor plan"]

app = FastAPI(title="Acme Lab", docs_url=None, redoc_url=None)


def client_ip(request: Request) -> str:
    # the lab trusts X-Lab-Source so several "attacker addresses" can be tried on one machine
    return request.headers.get("x-lab-source") or (request.client.host if request.client else "0.0.0.0")


def blocked(ip: str) -> bool:
    try:
        return ip in {l.strip() for l in BLOCK.read_text().splitlines()}
    except OSError:
        return False


def write(path: Path, line: str):
    with open(path, "a") as f:
        f.write(line + "\n")
    if path == AUTH:   # one file for the agent to follow: auth lines also go into the access log
        with open(ACCESS, "a") as f:
            f.write(line + "\n")


@app.middleware("http")
async def log_and_block(request: Request, call_next):
    ip = client_ip(request)
    if blocked(ip):
        response = PlainTextResponse("Blocked by MIRSA", status_code=403)
    else:
        response = await call_next(request)
    ts = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    target = request.url.path + (("?" + request.url.query) if request.url.query else "")
    write(ACCESS, f'{ip} - - [{ts}] "{request.method} {target} HTTP/1.1" {response.status_code} 0 "-" "{request.headers.get("user-agent", "-")}"')
    return response


PAGE = "<!doctype html><meta charset=utf-8><title>Acme Lab</title><body style='font-family:sans-serif;max-width:640px;margin:40px auto'><h1>Acme Lab</h1><p><small>Fake company site for the MIRSA drill. No real data.</small></p>{}"


@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE.format("<ul><li><a href=/search>Search documents</a><li><a href=/login>Staff login</a></ul>")


@app.get("/search", response_class=HTMLResponse)
def search(q: str = ""):
    hits = [d for d in DOCS if q.lower() in d.lower()] if q else DOCS
    return PAGE.format("<form><input name=q> <button>Search</button></form><ul>" + "".join("<li>" + d for d in hits) + "</ul>")


@app.get("/login", response_class=HTMLResponse)
def login_form():
    return PAGE.format("<form method=post><input name=username placeholder=user> <input name=password type=password> <button>Sign in</button></form>")


SESSIONS: dict = {}
FAILS: dict = {}


@app.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form("")):
    ip = client_ip(request)
    user = USERS.get(username)
    if not user or user["pw"] != _h(password):
        write(AUTH, f"LOGIN_FAIL user={username[:30] or '-'} ip={ip}")
        return JSONResponse({"ok": False}, status_code=401)
    token = hashlib.sha256(f"{username}{time.time()}".encode()).hexdigest()[:24]
    SESSIONS[token] = username
    write(AUTH, f"LOGIN_OK user={username} ip={ip}")
    return {"ok": True, "token": token, "role": user["role"]}


def who(request: Request):
    return SESSIONS.get(request.headers.get("x-session", ""))


@app.get("/admin")
def admin(request: Request):
    u = who(request)
    if not u or USERS[u]["role"] != "admin":
        return PlainTextResponse("Forbidden", status_code=403)
    return {"users": {k: v["role"] for k, v in USERS.items()}}


@app.post("/admin/role")
def set_role(request: Request, username: str = Form(""), role: str = Form("")):
    ip = client_ip(request)
    u = who(request)
    if not u or username not in USERS or role not in ("staff", "admin"):
        return PlainTextResponse("Forbidden", status_code=403)
    # lab weakness on purpose: any logged-in user can change a role (the drill's "stolen account" step)
    USERS[username]["role"] = role
    write(AUTH, f"ROLE_CHANGE user={username} to={role} by={u} ip={ip}")
    return {"ok": True}


@app.post("/upload")
async def upload(request: Request):
    body = await request.body()
    return {"received_bytes": len(body), "stored": False}


@app.get("/health")
def health():
    return {"ok": True}

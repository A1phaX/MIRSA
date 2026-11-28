"""Passwords, login tokens, roles and agent keys.

* Passwords are hashed with scrypt (built into Python). We never store the password itself.
* Login returns a signed token (JWT). The browser sends it as:  Authorization: Bearer <token>
* Roles are enforced HERE, on the server, so editing the frontend cannot bypass them.
* Monitoring agents use a separate API key (header X-API-Key). Only a hash of the key is stored.
"""
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import config
from .db import Conn, now
from .deps import get_db

# Staff roles are ranked. "client" is deliberately NOT here: a client user ranks 0, so every
# staff endpoint refuses them, and they only reach the /client/* endpoints.
ROLE_ORDER = {"viewer": 1, "analyst": 2, "admin": 3, "owner": 4}
_bearer = HTTPBearer(auto_error=False)


# ---------- passwords ----------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$" + salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(digest.hex(), digest_hex)   # constant-time comparison
    except (ValueError, TypeError):
        return False


# ---------- tokens ----------
def create_token(user: dict) -> str:
    expires = datetime.now(timezone.utc) + timedelta(hours=config.TOKEN_HOURS)
    return jwt.encode({"sub": user["username"], "role": user["role"], "exp": expires}, config.SECRET_KEY, algorithm="HS256")


def decode_token(token: str) -> dict:
    return jwt.decode(token, config.SECRET_KEY, algorithms=["HS256"])


# ---------- who is calling? ----------
def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    conn: Conn = Depends(get_db),
) -> dict:
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in required.", headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = decode_token(credentials.credentials)
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired or invalid. Sign in again.", headers={"WWW-Authenticate": "Bearer"})
    # Look the user up every time, so a disabled account or changed role takes effect at once.
    row = conn.execute("SELECT id, username, role, active, company_id, display_name FROM users WHERE username = ?", (payload["sub"],)).fetchone()
    if row is None or not row["active"]:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Account not found or disabled.")
    user = dict(row)
    if user["role"] == "client":
        company = conn.execute("SELECT status FROM companies WHERE id = ?", (user["company_id"],)).fetchone()
        if company is None or company["status"] == "Suspended":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "This company's access is suspended. Contact MIRSA.")
    return user


def require(role: str):
    """Dependency factory: require("analyst") allows analysts and admins."""
    def checker(user: dict = Depends(current_user)) -> dict:
        if ROLE_ORDER.get(user["role"], 0) < ROLE_ORDER[role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role (" + user["role"] + ") cannot do this. Needs " + role + ".")
        return user
    return checker


def require_client(user: dict = Depends(current_user)) -> dict:
    """Only a client-company user. Everything they read is filtered by user["company_id"]."""
    if user["role"] != "client":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This page is for client accounts.")
    return user


# ---------- agent keys ----------
def new_agent_key() -> tuple[str, str]:
    """Returns (key shown once to the admin, hash stored in the database)."""
    key = "mirsa_" + secrets.token_urlsafe(32)
    return key, hash_key(key)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def agent_from_key(x_api_key: str | None = Header(default=None), conn: Conn = Depends(get_db)) -> dict:
    if not x_api_key:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing X-API-Key header.")
    row = conn.execute("SELECT id, name, company_id FROM agents WHERE key_hash = ? AND active = 1", (hash_key(x_api_key),)).fetchone()
    if row is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown or revoked agent key.")
    if row["company_id"]:
        company = conn.execute("SELECT status FROM companies WHERE id = ?", (row["company_id"],)).fetchone()
        if company is None or company["status"] == "Suspended":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "This company's access is suspended.")
    conn.execute("UPDATE agents SET last_seen = ? WHERE id = ?", (now(), row["id"]))
    return dict(row)


# ---------- login throttling (in memory) ----------
_failures: dict[str, list[float]] = {}
MAX_FAILURES, WINDOW_SECONDS = 5, 300


def check_login_allowed(key: str):
    recent = [t for t in _failures.get(key, []) if time.time() - t < WINDOW_SECONDS]
    _failures[key] = recent
    if len(recent) >= MAX_FAILURES:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many failed sign-ins. Wait a few minutes and try again.")


def record_login_failure(key: str):
    _failures.setdefault(key, []).append(time.time())


def clear_login_failures(key: str):
    _failures.pop(key, None)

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
from fastapi import Depends, Header, HTTPException, Request, status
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
    # "tv" is the user's token version. Signing out everywhere (or changing the password) raises it, which ends every older token.
    return jwt.encode({"sub": user["username"], "role": user["role"], "tv": user.get("token_version", 0), "exp": expires},
                      config.SECRET_KEY, algorithm="HS256")


def decode_token(token: str) -> dict:
    return jwt.decode(token, config.SECRET_KEY, algorithms=["HS256"])


# ---------- who is calling? ----------
def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    conn: Conn = Depends(get_db, scope="function"),
) -> dict:
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in required.", headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = decode_token(credentials.credentials)
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired or invalid. Sign in again.", headers={"WWW-Authenticate": "Bearer"})
    # Look the user up every time, so a disabled account or changed role takes effect at once.
    row = conn.execute("SELECT id, username, role, active, company_id, display_name, token_version, totp_enabled FROM users WHERE username = ?", (payload["sub"],)).fetchone()
    if row is None or not row["active"]:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Account not found or disabled.")
    if payload.get("tv", 0) != row["token_version"]:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "This session was ended. Sign in again.", headers={"WWW-Authenticate": "Bearer"})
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


# ---------- password policy ----------
COMMON_PASSWORDS = {"password", "password1", "password123", "1234567890", "qwertyuiop", "letmein123", "welcome123", "admin12345", "iloveyou123", "changeme123"}


def check_password_policy(password: str, username: str = ""):
    """New passwords only (existing ones keep working). Raises a clear 422 error."""
    problems = []
    if len(password) < 10:
        problems.append("at least 10 characters")
    if password.isdigit():
        problems.append("more than just digits")
    if password.lower() in COMMON_PASSWORDS or len(set(password)) < 4:
        problems.append("something less common")
    if username and len(username) >= 6 and username.lower() in password.lower():
        problems.append("no part of your username")
    if problems:
        raise HTTPException(422, "Password needs: " + ", ".join(problems) + ".")


# ---------- who is calling (behind a proxy) + simple rate limits ----------
def client_ip(request) -> str:
    if config.TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()[:45]
    return request.client.host if request.client else "?"


_hits: dict[str, list[float]] = {}


def rate_limit(bucket: str, limit: int, window: int = 60):
    """Dependency factory: at most `limit` calls per `window` seconds per caller (address, or agent key when given)."""
    def checker(request: Request):
        who = request.headers.get("x-api-key") or client_ip(request)
        key = bucket + "|" + hashlib.sha256(who.encode()).hexdigest()[:16]
        cutoff = time.time() - window
        recent = [t for t in _hits.get(key, []) if t > cutoff]
        if len(recent) >= limit:
            _hits[key] = recent
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests. Slow down and try again shortly.", headers={"Retry-After": str(window)})
        recent.append(time.time())
        _hits[key] = recent
        if len(_hits) > 5000:   # keep memory bounded
            for k in list(_hits)[:1000]:
                _hits.pop(k, None)
    return checker


# ---------- agent keys ----------
def new_agent_key() -> tuple[str, str]:
    """Returns (key shown once to the admin, hash stored in the database)."""
    key = "mirsa_" + secrets.token_urlsafe(32)
    return key, hash_key(key)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def agent_from_key(x_api_key: str | None = Header(default=None), conn: Conn = Depends(get_db, scope="function")) -> dict:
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

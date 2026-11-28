"""Sign in, who am I, and user management."""
from fastapi import APIRouter, Depends, HTTPException, Request

from .. import security
from ..db import Conn, now, rows
from ..deps import get_db
from ..models import LoginIn, PasswordChange, UserCreate
from ..services import audit

router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.post("/auth/login")
def login(body: LoginIn, request: Request, conn: Conn = Depends(get_db)):
    key = body.username.lower() + "|" + (request.client.host if request.client else "?")
    security.check_login_allowed(key)
    user = conn.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()
    # Same error for "no such user" and "wrong password", so attackers cannot find valid usernames
    if user is None or not user["active"] or not security.verify_password(body.password, user["password_hash"]):
        security.record_login_failure(key)
        audit(conn, body.username[:64], "login.failed", "")
        conn.commit()   # keep the failure record even though we raise below
        raise HTTPException(401, "Incorrect username or password.")
    security.clear_login_failures(key)
    if user["role"] == "client":
        company = conn.execute("SELECT status FROM companies WHERE id = ?", (user["company_id"],)).fetchone()
        if company is None or company["status"] == "Suspended":
            audit(conn, user["username"], "login.refused", "company suspended")
            conn.commit()
            raise HTTPException(403, "This company's access is suspended. Contact MIRSA.")
    conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now(), user["id"]))
    audit(conn, user["username"], "login.ok", "")
    return {"access_token": security.create_token(dict(user)), "token_type": "bearer", "user": public_user(conn, dict(user))}


def public_user(conn: Conn, user: dict) -> dict:
    """What the browser is told about the signed-in person."""
    out = {"username": user["username"], "role": user["role"], "display_name": user.get("display_name", ""), "company_id": user.get("company_id", 0), "company": None}
    if out["company_id"]:
        row = conn.execute("SELECT name FROM companies WHERE id = ?", (out["company_id"],)).fetchone()
        out["company"] = row["name"] if row else None
    return out


@router.get("/auth/me")
def me(user: dict = Depends(security.current_user), conn: Conn = Depends(get_db)):
    return public_user(conn, user)


@router.post("/auth/password")
def change_password(body: PasswordChange, user: dict = Depends(security.current_user), conn: Conn = Depends(get_db)):
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
    if not security.verify_password(body.current_password, row["password_hash"]):
        raise HTTPException(400, "Current password is incorrect.")
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (security.hash_password(body.new_password), user["id"]))
    audit(conn, user["username"], "password.change", "")
    return {"ok": True}


@router.get("/users")
def list_users(user: dict = Depends(security.require("admin")), conn: Conn = Depends(get_db)):
    return rows(conn.execute("SELECT id, username, role, active, created, company_id, display_name, last_login FROM users ORDER BY id"))


@router.post("/users", status_code=201)
def create_user(body: UserCreate, user: dict = Depends(security.require("admin")), conn: Conn = Depends(get_db)):
    if conn.execute("SELECT 1 FROM users WHERE username = ?", (body.username,)).fetchone():
        raise HTTPException(409, "That username is taken.")
    conn.execute("INSERT INTO users (username, password_hash, role, created) VALUES (?,?,?,?)",
                 (body.username, security.hash_password(body.password), body.role, now()))
    audit(conn, user["username"], "user.create", body.username + " (" + body.role + ")")
    return {"username": body.username, "role": body.role}


@router.delete("/users/{username}")
def disable_user(username: str, user: dict = Depends(security.require("admin")), conn: Conn = Depends(get_db)):
    if username == user["username"]:
        raise HTTPException(400, "You cannot disable your own account.")
    cursor = conn.execute("UPDATE users SET active = 0 WHERE username = ?", (username,))
    if cursor.rowcount == 0:
        raise HTTPException(404, "User not found.")
    audit(conn, user["username"], "user.disable", username)
    return {"ok": True}

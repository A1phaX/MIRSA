"""Settings, read from environment variables so nothing secret is written in code.

Set these before starting the server (see README.md):
  MIRSA_SECRET        long random string used to sign login tokens (REQUIRED in production)
  MIRSA_DB            path of the SQLite database file (default: mirsa.db next to the backend folder)
  MIRSA_CORS_ORIGINS  comma separated list of allowed browser origins
  MIRSA_ADMIN_PASSWORD  password for the first admin account (created on first start only)
"""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = os.environ.get("MIRSA_DB", str(BASE_DIR / "mirsa.db"))

# If no secret is set we generate a temporary one. Logins then stop working
# whenever the server restarts, which is safe, but annoying: set MIRSA_SECRET.
_secret = os.environ.get("MIRSA_SECRET")
SECRET_KEY = _secret or secrets.token_urlsafe(48)
SECRET_IS_TEMPORARY = _secret is None

TOKEN_HOURS = int(os.environ.get("MIRSA_TOKEN_HOURS", "168"))

CORS_ORIGINS = [o.strip() for o in os.environ.get(
    "MIRSA_CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5500,http://127.0.0.1:5500"
).split(",") if o.strip()]

ADMIN_USERNAME = os.environ.get("MIRSA_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("MIRSA_ADMIN_PASSWORD")   # if unset, a random one is printed on first start

# A Critical event always raises an alert. Turn this off to rely on rules only.
ALERT_ON_CRITICAL = os.environ.get("MIRSA_ALERT_ON_CRITICAL", "1") == "1"

FRONTEND_DIR = BASE_DIR.parent / "frontend"

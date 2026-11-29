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

# ---- v1.12 settings ----
CONTACT_EMAIL = os.environ.get("MIRSA_CONTACT_EMAIL", "")            # shown on the website; leave empty to use the built-in contact form
TRUST_PROXY = os.environ.get("MIRSA_TRUST_PROXY", "0") == "1"       # behind Render/nginx: read the real client address from X-Forwarded-For
BACKUP_DIR = os.environ.get("MIRSA_BACKUP_DIR", str(Path(DB_PATH).parent / "backups"))
BACKUP_EVERY_HOURS = float(os.environ.get("MIRSA_BACKUP_HOURS", "12"))
BACKUP_KEEP = int(os.environ.get("MIRSA_BACKUP_KEEP", "7"))
WEEKLY_REPORTS = os.environ.get("MIRSA_WEEKLY_REPORTS", "1") == "1"
PERSISTENT_DB = os.environ.get("MIRSA_PERSISTENT", "") == "1" or (os.path.ismount(os.path.dirname(os.path.abspath(DB_PATH))) if os.path.exists(os.path.dirname(os.path.abspath(DB_PATH))) else False)

# Outgoing mail (optional). Without it, email channels report "not configured" instead of failing silently.
SMTP_HOST = os.environ.get("MIRSA_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("MIRSA_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("MIRSA_SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("MIRSA_SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("MIRSA_SMTP_FROM", "") or SMTP_USER

ALLOW_PRIVATE_WEBHOOKS = os.environ.get("MIRSA_ALLOW_PRIVATE_WEBHOOKS", "0") == "1"   # tests only
COMMIT = os.environ.get("RENDER_GIT_COMMIT", os.environ.get("MIRSA_COMMIT", ""))[:8]
STARTED = None

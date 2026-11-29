"""Shared FastAPI dependencies."""
from .db import connect
from . import notify
from .hub import hub


def get_db():
    """One database connection per request. Commits when the request succeeds,
    rolls back if it fails, then sends any queued live-feed messages."""
    conn = connect()
    try:
        yield conn
        conn.commit()
        for message in conn.pending:
            hub.publish(message)
        notify.after_commit(conn.pending)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

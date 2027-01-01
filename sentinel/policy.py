"""Put the security policy into practice: data retention, approval and weekly reviews."""
import re, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .core import connect

FILE = Path(__file__).resolve().parent.parent / "SECURITY_POLICY.md"
RETENTION_DAYS = 90
REVIEW_DAYS = 7

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS policy_approvals(ts REAL, version TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS reviews(ts REAL, incidents INT, note TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS retention(id INTEGER PRIMARY KEY CHECK(id=1), ran REAL, deleted INT)")

def text():
    try:
        return FILE.read_text(encoding="utf-8")
    except OSError:
        return ""

def version(body):
    found = re.search(r"^Version:\s*(\S+)", body, re.M)
    return found.group(1) if found else None

def purge(db=None):
    """Delete events and failed logons older than the policy allows."""
    limit = (datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)).isoformat()
    with connect(db) as c:
        setup(c)
        deleted = c.execute("DELETE FROM events WHERE ts<?", (limit,)).rowcount
        for table, column in (("logons", "ts"), ("signs", "ts"), ("outgoing", "last"), ("devices", "last")):
            if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                deleted += c.execute(f"DELETE FROM {table} WHERE {column}<?", (limit,)).rowcount
        c.execute("INSERT OR REPLACE INTO retention VALUES (1,?,?)", (time.time(), deleted))
    return deleted

def approve(db=None):
    current = version(text())
    if not current:
        raise ValueError("SECURITY_POLICY.md is missing or has no version")
    with connect(db) as c:
        setup(c)
        c.execute("INSERT INTO policy_approvals VALUES (?,?)", (time.time(), current))

def review(incidents, note="", db=None):
    with connect(db) as c:
        setup(c)
        c.execute("INSERT INTO reviews VALUES (?,?,?)", (time.time(), incidents, note.strip()))

def status(db=None):
    body = text()
    current = version(body)
    with connect(db) as c:
        setup(c)
        approved = c.execute("SELECT MAX(ts) t FROM policy_approvals WHERE version=?", (current,)).fetchone()["t"]
        reviews = [dict(r) for r in c.execute("SELECT * FROM reviews ORDER BY ts DESC LIMIT 10")]
        purged = c.execute("SELECT ran, deleted FROM retention").fetchone()
    due = reviews[0]["ts"] + REVIEW_DAYS * 86400 if reviews else None
    return {"text": body, "version": current, "approved": approved, "reviews": reviews, "due": due,
            "review_ok": bool(due and due > time.time()), "retention_days": RETENTION_DAYS,
            "purged": dict(purged) if purged else None}

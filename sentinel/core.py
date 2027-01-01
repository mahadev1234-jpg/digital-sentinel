"""Storage and Windows Firewall log collection."""
import hashlib, json, os, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

CONFIG = Path(__file__).resolve().parent.parent / "config.json"

def database(config=CONFIG):
    """The installer writes config.json. Without it, the database is in the current folder."""
    if os.getenv("SENTINEL_DB"):
        return os.environ["SENTINEL_DB"]
    return json.loads(config.read_text(encoding="utf-8"))["db"] if config.exists() else "sentinel.db"

DB = database()
COLS = "ts action protocol src_ip dst_ip src_port dst_port tcpflags path raw".split()

@contextmanager
def connect(db=None):
    c = sqlite3.connect(db or DB, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(f"""
        CREATE TABLE IF NOT EXISTS events(file_id TEXT, pos INTEGER, {', '.join(COLS)},
          UNIQUE(file_id, pos));
        CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
        CREATE INDEX IF NOT EXISTS ix_events_src ON events(src_ip, ts);
        CREATE TABLE IF NOT EXISTS checkpoints(file_id TEXT PRIMARY KEY, pos INTEGER, bad INTEGER);
        """)
        with c:
            yield c
    finally:
        c.close()

def parse(line, fields):
    values = line.split()
    if not fields or len(values) != len(fields):
        return None
    r = dict(zip(fields, values))
    try:
        local = datetime.strptime(f"{r['date']} {r['time']}", "%Y-%m-%d %H:%M:%S")
        num = lambda v: None if v == "-" else int(v)
        return (local.astimezone(timezone.utc).isoformat(), r["action"], r["protocol"],
                r["src-ip"], r["dst-ip"], num(r["src-port"]), num(r["dst-port"]),
                r.get("tcpflags", "-"), r.get("path", "-"), line)
    except (KeyError, ValueError):
        return None

def collect(log_path, db=None):
    """Read new complete lines. A file is identified by its first data line,
    so a log renamed to .old keeps its checkpoint."""
    if not os.path.exists(log_path):
        return 0
    with open(log_path, "rb") as f, connect(db) as c:
        fields, file_id = [], None
        while True:
            start, raw = f.tell(), f.readline()
            if not raw.endswith(b"\n"):
                return 0
            if raw.startswith(b"#Fields:"):
                fields = raw.decode("utf-8", "replace").split()[1:]
            elif raw.strip() and not raw.startswith(b"#"):
                file_id = hashlib.sha256(raw).hexdigest()
                break
        row = c.execute("SELECT pos, bad FROM checkpoints WHERE file_id=?", (file_id,)).fetchone()
        pos, bad = (row["pos"], row["bad"]) if row else (start, 0)
        f.seek(pos)
        added = 0
        while (raw := f.readline()).endswith(b"\n"):
            line = raw.decode("utf-8", "replace").strip()
            if line and not line.startswith("#"):
                event = parse(line, fields)
                if event:
                    added += c.execute(f"INSERT OR IGNORE INTO events VALUES ({','.join('?'*12)})",
                                       (file_id, pos, *event)).rowcount
                else:
                    bad += 1
            pos = f.tell()
        c.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?,?)", (file_id, pos, bad))
        return added

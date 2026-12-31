"""Back up the database, prove the copy can be restored, and restore it when needed.

    python -m sentinel.backup              make a backup
    python -m sentinel.backup test         test the newest backup without touching live data
    python -m sentinel.backup restore FILE replace live data with a backup
"""
import hashlib, os, sqlite3, sys, tempfile, time
from datetime import datetime
from pathlib import Path
from . import core

KEEP_DAYS, KEEP_AT_LEAST = 30, 3
NEEDED = {"events", "checkpoints", "users"}

def folder():
    """Outside the project folder, so deleting the project does not delete the backups."""
    return Path(os.getenv("SENTINEL_BACKUPS") or Path.home() / "DigitalSentinelBackups")

def files():
    return sorted(folder().glob("sentinel-*.db"), key=lambda p: p.name)

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS backup_log(ts REAL, action TEXT, name TEXT, ok INT, detail TEXT)")

def log(action, name, ok, detail, db=None):
    with core.connect(db) as c:
        setup(c)
        c.execute("INSERT INTO backup_log VALUES (?,?,?,?,?)", (time.time(), action, name, int(ok), detail))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def copy(source, target):
    """SQLite's own backup method gives a consistent copy, even while the collector is writing."""
    a, b = sqlite3.connect(source, timeout=10), sqlite3.connect(target, timeout=10)
    try:
        a.backup(b)
    finally:
        a.close()
        b.close()

def check(path):
    """Return a summary of a database, or raise ValueError if it cannot be trusted."""
    c = sqlite3.connect(path)
    try:
        if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("The file is damaged")
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not NEEDED <= tables:
            raise ValueError("This is not a complete Digital Sentinel database")
        return f"{c.execute('SELECT COUNT(*) FROM events').fetchone()[0]} events, {len(tables)} tables"
    except sqlite3.DatabaseError as e:
        raise ValueError("The file is damaged or is not a database") from e
    finally:
        c.close()

def create(db=None):
    folder().mkdir(parents=True, exist_ok=True)
    path = folder() / f"sentinel-{datetime.now():%Y%m%d-%H%M%S-%f}.db"
    try:
        copy(db or core.DB, path)
        c = sqlite3.connect(path)
        try:
            c.execute("PRAGMA journal_mode=DELETE")  # keep the backup in one file
            if c.execute("SELECT 1 FROM sqlite_master WHERE name='sessions'").fetchone():
                c.execute("DELETE FROM sessions")    # no usable sign-ins inside a backup
            c.commit()
        finally:
            c.close()
        detail = check(path)
        path.with_suffix(".sha256").write_text(digest(path), encoding="ascii")
    except (OSError, sqlite3.Error, ValueError) as e:
        path.unlink(missing_ok=True)
        log("backup", path.name, False, str(e)[:200], db)
        raise ValueError(f"Backup failed: {e}") from e
    limit = time.time() - KEEP_DAYS * 86400
    for old in files()[:-KEEP_AT_LEAST]:
        if old.stat().st_mtime < limit:
            old.unlink()
            old.with_suffix(".sha256").unlink(missing_ok=True)
    log("backup", path.name, True, detail, db)
    return path

def verify(path):
    """Compare the fingerprint, then check the contents."""
    saved = path.with_suffix(".sha256")
    if not saved.exists():
        raise ValueError("The .sha256 file for this backup is missing")
    if saved.read_text(encoding="ascii").strip() != digest(path):
        raise ValueError("The backup has changed since it was made")
    return check(path)

def test(db=None):
    """Restore the newest backup into a temporary database. Live data is not touched."""
    if not files():
        raise ValueError("There is no backup to test yet")
    path = files()[-1]
    try:
        expected = verify(path)
        with tempfile.TemporaryDirectory() as tmp:
            trial = Path(tmp) / "trial.db"
            copy(path, trial)
            if check(trial) != expected:
                raise ValueError("The restored copy does not match the backup")
    except (OSError, sqlite3.Error, ValueError) as e:
        log("restore test", path.name, False, str(e)[:200], db)
        raise ValueError(f"Restore test failed: {e}") from e
    log("restore test", path.name, True, expected, db)
    return path.name, expected

def restore(path, db=None):
    """Replace live data. The current database is backed up first when it is readable."""
    path, live = Path(path), Path(db or core.DB)
    detail = verify(path)
    if live.exists():
        try:
            check(live)
            print(f"Current data saved first as {create(live).name}")
        except ValueError as e:
            stamp = f"{datetime.now():%Y%m%d-%H%M%S}"
            for suffix in ("", "-wal", "-shm"):
                part = Path(str(live) + suffix)
                if part.exists():
                    part.rename(f"{live}.damaged-{stamp}{suffix}")
            print(f"Current database was not usable ({e}). It was set aside, not deleted.")
    copy(path, live)
    log("restore", path.name, True, detail, live)
    return detail

def status(db=None):
    with core.connect(db) as c:
        setup(c)
        last = lambda a: c.execute("SELECT MAX(ts) t FROM backup_log WHERE action=? AND ok=1", (a,)).fetchone()["t"]
        return {"folder": str(folder()), "count": len(files()), "backup": last("backup"), "test": last("restore test"),
                "log": [dict(r) for r in c.execute("SELECT * FROM backup_log ORDER BY ts DESC LIMIT 6")]}

if __name__ == "__main__":
    command = sys.argv[1:] or ["create"]
    try:
        if command == ["create"]:
            print(f"Backup saved: {create()}")
        elif command == ["test"]:
            print("Restore test passed: %s (%s)" % test())
        elif command[0] == "restore" and len(command) == 2:
            if input("Stop the server and collector first. Type RESTORE to replace live data: ") != "RESTORE":
                sys.exit("Nothing was changed.")
            print(f"Restored: {restore(command[1])}")
        else:
            sys.exit(__doc__)
    except (ValueError, OSError) as e:
        sys.exit(str(e))

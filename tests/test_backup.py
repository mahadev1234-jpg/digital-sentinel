import pytest
from sentinel import auth, backup, core

@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_BACKUPS", str(tmp_path / "backups"))
    path = str(tmp_path / "live.db")
    auth.create_user("admin", "correct-horse-battery", path)
    add(path, 1)
    return path

def add(db, pos):
    with core.connect(db) as c:
        c.execute("INSERT INTO events(file_id, pos, ts) VALUES ('f', ?, '2026-12-31T00:00:00+00:00')", (pos,))

def positions(db):
    with core.connect(db) as c:
        return [r["pos"] for r in c.execute("SELECT pos FROM events ORDER BY pos")]

def test_backup_test_and_restore(db):
    token = auth.login("admin", "correct-horse-battery", db)
    path = backup.create(db)
    assert backup.test(db)[0] == path.name
    add(db, 2)
    backup.restore(path, db)
    assert positions(db) == [1]
    assert not auth.valid(token, db)                       # sessions are not kept in backups
    assert auth.login("admin", "correct-horse-battery", db)
    newest = backup.files()[-1]                            # the replaced data was saved first
    assert positions(str(newest)) == [1, 2]

def test_changed_backup_is_refused(db):
    path = backup.create(db)
    with open(path, "ab") as f:
        f.write(b"x")
    with pytest.raises(ValueError):
        backup.test(db)
    with pytest.raises(ValueError):
        backup.restore(path, db)
    assert positions(db) == [1] and backup.status(db)["test"] is None

def test_restore_over_a_damaged_database(db, tmp_path):
    path = backup.create(db)
    for p in tmp_path.glob("live.db*"):
        p.unlink()
    (tmp_path / "live.db").write_bytes(b"not a database" * 100)
    backup.restore(path, db)
    assert positions(db) == [1] and list(tmp_path.glob("live.db.damaged-*"))

import pytest
from fastapi.testclient import TestClient
from sentinel import auth, core

PW = "correct-horse-battery"

def test_login_logout_and_protection(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB", str(tmp_path / "a.db"))
    auth.create_user("admin", PW)
    from sentinel.api import app
    client = TestClient(app, base_url="http://localhost")
    h = {"X-Sentinel": "1"}
    assert client.get("/api/overview", headers=h).status_code == 401
    assert client.post("/api/login", json={"username": "admin", "password": "wrong"}, headers=h).status_code == 401
    r = client.post("/api/login", json={"username": "admin", "password": PW}, headers=h)
    assert r.status_code == 200 and "HttpOnly" in r.headers["set-cookie"]
    assert client.get("/api/overview", headers=h).status_code == 200
    assert client.get("/api/overview").status_code == 401   # header required
    assert client.post("/api/logout", headers=h).status_code == 200
    assert client.get("/api/overview", headers=h).status_code == 401

def test_lockout_hashing_and_short_password(tmp_path):
    db = str(tmp_path / "l.db")
    with pytest.raises(ValueError):
        auth.create_user("admin", "short", db)
    auth.create_user("admin", PW, db)
    with core.connect(db) as c:
        assert c.execute("SELECT hash FROM users").fetchone()["hash"].startswith("$argon2id$")
    for _ in range(auth.MAX_FAILS):
        assert auth.login("admin", "wrong", db) is None
    assert auth.login("admin", PW, db) is None

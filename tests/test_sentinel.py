import os
from fastapi.testclient import TestClient
from sentinel import core
from sentinel.detect import alerts

H = "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags path\n"
def line(port, flags="S"):
    return f"2026-12-27 10:00:00 DROP TCP 192.0.2.10 192.168.1.5 50000 {port} 52 {flags} RECEIVE\n"
def rows(db):
    with core.connect(db) as c:
        return [dict(r) for r in c.execute("SELECT * FROM events")]

def test_identical_partial_bad_and_rotation(tmp_path):
    log, db = tmp_path / "f.log", str(tmp_path / "t.db")
    log.write_bytes((H + line(80) * 2 + "junk\n" + line(81)[:20]).encode())
    assert core.collect(log, db) == 2          # identical lines both kept
    assert core.collect(log, db) == 0          # no duplicates on restart
    with open(log, "ab") as f:
        f.write(line(81)[20:].encode())        # partial line completed
    old = tmp_path / "f.log.old"
    os.rename(log, old)
    assert core.collect(old, db) == 1 and len(rows(db)) == 3

def test_scan_alerts_but_replies_do_not(tmp_path):
    for flags, expected in (("S", 1), ("AF", 0)):
        log, db = tmp_path / flags, str(tmp_path / f"{flags}.db")
        log.write_bytes((H + "".join(line(p, flags) for p in range(1000, 1025))).encode())
        core.collect(log, db)
        assert len(alerts(rows(db))) == expected

def test_api_needs_token(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB", str(tmp_path / "a.db"))
    monkeypatch.setenv("SENTINEL_TOKEN", "x" * 20)
    from sentinel.api import app
    client = TestClient(app, base_url="http://localhost")
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/overview", headers={"X-Token": "x" * 20}).status_code == 200

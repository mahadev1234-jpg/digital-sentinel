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


def test_scan_where_only_listening_ports_are_logged(tmp_path):
    log, db = tmp_path / "s.log", str(tmp_path / "s.db")
    log.write_bytes((H + "".join(line(p) for p in (139, 445, 135, 443))).encode())
    core.collect(log, db)
    [alert] = alerts(rows(db))
    assert alert["score"] == 35 and alert["severity"] == "Medium"

def test_alert_counts_every_port_in_the_scan(tmp_path):
    log, db = tmp_path / "p.log", str(tmp_path / "p.db")
    log.write_bytes((H + "".join(line(p) for p in (135, 139, 443, 445, 902, 912))).encode())
    core.collect(log, db)
    [alert] = alerts(rows(db))
    assert alert["score"] == 35 and alert["why"][0] == "+25 6 ports in 60 s"

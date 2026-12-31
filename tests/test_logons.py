from datetime import datetime, timedelta, timezone
import pytest
from sentinel import logons, report

NOW = datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)

def raw(n, ip="-", sub="0xC000006A", user="mahadev"):
    return {"record": n, "ts": (NOW - timedelta(seconds=n)).isoformat(), "user": user, "ip": ip,
            "type": "3", "status": "0xc000006d", "sub": sub}

def stored(tmp_path, events):
    db = str(tmp_path / "l.db")
    logons.collect(db, lambda s: events)
    return db, logons.recent("2000", db=db)

def test_repeats_are_not_stored_twice_and_unknown_names_are_dropped(tmp_path):
    events = [raw(1), raw(2, sub="0xC0000064", user="MySecretPassword")]
    db, rows = stored(tmp_path, events)
    assert logons.collect(db, lambda s: events) == 0
    assert {r["account"] for r in rows} == {"mahadev", "(not stored)"}

def test_threshold_and_scan_correlation(tmp_path):
    assert logons.alerts(stored(tmp_path, [raw(n) for n in range(4)])[1]) == []
    _, rows = stored(tmp_path, [raw(n, "::ffff:192.0.2.10") for n in range(10, 15)])
    rows = [r for r in rows if r["src_ip"] == "192.0.2.10"]
    [plain] = logons.alerts(rows)
    assert (plain["score"], plain["confidence"]) == (45, "Medium")
    scan = {"src_ip": "192.0.2.10", "time": NOW.replace(tzinfo=timezone.utc).isoformat()}
    [both] = logons.alerts(rows, [scan])
    assert (both["score"], both["severity"], both["confidence"]) == (65, "High", "High")
    assert "T1110" in report.build_logons(both, rows, {"gateways": [], "dns": []})

def test_failure_is_reported_and_retried(tmp_path):
    db = str(tmp_path / "f.db")
    def denied(seconds):
        raise RuntimeError("Access denied")
    with pytest.raises(RuntimeError):
        logons.collect(db, denied)
    assert logons.state(db) == {"checked": 0, "error": "Access denied"}
    asked = []
    logons.collect(db, lambda s: asked.append(s) or [])
    assert asked == [logons.FIRST_RUN] and logons.state(db)["error"] == ""

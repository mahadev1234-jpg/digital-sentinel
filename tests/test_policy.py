from datetime import datetime, timedelta, timezone
from sentinel import compliance, core, policy

def add(db, pos, days):
    ts = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with core.connect(db) as c:
        c.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                  ("f", pos, ts, "DROP", "TCP", "192.0.2.10", "10.0.0.5", 1, 445, "S", "RECEIVE", "raw"))

def test_only_old_events_are_deleted(tmp_path):
    db = str(tmp_path / "p.db")
    add(db, 1, 91); add(db, 2, 89)
    assert policy.purge(db) == 1 and policy.purge(db) == 0
    with core.connect(db) as c:
        assert [r["pos"] for r in c.execute("SELECT pos FROM events")] == [2]

def test_policy_text_matches_the_code():
    assert f"deleted after {policy.RETENTION_DAYS} days" in policy.text()
    assert f"every {policy.REVIEW_DAYS} days" in policy.text()

def test_policy_counts_only_when_approved_and_reviewed(tmp_path):
    db = str(tmp_path / "g.db")
    row = lambda: next(r for r in compliance.assess([], [], db)["rows"] if r["id"] == "GV.PO-01")
    assert "not approved" in row()["evidence"]
    policy.approve(db)
    assert row()["status"] == "No evidence" and "weekly review" in row()["evidence"]
    policy.review(2, "Both were my own tests", db)
    assert row()["status"] == "Partial"
    with core.connect(db) as c:
        c.execute("UPDATE reviews SET ts=ts-8*86400")
    assert row()["status"] == "No evidence"

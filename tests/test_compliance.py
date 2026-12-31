from datetime import datetime, timedelta, timezone
from sentinel import compliance, core

def status(result):
    return {r["id"]: r["status"] for r in result["rows"]}

def add_event(db, hours_ago):
    ts = (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()
    with core.connect(db) as c:
        c.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                  ("f", hours_ago, ts, "DROP", "TCP", "192.0.2.10", "10.0.0.5", 1, 445, "S", "RECEIVE", "raw"))

def test_empty_database_claims_nothing(tmp_path):
    result = compliance.assess([], [], str(tmp_path / "c.db"))
    assert set(status(result).values()) == {"No evidence", "Gap"}

def test_only_recent_evidence_counts(tmp_path):
    db = str(tmp_path / "c.db")
    add_event(db, 48)
    assert status(compliance.assess([], [], db))["DE.CM-01"] == "No evidence"
    add_event(db, 1)
    result = compliance.assess([{}], [], db)
    assert status(result)["DE.CM-01"] == "Supported" and status(result)["RS.AN-03"] == "Partial"
    assert sum(result["summary"].values()) == len(result["rows"]) == 17
    assert "not a certification" in compliance.markdown(result)

import json
from datetime import datetime, timezone
import pytest
from sentinel import compliance, core, devices, profile, report

ROUTER, TV, PHONE = "8C-C7-C3-00-00-01", "8C-C7-C3-00-00-02", "5E-FD-F3-00-00-03"

def network(*found):
    near = [(ROUTER, "192.168.1.1")] + list(found)
    return lambda: [{"gateway": ROUTER.lower().replace("-", ":"), "name": "Home", "devices":
                     [{"ip": ip, "mac": m, "active": True} for m, ip in near] + [{"ip": "224.0.0.22", "mac": "01-00-5E-00-00-16", "active": True}]}]

def test_only_watched_networks_raise_alerts(tmp_path):
    db = str(tmp_path / "d.db")
    assert devices.collect(db, network((TV, "192.168.1.2"))) == 0
    assert [d["mac"] for d in devices.listing(db)[0]["devices"]].count(TV) == 1 and len(devices.listing(db)[0]["devices"]) == 2
    status = lambda: next(r for r in compliance.assess([], [], db)["rows"] if r["id"] == "ID.AM-01")["status"]
    assert status() == "No evidence"
    devices.watch(ROUTER, True, db)
    assert devices.alerts("2000", db) == [] and status() == "Partial"
    both = network((TV, "192.168.1.2"), (PHONE, "fe80::1"), (PHONE, "192.168.1.3"))
    assert devices.collect(db, both) == 1 and devices.collect(db, both) == 0
    [a] = devices.alerts("2000", db)
    assert (a["src_ip"], a["severity"]) == ("192.168.1.3", "Medium") and "known phone" in a["why"][0]
    assert PHONE in report.build_device(a, devices.find("192.168.1.3", db)) and status() == "No evidence"
    devices.rename(ROUTER, PHONE, "My <phone>", db)
    assert devices.alerts("2000", db) == [] and devices.find("192.168.1.3", db)[0]["name"] == "My  phone"

def test_read_errors_are_reported(tmp_path):
    def broken():
        return json.loads("nonsense")
    with pytest.raises(RuntimeError):
        devices.collect(str(tmp_path / "e.db"), broken)

def test_profile_counts_one_address(tmp_path):
    db = str(tmp_path / "p.db")
    now = datetime.now(timezone.utc).isoformat()
    with core.connect(db) as c:
        for i, (ip, action, port) in enumerate([("192.0.2.1", "DROP", 445), ("192.0.2.1", "ALLOW", 445), ("192.0.2.2", "DROP", 22)]):
            c.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", ("f", i, now, action, "TCP", ip, "10.0.0.5", 1, port, "S", "RECEIVE", "raw"))
    p = profile.build(" 192.0.2.1 ", db)
    assert (p["events"], p["dropped"], p["ports"]) == (2, 1, [{"port": 445, "protocol": "TCP", "count": 2}])
    assert profile.build("192.0.2.9", db)["first"] is None
    with pytest.raises(ValueError):
        profile.build("not an address", db)

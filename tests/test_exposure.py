from sentinel import exposure

def test_missing_clean_and_failure_stay_distinct(tmp_path):
    def down(ip):
        raise OSError
    addr = lambda: "8.8.8.8"
    assert exposure.lookup(str(tmp_path / "a.db"), down, addr)["status"] == "unknown"
    assert exposure.lookup(str(tmp_path / "b.db"), lambda ip: None, addr)["status"] == "no_record"
    data = {"ports": [53], "hostnames": [], "tags": [], "vulns": []}
    db = str(tmp_path / "c.db")
    assert exposure.lookup(db, lambda ip: data, addr)["ports"] == [53]
    assert exposure.lookup(db, down, addr)["status"] == "ok"

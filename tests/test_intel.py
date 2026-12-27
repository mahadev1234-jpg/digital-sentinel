from sentinel import intel

def test_private_is_never_sent(tmp_path):
    def get(ip, key):
        raise AssertionError("sent")
    assert intel.lookup("10.0.0.5", str(tmp_path / "i.db"), get)["status"] == "skipped"

def test_failure_is_unknown_and_success_is_cached(tmp_path, monkeypatch):
    db = str(tmp_path / "i.db")
    monkeypatch.setenv("ABUSEIPDB_KEY", "test")
    def down(ip, key):
        raise OSError
    assert intel.lookup("8.8.8.8", db, down)["status"] == "unknown"
    assert intel.lookup("8.8.8.8", db, lambda i, k: {"score": 90})["score"] == 90
    assert intel.lookup("8.8.8.8", db, down)["status"] == "ok"
    [a] = intel.enrich([{"src_ip": "8.8.8.8", "score": 60, "why": [], "severity": "High"}], db)
    assert a["score"] == 80 and a["severity"] == "Critical"

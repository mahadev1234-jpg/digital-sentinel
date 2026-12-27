import pytest
from sentinel import blocking as b

@pytest.fixture(autouse=True)
def network(monkeypatch):
    monkeypatch.setattr(b, "system_servers", lambda: {"gateways": ["10.0.0.1"], "dns": ["10.0.0.1"]})
    monkeypatch.setattr(b, "interfaces", lambda: [{"addresses": ["10.0.0.5"]}])

@pytest.mark.parametrize("ip", ["10.0.0.1", "10.0.0.5", "127.0.0.1", "100.64.0.1", "224.0.0.1", "1.1.1.0/24", "x; whoami"])
def test_refused(ip):
    with pytest.raises(ValueError):
        b.check(ip)

def test_block_expire_and_failure(tmp_path):
    db = str(tmp_path / "b.db")
    fake = lambda script, ip: ip
    b.request_block("192.0.2.10", 5, db)
    b.process(db, fake)
    assert b.listing(db)[0]["status"] == "active"
    with b.connect(db) as c:
        c.execute("UPDATE blocks SET until=0")
    b.process(db, fake)
    assert b.listing(db)[0]["status"] == "removed"

    def fail(script, ip):
        raise RuntimeError("Access denied")
    b.request_block("192.0.2.10", 5, db)
    b.process(db, fail)
    assert b.listing(db)[0]["status"] != "active"

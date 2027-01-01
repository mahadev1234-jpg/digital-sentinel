from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as N
import psutil
from sentinel import blocking, outgoing, policy, report, signs

NOW = datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)

def event(n, id, log="Security", **data):
    return {"log": log, "id": id, "record": n, "ts": (NOW - timedelta(seconds=n)).isoformat(), "data": data}

def stored(tmp_path, events, **more):
    db = str(tmp_path / "s.db")
    signs.collect(db, lambda s: events)
    return signs.recent("2000", db=db, **more)

def test_each_sign_is_recognised(tmp_path):
    rows = stored(tmp_path, [
        event(1, 4720, TargetUserName="evil", SubjectUserName="mahadev"),
        event(2, 4732, TargetSid="S-1-5-32-544", Member="PC\\evil", SubjectUserName="mahadev"),
        event(3, 4732, TargetSid="S-1-5-32-545", Member="PC\\evil"),                       # ordinary Users group
        event(4, 1102, SubjectUserName="evil"), event(5, 5001, "Defender"),
        event(6, 5007, "Defender", **{"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"}),
        event(7, 5007, "Defender", **{"New Value": "SignatureUpdate = 1"}),
        event(8, 7045, "System", ServiceName="bad", ImagePath=r"C:\Users\me\AppData\x.exe"),
        event(9, 7045, "System", ServiceName="good", ImagePath=r"C:\Program Files\App\x.exe"),
        event(10, 7045, "System", ServiceName="def", ImagePath=r"C:\ProgramData\Microsoft\Windows Defender\Platform\x.exe"),
        event(11, 4624, TargetUserName="me", IpAddress="192.0.2.9", LogonType="10"),
        event(12, 4624, TargetUserName="DWM-1", IpAddress="-", LogonType="2")])
    assert [r["kind"] for r in rows] == ["New account", "New administrator", "Log cleared", "Defender turned off",
        "Defender exclusion added", "Suspicious service", "New service", "New service", "Remote Desktop sign-in"]
    found = signs.alerts(rows)
    assert len(found) == 7 and all(a["score"] >= 40 for a in found)
    for a in found:
        assert "T1" in report.build_signs(a, rows, signs.KINDS[a["kind"]], {"gateways": [], "dns": []})

def test_sign_in_after_failures_depends_on_where_it_came_from(tmp_path):
    fails = lambda src: [{"src_ip": src, "ts": (NOW - timedelta(seconds=60 + i)).isoformat() + "+00:00"} for i in range(5)]
    remote, here = event(1, 4624, TargetUserName="me", IpAddress="192.0.2.9", LogonType="3"), event(2, 4624, TargetUserName="me", IpAddress="-", LogonType="2")
    rows = stored(tmp_path, [remote, here], failures=fails("192.0.2.9") + fails("this laptop"))
    assert [(r["kind"], r["score"]) for r in rows] == [("Sign-in after failed logons", 85), ("Sign-in after failed logons", 45)]
    rows = stored(tmp_path, [], failures=fails("192.0.2.9")[:4])
    assert [(r["kind"], r["score"]) for r in rows] == [("Sign-in from another device", 40), ("Sign-in", 0)]
    assert [r["kind"] for r in stored(tmp_path, [], own={"192.0.2.9"})] == ["Sign-in"]

def conn(ip, port, local=50000, status=psutil.CONN_ESTABLISHED, pid=1):
    return N(laddr=N(ip="10.0.0.5", port=local), raddr=N(ip=ip, port=port) if ip else (), status=status, pid=pid)

def test_outgoing_connections_and_reputation(tmp_path):
    db = str(tmp_path / "o.db")
    names = {1: "app.exe", 2: "chrome.exe"}
    conns = [conn("8.8.8.8", 443), conn("1.1.1.1", 443, pid=2), conn("10.0.0.1", 443), conn("9.9.9.9", 5000, local=8001),
             conn(None, 0, local=8001, status=psutil.CONN_LISTEN)]
    outgoing.record(conns, names.get, db); outgoing.record(conns, names.get, db)
    rows = outgoing.recent("2000", db)
    assert {(r["program"], r["ip"]) for r in rows} == {("app.exe", "8.8.8.8"), ("chrome.exe", "1.1.1.1")} and len(rows) == 2
    assert outgoing.automatic(db) is False and outgoing.automatic(db, True) is True
    assert outgoing.next_address(db) == "8.8.8.8"                # never the browser's address
    with outgoing.connect(db) as c:
        c.execute("""INSERT INTO intel VALUES ('8.8.8.8', strftime('%s','now'), '{"score": 95, "isp": "X"}')""")
    assert outgoing.next_address(db) is None
    [a] = outgoing.alerts(outgoing.recent("2000", db))
    assert a["severity"] == "High" and "app.exe" in report.build_outgoing(a, outgoing.recent("2000", db))
    with outgoing.connect(db) as c:
        c.execute("UPDATE outgoing SET last='2001' WHERE program='app.exe'")
    assert policy.purge(db) == 1

def test_blocks_cover_both_directions():
    assert "'Inbound','Outbound'" in blocking.BLOCK and "-Out" in blocking.UNBLOCK

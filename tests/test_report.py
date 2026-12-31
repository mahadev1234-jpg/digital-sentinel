from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from sentinel import auth, core, report

NOW = datetime.now(timezone.utc).replace(microsecond=0)

def event(ip, port, minutes_ago=0, proto="TCP", action="DROP"):
    return {"src_ip": ip, "dst_ip": "192.168.1.5", "ts": (NOW - timedelta(minutes=minutes_ago)).isoformat(),
            "protocol": proto, "dst_port": port, "action": action, "path": "RECEIVE", "tcpflags": "S"}

ALERT = {"src_ip": "10.0.0.1", "severity": "Medium", "score": 35, "confidence": "Low",
         "why": ["+25 4 ports"], "time": NOW.isoformat()}

def test_report_protects_gateway_and_ignores_unrelated_traffic():
    events = [event("10.0.0.1", p) for p in (135, 139, 443, 445)] + [event("10.0.0.1", 5353, 600, "UDP")]
    listening = [{"protocol": "TCP", "port": 445, "program": "System", "reach": "all networks"}]
    text = report.build(ALERT, events, {"gateways": ["10.0.0.1"], "dns": []}, listening)
    assert "Do NOT block" in text and "T1046" in text
    assert "| 445 | TCP | System |" in text and "5353" not in text
    assert "Attempts logged: 4 (0 allowed, 4 dropped)" in text

def test_report_through_the_api(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB", str(tmp_path / "r.db"))
    auth.create_user("admin", "correct-horse-battery")
    when = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log = tmp_path / "f.log"
    log.write_text("#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags path\n" + "".join(
        f"{when} DROP TCP 192.0.2.10 192.168.1.5 50000 {p} 52 S RECEIVE\n" for p in (135, 139, 443, 445)), newline="\n")
    core.collect(str(log))
    from sentinel.api import app
    client, h = TestClient(app, base_url="http://localhost"), {"X-Sentinel": "1"}
    assert client.get("/api/report?ip=192.0.2.10", headers=h).status_code == 401
    client.post("/api/login", json={"username": "admin", "password": "correct-horse-battery"}, headers=h)
    assert client.get("/api/incidents", headers=h).json()[0]["src_ip"] == "192.0.2.10"
    assert "# Incident report" in client.get("/api/report?ip=192.0.2.10", headers=h).text
    assert client.get("/api/report?ip=192.0.2.99", headers=h).status_code == 404

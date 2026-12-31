from datetime import datetime, timedelta, timezone
from sentinel.stats import summarise

NOW = datetime(2026, 12, 31, 12, tzinfo=timezone.utc)

def event(ip, hours_ago, action="DROP", port=445):
    return {"src_ip": ip, "ts": (NOW - timedelta(hours=hours_ago)).isoformat(), "action": action,
            "dst_port": port, "protocol": "TCP"}

def test_every_event_is_counted_once():
    s = summarise([event("10.0.0.1", 0.1), event("10.0.0.1", 5, "ALLOW", 139), event("8.8.8.8", 23.5)], NOW)
    assert sum(h["allow"] + h["drop"] for h in s["hours"]) == 3
    assert s["hours"][23]["drop"] == 1 and s["hours"][0]["drop"] == 1 and s["hours"][19]["allow"] == 1
    first = s["contacts"][0]
    assert (first["ip"], first["events"], first["dropped"], first["scope"]) == ("10.0.0.1", 2, 1, "private")
    assert s["contacts"][1]["scope"] == "public" and s["ports"][0] == {"port": 445, "protocol": "TCP", "count": 2}

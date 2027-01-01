"""The same results are needed when a lot of traffic arrives, and quickly."""
import time
from datetime import datetime, timedelta, timezone
from sentinel import detect
from sentinel.api import Remember

START = datetime(2027, 1, 1, tzinfo=timezone.utc)

def event(second, port, action="DROP"):
    return {"ts": (START + timedelta(seconds=second)).isoformat(), "action": action, "protocol": "TCP", "src_ip": "203.0.113.9",
            "dst_ip": "10.0.0.9", "dst_port": port, "tcpflags": "S", "path": "RECEIVE"}

def test_only_the_last_60_seconds_count():
    spread = [event(i * 40, 1000 + i, "ALLOW" if i == 0 else "DROP") for i in range(12)]   # never more than 2 ports a minute
    assert detect.alerts(spread) == []
    burst = detect.alerts(spread + [event(1000 + i, 2000 + i) for i in range(12)])
    assert burst[0]["why"] == ["+35 12 ports in 60 s"]   # the earlier allowed event is not counted

def test_a_flood_is_analysed_quickly():
    flood = [event(i // 200, i % 5000 + 1) for i in range(20000)]
    began = time.perf_counter()
    assert detect.alerts(flood)[0]["score"] == 60
    assert time.perf_counter() - began < 3

def test_results_are_remembered_and_can_be_cleared():
    calls = []
    slow = Remember(60, lambda: calls.append(1) or len(calls))
    assert (slow(), slow()) == (1, 1)
    slow.clear()
    assert slow() == 2

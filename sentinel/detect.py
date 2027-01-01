"""Explainable scan detection over inbound events."""
import ipaddress
from collections import Counter, defaultdict, deque
from datetime import datetime
from functools import lru_cache

SENSITIVE = {22, 445, 3389, 5985}

@lru_cache(maxsize=20000)
def aimed_here(src, dst):
    """False for loopback, multicast and broadcast. Remembered, because the same addresses repeat thousands of times."""
    try:
        return not (ipaddress.ip_address(src).is_loopback or ipaddress.ip_address(dst).is_multicast or dst.endswith(".255"))
    except ValueError:
        return False

def is_probe(e):
    """Skip likely replies to our own traffic and multicast noise."""
    if e["path"] != "RECEIVE" or e["protocol"] not in ("TCP", "UDP") or e["dst_port"] is None:
        return False
    if e["dst_port"] >= 49152 or (e["protocol"] == "TCP" and "A" in e["tcpflags"]):
        return False
    return aimed_here(e["src_ip"], e["dst_ip"])

def score(ports, attempts, allowed):
    rules = [(len(ports) >= 10, 35, f"{len(ports)} ports in 60 s"),
             (4 <= len(ports) < 10, 25, f"{len(ports)} ports in 60 s"),
             (attempts >= 20, 15, f"{attempts} attempts in 60 s"),
             (bool(SENSITIVE & ports), 10, f"sensitive ports {sorted(SENSITIVE & ports)}"),
             (allowed > 0, 10, "some traffic was allowed")]
    return sum(p for hit, p, _ in rules if hit), [f"+{p} {why}" for hit, p, why in rules if hit], len(ports)

def alerts(events):
    by_src = defaultdict(list)
    for e in events:
        if is_probe(e):
            by_src[e["src_ip"]].append((datetime.fromisoformat(e["ts"]), e))
    out = []
    for src, items in by_src.items():
        items.sort(key=lambda x: x[0])
        # Running totals for the last 60 seconds, so a flood of packets does not slow this down.
        window, ports, allowed, best = deque(), Counter(), 0, (0, [], 0, None)
        for t, e in items:
            window.append((t, e))
            ports[e["dst_port"]] += 1
            allowed += e["action"] == "ALLOW"
            while (t - window[0][0]).total_seconds() > 60:
                old = window.popleft()[1]
                allowed -= old["action"] == "ALLOW"
                ports[old["dst_port"]] -= 1
                if not ports[old["dst_port"]]:
                    del ports[old["dst_port"]]
            s, why, n = score(ports.keys(), len(window), allowed)
            if (s, n) > (best[0], best[2]):  # on a tie, keep the window with more ports
                best = (s, why, n, t.isoformat())
        s, why, n, ts = best
        if s >= 35:
            out.append({"kind": "Port scan", "src_ip": src, "score": s, "why": why, "time": ts,
                        "severity": "High" if s >= 60 else "Medium",
                        "confidence": "Medium" if n >= 15 else "Low"})
    return sorted(out, key=lambda a: -a["score"])

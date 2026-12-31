"""Explainable scan detection over inbound events."""
import ipaddress
from collections import defaultdict
from datetime import datetime

SENSITIVE = {22, 445, 3389, 5985}

def is_probe(e):
    """Skip likely replies to our own traffic and multicast noise."""
    if e["path"] != "RECEIVE" or e["protocol"] not in ("TCP", "UDP") or e["dst_port"] is None:
        return False
    if e["dst_port"] >= 49152 or (e["protocol"] == "TCP" and "A" in e["tcpflags"]):
        return False
    try:
        src, dst = ipaddress.ip_address(e["src_ip"]), ipaddress.ip_address(e["dst_ip"])
    except ValueError:
        return False
    return not (src.is_loopback or dst.is_multicast or str(dst).endswith(".255"))

def score(window):
    ports = {e["dst_port"] for e in window}
    rules = [(len(ports) >= 10, 35, f"{len(ports)} ports in 60 s"),
             (4 <= len(ports) < 10, 25, f"{len(ports)} ports in 60 s"),
             (len(window) >= 20, 15, f"{len(window)} attempts in 60 s"),
             (bool(ports & SENSITIVE), 10, f"sensitive ports {sorted(ports & SENSITIVE)}"),
             (any(e["action"] == "ALLOW" for e in window), 10, "some traffic was allowed")]
    return sum(p for hit, p, _ in rules if hit), [f"+{p} {why}" for hit, p, why in rules if hit], len(ports)

def alerts(events):
    by_src = defaultdict(list)
    for e in events:
        if is_probe(e):
            by_src[e["src_ip"]].append((datetime.fromisoformat(e["ts"]), e))
    out = []
    for src, items in by_src.items():
        items.sort(key=lambda x: x[0])
        start, best = 0, (0, [], 0, None)
        for end, (t, _) in enumerate(items):
            while (t - items[start][0]).total_seconds() > 60:
                start += 1
            s, why, n = score([e for _, e in items[start:end + 1]])
            if (s, n) > (best[0], best[2]):  # on a tie, keep the window with more ports
                best = (s, why, n, t.isoformat())
        s, why, n, ts = best
        if s >= 35:
            out.append({"kind": "Port scan", "src_ip": src, "score": s, "why": why, "time": ts,
                        "severity": "High" if s >= 60 else "Medium",
                        "confidence": "Medium" if n >= 15 else "Low"})
    return sorted(out, key=lambda a: -a["score"])

"""Summaries for the main screen. Everything here is counted from stored events."""
from collections import Counter
from datetime import datetime, timedelta
from .netinfo import classify

def summarise(inbound, now, limit=150):
    """Return hourly totals, the busiest ports and one entry per source, for the 24 hours before now."""
    start = now - timedelta(hours=24)
    hours = [{"t": (start + timedelta(hours=i)).isoformat(), "allow": 0, "drop": 0} for i in range(24)]
    ports, sources = Counter(), {}
    for e in inbound:
        when = datetime.fromisoformat(e["ts"])
        slot = min(23, int((when - start).total_seconds() // 3600))
        dropped = e["action"] == "DROP"
        if slot >= 0:
            hours[slot]["drop" if dropped else "allow"] += 1
        s = sources.setdefault(e["src_ip"], {"ip": e["src_ip"], "events": 0, "dropped": 0, "last": e["ts"], "ports": Counter()})
        s["events"] += 1
        s["dropped"] += dropped
        s["last"] = max(s["last"], e["ts"])
        if e["dst_port"] is not None:
            ports[(e["dst_port"], e["protocol"])] += 1
            s["ports"][e["dst_port"]] += 1
    contacts = sorted(sources.values(), key=lambda s: s["last"], reverse=True)[:limit]
    for s in contacts:
        s["ports"] = [p for p, _ in s["ports"].most_common(8)]
        s["scope"] = classify(s["ip"])
    return {"hours": hours, "contacts": contacts,
            "ports": [{"port": p, "protocol": proto, "count": n} for (p, proto), n in ports.most_common(6)]}

"""Everything stored about one address."""
import ipaddress
from collections import Counter
from datetime import datetime
from .core import connect
from .netinfo import classify

def build(ip, db=None):
    """Firewall history for one address. The caller adds alerts, reputation, blocks and devices."""
    ip = str(ipaddress.ip_address(ip.strip().split("%")[0]))
    with connect(db) as c:
        rows = [dict(r) for r in c.execute("SELECT ts, action, protocol, dst_port FROM events WHERE src_ip=? AND path='RECEIVE' ORDER BY ts", (ip,))]
    days, ports = {}, Counter()
    for e in rows:
        day = days.setdefault(datetime.fromisoformat(e["ts"]).astimezone().date().isoformat(), {"allow": 0, "drop": 0})
        day["drop" if e["action"] == "DROP" else "allow"] += 1
        if e["dst_port"] is not None:
            ports[(e["dst_port"], e["protocol"])] += 1
    return {"ip": ip, "scope": classify(ip), "events": len(rows), "dropped": sum(e["action"] == "DROP" for e in rows),
            "first": rows[0]["ts"] if rows else None, "last": rows[-1]["ts"] if rows else None,
            "days": [{"day": d, **v} for d, v in sorted(days.items(), reverse=True)],
            "ports": [{"port": p, "protocol": proto, "count": n} for (p, proto), n in ports.most_common(12)]}

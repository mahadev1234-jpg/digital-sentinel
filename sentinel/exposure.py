"""What Shodan InternetDB already records about your own public IP. Nothing is scanned."""
import json, time, urllib.error, urllib.request
from .core import connect
from .netinfo import public_ip

def fetch(ip):
    req = urllib.request.Request(f"https://internetdb.shodan.io/{ip}",
                                 headers={"User-Agent": "DigitalSentinel/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None  # no record for this address
        raise

def lookup(db=None, get=fetch, address=public_ip):
    ip = address()
    if not ip or ":" in ip:
        return {"status": "unknown", "note": "Could not determine a public IPv4 address"}
    with connect(db) as c:
        c.execute("CREATE TABLE IF NOT EXISTS exposure(ip TEXT PRIMARY KEY, ts REAL, result TEXT)")
        row = c.execute("SELECT * FROM exposure WHERE ip=?", (ip,)).fetchone()
    if row and time.time() - row["ts"] < 86400:
        return {**json.loads(row["result"]), "checked": row["ts"]}
    try:
        data = get(ip)
        if data is None:
            result = {"ip": ip, "status": "no_record"}
        else:
            result = {"ip": ip, "status": "ok", "ports": [int(p) for p in data["ports"]],
                      **{k: [str(x) for x in data[k]] for k in ("hostnames", "tags", "vulns")}}
    except (OSError, ValueError, KeyError, TypeError):
        return {"status": "unknown", "note": "Shodan InternetDB did not give a usable reply"}
    with connect(db) as c:
        c.execute("INSERT OR REPLACE INTO exposure VALUES (?,?,?)", (ip, time.time(), json.dumps(result)))
    return {**result, "checked": time.time()}

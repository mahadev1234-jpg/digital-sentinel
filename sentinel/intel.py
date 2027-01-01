"""On-demand AbuseIPDB lookups. Only public addresses ever leave the laptop."""
import ipaddress, json, os, time, urllib.error, urllib.parse, urllib.request
from .core import connect

def fetch(ip, key):
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        d = json.load(r)["data"]
    return {"score": int(d["abuseConfidenceScore"]), "reports": d.get("totalReports"),
            "country": d.get("countryCode"), "isp": d.get("isp")}

def cached(ip, db=None):
    with connect(db) as c:
        c.execute("CREATE TABLE IF NOT EXISTS intel(ip TEXT PRIMARY KEY, ts REAL, result TEXT)")
        row = c.execute("SELECT * FROM intel WHERE ip=?", (ip,)).fetchone()
    if row and time.time() - row["ts"] < 86400:
        return {**json.loads(row["result"]), "checked": row["ts"]}

def stored(ip, db=None):
    """The last result however old it is, with its time. Used on the profile page."""
    with connect(db) as c:
        c.execute("CREATE TABLE IF NOT EXISTS intel(ip TEXT PRIMARY KEY, ts REAL, result TEXT)")
        row = c.execute("SELECT * FROM intel WHERE ip=?", (ip,)).fetchone()
    return {**json.loads(row["result"]), "checked": row["ts"]} if row else None

def lookup(text, db=None, get=fetch):
    """status is ok, skipped or unknown. Unknown never means clean."""
    ip = ipaddress.ip_address(text.strip().split("%")[0])
    if not ip.is_global or ip.is_multicast:
        return {"ip": str(ip), "status": "skipped", "note": "Not a public address, so it was not sent"}
    ip = str(ip)
    hit = cached(ip, db)
    if hit:
        return {"ip": ip, "status": "ok", **hit}
    unknown = lambda note: {"ip": ip, "status": "unknown", "note": note}
    key = os.getenv("ABUSEIPDB_KEY", "").strip()
    if not key:
        return unknown("No AbuseIPDB key found. See the README")
    try:
        result = get(ip, key)
    except urllib.error.HTTPError as e:
        return unknown({401: "API key rejected", 429: "Daily limit reached"}.get(e.code, f"Provider error {e.code}"))
    except (OSError, ValueError, KeyError, TypeError):
        return unknown("Provider could not be reached or sent an unexpected reply")
    with connect(db) as c:
        c.execute("INSERT OR REPLACE INTO intel VALUES (?,?,?)", (ip, time.time(), json.dumps(result)))
    return {"ip": ip, "status": "ok", **result, "checked": time.time()}

def enrich(alerts, db=None):
    """Add reputation points from stored results only. No network calls."""
    for a in alerts:
        hit = cached(a["src_ip"], db)
        if hit and hit["score"] >= 50:
            a["score"] = min(100, a["score"] + 20)
            a["why"].append(f"+20 AbuseIPDB score {hit['score']}")
            a["severity"] = "Critical" if a["score"] >= 80 else "High" if a["score"] >= 60 else "Medium"
    return alerts

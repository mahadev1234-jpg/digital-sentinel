"""Which programs on this laptop contact the internet, and whether the addresses have been reported."""
import ipaddress, json, threading, time
from datetime import datetime, timezone
import psutil
from . import intel
from .core import connect
from .surface import program

KIND = "Contact with a reported address"
BAD = 50              # AbuseIPDB score
DAILY = 200           # automatic checks a day, well below the free limit
AGE = 7 * 86400       # check an address again after a week
BROWSERS = {"chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"}

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS outgoing(program TEXT, ip TEXT, port INT, first TEXT, last TEXT, UNIQUE(program, ip, port))")
    c.execute("CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS intel(ip TEXT PRIMARY KEY, ts REAL, result TEXT)")

def record(connections=None, name=program, db=None):
    """Note current outgoing TCP connections. Very short ones can be missed."""
    connections = psutil.net_connections("tcp") if connections is None else connections
    listening = {c.laddr.port for c in connections if c.status == psutil.CONN_LISTEN}
    found = set()
    for c in connections:
        if not c.raddr or c.laddr.port in listening or c.status not in (psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT):
            continue
        ip = ipaddress.ip_address(c.raddr.ip.split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_global:
            found.add((name(c.pid), str(ip), c.raddr.port))
    now = datetime.now(timezone.utc).isoformat()
    with connect(db) as c:
        setup(c)
        c.executemany("INSERT INTO outgoing VALUES (?,?,?,?,?) ON CONFLICT(program, ip, port) DO UPDATE SET last=excluded.last",
                      [(*f, now, now) for f in sorted(found)])

def automatic(db=None, turn=None):
    """Automatic reputation checks send addresses to AbuseIPDB, so they are off until the user turns them on."""
    with connect(db) as c:
        setup(c)
        if turn is not None:
            c.execute("INSERT OR REPLACE INTO settings VALUES ('auto_check', ?)", ("on" if turn else "off",))
        row = c.execute("SELECT value FROM settings WHERE name='auto_check'").fetchone()
    return bool(row) and row["value"] == "on"

def recent(since, db=None):
    """Connections since an ISO time, newest first, with any stored AbuseIPDB score."""
    with connect(db) as c:
        setup(c)
        rows = [dict(r) for r in c.execute("SELECT o.*, i.result FROM outgoing o LEFT JOIN intel i ON i.ip=o.ip"
                                           " WHERE o.last>=? ORDER BY o.last DESC", (since,))]
    for r in rows:
        stored = json.loads(r.pop("result") or "{}")
        r["score"], r["isp"] = stored.get("score"), stored.get("isp")
    return rows

def alerts(rows):
    groups = {}
    for r in rows:
        if r["score"] is not None and r["score"] >= BAD:
            groups.setdefault(r["ip"], []).append(r)
    return [{"kind": KIND, "src_ip": ip, "score": 60, "severity": "High", "confidence": "Medium" if found[0]["score"] >= 90 else "Low",
             "time": found[0]["last"],
             "why": [f"+60 {', '.join(sorted({r['program'] for r in found}))} contacted it. AbuseIPDB score {found[0]['score']}"]}
            for ip, found in groups.items()]

def next_address(db=None, now=None):
    now = now or time.time()
    with connect(db) as c:
        setup(c)
        if c.execute("SELECT COUNT(*) n FROM intel WHERE ts>?", (now - 86400,)).fetchone()["n"] >= DAILY:
            return None
        row = c.execute(f"""SELECT o.ip FROM outgoing o LEFT JOIN intel i ON i.ip=o.ip
            WHERE lower(o.program) NOT IN ({','.join('?' * len(BROWSERS))}) AND (i.ts IS NULL OR i.ts<?)
            ORDER BY o.last DESC LIMIT 1""", (*sorted(BROWSERS), now - AGE)).fetchone()
    return row["ip"] if row else None

def loop():
    while True:
        wait = 30
        try:
            ip = next_address() if automatic() else None
            if ip:
                wait = 5 if intel.lookup(ip)["status"] == "ok" else 900   # no key, limit reached or offline
        except Exception as e:   # must never stop the dashboard
            print(f"Automatic checks: {type(e).__name__}: {e}", flush=True)
            wait = 900
        time.sleep(wait)

def start():
    threading.Thread(target=loop, daemon=True).start()

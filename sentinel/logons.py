"""Failed Windows logons (Security event 4625), read by the elevated collector."""
import ipaddress, json, os, re, subprocess, time
from collections import defaultdict
from datetime import datetime
from .core import connect

LOCAL = "this laptop"
WINDOW = 600          # seconds
FIRST_RUN = 7 * 86400  # look back one week the first time
SCRIPT = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ms=[int64]$env:DS_MS
$found=@()
try {
  $found=@(Get-WinEvent -LogName Security -MaxEvents 2000 -FilterXPath "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= $ms]]]")
} catch {
  if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){ throw }
}
$rows=@(foreach($e in $found){
  $d=@{}
  foreach($n in ([xml]$e.ToXml()).Event.EventData.Data){ $d[$n.Name]=[string]$n.'#text' }
  @{record=$e.RecordId; ts=$e.TimeCreated.ToUniversalTime().ToString('s'); user=$d['TargetUserName'];
    ip=$d['IpAddress']; type=$d['LogonType']; status=$d['Status']; sub=$d['SubStatus']}
})
@{events=$rows} | ConvertTo-Json -Compress -Depth 4
"""
REASONS = {"0xc0000064": "unknown account", "0xc000006a": "wrong password", "0xc0000234": "account locked",
           "0xc0000072": "account disabled", "0xc000006d": "wrong name or password"}
TYPES = {"2": "at the laptop", "3": "over the network", "7": "unlock", "10": "Remote Desktop", "11": "at the laptop"}

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS logons(record INTEGER, ts TEXT, account TEXT, src_ip TEXT, kind TEXT,"
              " reason TEXT, UNIQUE(record, ts))")
    c.execute("CREATE TABLE IF NOT EXISTS logon_state(id INTEGER PRIMARY KEY CHECK(id=1), checked REAL, error TEXT)")

def powershell(seconds):
    run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
                         env={**os.environ, "DS_MS": str(int(seconds * 1000))},
                         capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    if run.returncode:
        raise RuntimeError(run.stderr.strip()[:200] or "PowerShell failed")
    return json.loads(run.stdout)["events"] or []

def source(text):
    try:
        ip = ipaddress.ip_address((text or "").split("%")[0])
    except ValueError:
        return LOCAL
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return LOCAL if ip.is_loopback or ip.is_unspecified else str(ip)

def clean(e):
    code = (e["sub"] or "").lower()
    if code in ("", "0x0"):
        code = (e["status"] or "").lower()
    reason = REASONS.get(code, "other")
    # People sometimes type a password into the name box, so unknown names are never stored.
    known = code not in ("0xc0000064", "0xc000006d")
    account = re.sub(r"[^\w.@$ -]", "?", e["user"] or "-")[:64] if known else "(not stored)"
    return (int(e["record"]), e["ts"] + "+00:00", account, source(e["ip"]), TYPES.get(str(e["type"]), "other"), reason)

def collect(db=None, read=powershell):
    """Store new failed logons and return how many were added."""
    started = time.time()
    with connect(db) as c:
        setup(c)
        row = c.execute("SELECT checked FROM logon_state").fetchone()
    last = row["checked"] if row else 0
    # Overlap by 5 minutes. The UNIQUE rule removes the repeats.
    seconds = min(max(started - last + 300, 300), FIRST_RUN)
    try:
        events, error = [clean(e) for e in read(seconds)], ""
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        events, error = [], str(e)[:200] or type(e).__name__
    with connect(db) as c:
        setup(c)
        added = sum(c.execute("INSERT OR IGNORE INTO logons VALUES (?,?,?,?,?,?)", e).rowcount for e in events)
        c.execute("INSERT OR REPLACE INTO logon_state VALUES (1,?,?)", (last if error else started, error))
    if error:
        raise RuntimeError(error)
    return added

def state(db=None):
    with connect(db) as c:
        setup(c)
        row = c.execute("SELECT checked, error FROM logon_state").fetchone()
    return dict(row) if row else {"checked": 0, "error": "The new collector has not checked yet"}

def recent(since, own=(), db=None):
    """Failed logons since an ISO time, newest first. The laptop's own addresses count as local."""
    with connect(db) as c:
        setup(c)
        rows = [dict(r) for r in c.execute("SELECT * FROM logons WHERE ts>=? ORDER BY ts DESC", (since,))]
    for r in rows:
        if r["src_ip"] in own:
            r["src_ip"] = LOCAL
    return rows

def score(window, src, scanned):
    n, accounts = len(window), {e["account"] for e in window if e["account"] != "(not stored)"}
    rules = [(5 <= n < 10, 35, f"{n} failed logons in 10 min"),
             (10 <= n < 20, 45, f"{n} failed logons in 10 min"),
             (n >= 20, 60, f"{n} failed logons in 10 min"),
             (n >= 5 and len(accounts) >= 3, 15, f"{len(accounts)} different accounts"),
             (n >= 5 and src != LOCAL, 10, "came from another device"),
             (n >= 5 and scanned, 20, "same address also triggered a port scan alert")]
    return min(100, sum(p for hit, p, _ in rules if hit)), [f"+{p} {why}" for hit, p, why in rules if hit]

def alerts(rows, scans=()):
    """One alert per source, using its worst 10 minutes."""
    scan_times = {a["src_ip"]: datetime.fromisoformat(a["time"]) for a in scans}
    by_src = defaultdict(list)
    for r in rows:
        by_src[r["src_ip"]].append((datetime.fromisoformat(r["ts"]), r))
    out = []
    for src, items in by_src.items():
        items.sort(key=lambda x: x[0])
        start, best = 0, None
        for end, (t, _) in enumerate(items):
            while (t - items[start][0]).total_seconds() > WINDOW:
                start += 1
            scanned = src in scan_times and abs((t - scan_times[src]).total_seconds()) <= 86400
            window = [r for _, r in items[start:end + 1]]
            s, why = score(window, src, scanned)
            if s >= 35 and (best is None or (s, len(window)) > best[0]):
                best = ((s, len(window)), {
                    "kind": "Failed logons", "src_ip": src, "score": s, "why": why, "time": t.isoformat(),
                    "severity": "Critical" if s >= 80 else "High" if s >= 60 else "Medium",
                    "confidence": "High" if scanned else "Low" if src == LOCAL else "Medium"})
        if best:
            out.append(best[1])
    return out

"""Signs that someone may already be inside: sign-ins, new accounts, services, cleared logs and Defender changes.

Each row is something Windows recorded. A score of 0 means it is normal by itself and is kept only for context.
"""
import json, re, subprocess, time
from datetime import datetime, timedelta
from . import ps
from .core import connect
from .logons import FIRST_RUN, LOCAL, source

SCRIPT = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ms=[int64]$env:DS_MS
$time="TimeCreated[timediff(@SystemTime) <= $ms]"
$types=(2,3,7,10,11 | ForEach-Object { "Data[@Name='LogonType']='$_'" }) -join ' or '
$queries=@(
  @('Security',"*[System[(EventID=4720 or EventID=4732 or EventID=1102) and $time]]"),
  @('Security',"*[System[(EventID=4624) and $time]] and *[EventData[($types)]]"),
  @('System',"*[System[((EventID=7045 and Provider[@Name='Service Control Manager']) or (EventID=104 and Provider[@Name='Microsoft-Windows-Eventlog'])) and $time]]"),
  @('Microsoft-Windows-Windows Defender/Operational',"*[System[(EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012 or EventID=1116) and $time]]")
)
$rows=@(foreach($q in $queries){
  $found=@()
  try { $found=@(Get-WinEvent -LogName $q[0] -MaxEvents 2000 -FilterXPath $q[1]) }
  catch { if($_.FullyQualifiedErrorId -notlike 'NoMatching*Found*'){ throw } }
  foreach($e in $found){
    $x=([xml]$e.ToXml()).Event
    $d=@{}
    if($x.EventData){ foreach($n in $x.EventData.Data){ if($n.Name){ $d[$n.Name]=[string]$n.'#text' } } }
    if($x.UserData){ foreach($n in $x.UserData.FirstChild.ChildNodes){ $d[$n.LocalName]=[string]$n.InnerText } }
    if($d['MemberSid']){ try { $d['Member']=([Security.Principal.SecurityIdentifier]$d['MemberSid']).Translate([Security.Principal.NTAccount]).Value } catch {} }
    @{log=$q[0]; id=$e.Id; record=$e.RecordId; ts=$e.TimeCreated.ToUniversalTime().ToString('s'); data=$d}
  }
})
@{events=$rows} | ConvertTo-Json -Compress -Depth 5
"""

# kind: (score, MITRE ATT&CK v19 technique, what to check first)
KINDS = {
    "Sign-in after failed logons": (45, "T1110 Brute Force", "Ask whether you mistyped your password before signing in."),
    "Remote Desktop sign-in": (60, "T1021.001 Remote Desktop Protocol", "If you did not use Remote Desktop, disconnect from the network and change your password."),
    "Sign-in from another device": (40, "T1021 Remote Services", "Check whether you were using shared files from that device."),
    "New administrator": (65, "T1098 Account Manipulation", "If you did not add this administrator, remove it and change your password."),
    "New account": (45, "T1136.001 Create Account: Local Account", "If you did not create this account, disable it."),
    "Log cleared": (70, "T1685.005 Clear Windows Event Logs", "Logs are rarely cleared by accident. Find out who did it, and compare with your backups."),
    "Defender turned off": (65, "T1685 Disable or Modify Tools", "Turn Microsoft Defender back on and run a full scan, unless another antivirus replaced it."),
    "Defender exclusion added": (45, "T1685 Disable or Modify Tools", "Remove the exclusion if you did not add it. Defender ignores anything in it."),
    "Malware found": (60, "none: depends on the malware", "Open Windows Security, check that the threat was removed and run a full scan."),
    "Suspicious service": (60, "T1543.003 Create or Modify System Process: Windows Service", "The service runs from an unusual place. Check the file before trusting it."),
    "New service": (0, "", ""), "Sign-in": (0, "", ""),
}
SAFE_PATH = re.compile(r"\\programdata\\microsoft\\windows defender\\", re.I)
RISKY_PATH = re.compile(r"\\users\\|\\temp\\|\\programdata\\|\\perflogs\\|powershell|cmd(\.exe)? |mshta|rundll32|%comspec%", re.I)
IGNORED = re.compile(r"^(DWM-\d+|UMFD-\d+|ANONYMOUS LOGON|.*\$)$", re.I)

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS signs(log TEXT, record INTEGER, ts TEXT, kind TEXT, src_ip TEXT, detail TEXT,"
              " UNIQUE(log, record, ts))")
    c.execute("CREATE TABLE IF NOT EXISTS signs_state(id INTEGER PRIMARY KEY CHECK(id=1), checked REAL, error TEXT)")

def classify(e):
    """Return (kind, source, detail), or None when the event is not worth keeping."""
    d, event = {k: v or "" for k, v in (e["data"] or {}).items()}, e["id"]
    get = lambda name: d.get(name, "")
    if event == 4624:
        user, src, how = get("TargetUserName"), source(get("IpAddress")), get("LogonType")
        if IGNORED.match(user):
            return None
        if src != LOCAL:
            kind = "Remote Desktop sign-in" if how == "10" else "Sign-in from another device"
            return kind, src, f"{user} signed in"
        return None if how == "3" else ("Sign-in", LOCAL, f"{user} signed in")
    if event == 4720:
        return "New account", LOCAL, f"{get('TargetUserName')} was created by {get('SubjectUserName')}"
    if event == 4732:
        if get("TargetSid") != "S-1-5-32-544":
            return None
        return "New administrator", LOCAL, f"{get('Member') or get('MemberSid')} was added by {get('SubjectUserName')}"
    if event == 1102:
        return "Log cleared", LOCAL, f"Security log cleared by {get('SubjectUserName')}"
    if event == 104:
        return "Log cleared", LOCAL, f"{get('Channel') or 'A'} log cleared by {get('SubjectUserName')}"
    if event in (5001, 5010, 5012):
        return "Defender turned off", LOCAL, "Real-time protection was turned off" if event == 5001 else "Scanning was turned off"
    if event == 5007:
        return ("Defender exclusion added", LOCAL, get("New Value")) if "\\Exclusions\\" in get("New Value") else None
    if event == 1116:
        return "Malware found", LOCAL, f"{get('Threat Name')} in {get('Path')}"
    if event == 7045:
        path = get("ImagePath")
        risky = RISKY_PATH.search(path) and not SAFE_PATH.search(path)
        return "Suspicious service" if risky else "New service", LOCAL, f"{get('ServiceName')}: {path}"

def clean(text):
    return re.sub(r"[|`<>\x00-\x1f]", " ", text).strip()[:200]

def powershell(seconds):
    return json.loads(ps.run(SCRIPT, {"DS_MS": str(int(seconds * 1000))}, timeout=90))["events"] or []

def collect(db=None, read=powershell):
    """Store new signs and return how many of them matter by themselves."""
    started = time.time()
    with connect(db) as c:
        setup(c)
        row = c.execute("SELECT checked FROM signs_state").fetchone()
    last = row["checked"] if row else 0
    rows, error, added = [], "", 0
    try:
        for e in read(min(max(started - last + 300, 300), FIRST_RUN)):
            found = classify(e)
            if found:
                rows.append((e["log"], int(e["record"]), e["ts"] + "+00:00", found[0], found[1], clean(found[2])))
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as e:
        rows, error = [], str(e)[:200] or type(e).__name__
    with connect(db) as c:
        setup(c)
        for r in rows:
            new = c.execute("INSERT OR IGNORE INTO signs VALUES (?,?,?,?,?,?)", r).rowcount
            added += new and KINDS[r[3]][0] > 0
        c.execute("INSERT OR REPLACE INTO signs_state VALUES (1,?,?)", (last if error else started, error))
    if error:
        raise RuntimeError(error)
    return added

def state(db=None):
    with connect(db) as c:
        setup(c)
        row = c.execute("SELECT checked, error FROM signs_state").fetchone()
    return dict(row) if row else {"checked": 0, "error": ""}

def recent(since, failures=(), own=(), db=None):
    """Signs since an ISO time, newest first. A sign-in right after many failures gets its own kind."""
    with connect(db) as c:
        setup(c)
        rows = [dict(r) for r in c.execute("SELECT * FROM signs WHERE ts>=? ORDER BY ts DESC", (since,))]
    failed = {}
    for f in failures:
        failed.setdefault(f["src_ip"], []).append(datetime.fromisoformat(f["ts"]))
    out = []
    for r in rows:
        if r["src_ip"] in own:
            if r["kind"] == "Sign-in from another device":
                continue   # the laptop connected to itself
            r["src_ip"] = LOCAL
        r["score"] = KINDS[r["kind"]][0]
        if "ign-in" in r["kind"]:
            when = datetime.fromisoformat(r["ts"])
            n = sum(timedelta(0) <= when - t <= timedelta(minutes=10) for t in failed.get(r["src_ip"], ()))
            if n >= 5:
                r["kind"], r["detail"] = "Sign-in after failed logons", f"{r['detail']} after {n} failures in 10 min"
                r["score"] = 45 if r["src_ip"] == LOCAL else 85
        out.append(r)
    return out

def alerts(rows):
    """One alert per kind and source, using the most serious and then the newest row."""
    groups = {}
    for r in rows:
        if r["score"]:
            groups.setdefault((r["kind"], r["src_ip"]), []).append(r)
    out = []
    for (kind, src), found in groups.items():
        top = max(found, key=lambda r: (r["score"], r["ts"]))
        s = top["score"]
        more = f" ({len(found)} times)" if len(found) > 1 else ""
        out.append({"kind": kind, "src_ip": src, "score": s, "time": top["ts"], "why": [f"+{s} {top['detail']}{more}"],
                    "severity": "Critical" if s >= 80 else "High" if s >= 60 else "Medium",
                    "confidence": "High" if s >= 80 or kind == "Malware found" else "Medium"})
    return out

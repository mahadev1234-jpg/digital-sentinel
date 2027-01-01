"""Devices this laptop has seen on its networks. Nothing is scanned: Windows already keeps this list."""
import json, re, subprocess, time
from datetime import datetime, timezone
from . import ps
from .core import connect

KIND = "New device"
SCRIPT = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$active='Reachable','Delay','Probe'
$routes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object InterfaceIndex -Unique)
$nets=@(foreach($r in $routes){
  $near=@(Get-NetNeighbor -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -and "$($_.State)" -notin 'Unreachable','Incomplete' })
  $gw=$near | Where-Object { $_.IPAddress -eq $r.NextHop } | Select-Object -First 1
  if($gw){
    $profile=Get-NetConnectionProfile -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
    @{gateway=$gw.LinkLayerAddress; name=[string]$profile.Name; devices=@(foreach($n in $near){ @{ip=$n.IPAddress; mac=$n.LinkLayerAddress; active=("$($n.State)" -in $active)} })}
  }
})
@{networks=$nets} | ConvertTo-Json -Compress -Depth 5
"""

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS networks(id TEXT PRIMARY KEY, name TEXT, watched TEXT, last TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS devices(network TEXT, mac TEXT, ip TEXT, first TEXT, last TEXT, name TEXT, known INT,"
              " UNIQUE(network, mac))")

def mac(text):
    """Return a tidy hardware address, or None for group and empty addresses."""
    digits = re.sub(r"[^0-9A-F]", "", (text or "").upper())
    if len(digits) != 12 or int(digits[:2], 16) & 1 or digits == "0" * 12:
        return None
    return "-".join(digits[i:i + 2] for i in range(0, 12, 2))

def changing(address):
    """Phones often use a made-up hardware address, which can change later."""
    return bool(int(address[:2], 16) & 2)

def clean(text, size=40):
    return re.sub(r"[|`<>\x00-\x1f]", " ", text or "").strip()[:size]

def powershell():
    return json.loads(ps.run(SCRIPT, timeout=30))["networks"] or []

def collect(db=None, read=powershell):
    """Update the list and return how many new devices appeared on watched networks."""
    try:
        networks = read()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        raise RuntimeError(str(e)[:200] or type(e).__name__) from e
    now, new = datetime.now(timezone.utc).isoformat(), 0
    with connect(db) as c:
        setup(c)
        for n in networks:
            net = mac(n["gateway"])   # the router's hardware address identifies the network
            if not net:
                continue
            c.execute("INSERT INTO networks VALUES (?,?,NULL,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, last=excluded.last",
                      (net, clean(n["name"]) or "Unnamed network", now))
            watched = c.execute("SELECT watched FROM networks WHERE id=?", (net,)).fetchone()["watched"]
            # IPv4 last, so that it is the address shown when a device has both
            for d in sorted(n["devices"] or [], key=lambda d: ":" not in d["ip"]):
                address = mac(d["mac"])
                if not address:
                    continue
                name, known = ("Router", 1) if address == net else ("", 0 if watched else 1)
                added = c.execute("INSERT OR IGNORE INTO devices VALUES (?,?,?,?,?,?,?)", (net, address, d["ip"], now, now, name, known)).rowcount
                new += added and not known
                if d["active"]:
                    c.execute("UPDATE devices SET last=? WHERE network=? AND mac=?", (now, net, address))
                if ":" not in d["ip"]:
                    c.execute("UPDATE devices SET ip=? WHERE network=? AND mac=?", (d["ip"], net, address))
    return new

def watch(network, on, db=None):
    """Start or stop alerts for a network. Devices already listed are accepted when watching starts."""
    with connect(db) as c:
        setup(c)
        c.execute("UPDATE networks SET watched=? WHERE id=?", (datetime.now(timezone.utc).isoformat() if on else None, network))
        if on:
            c.execute("UPDATE devices SET known=1 WHERE network=?", (network,))

def rename(network, address, name, db=None):
    with connect(db) as c:
        setup(c)
        c.execute("UPDATE devices SET name=?, known=1 WHERE network=? AND mac=?", (clean(name), network, address))

def listing(db=None):
    with connect(db) as c:
        setup(c)
        networks = [dict(r) for r in c.execute("SELECT * FROM networks ORDER BY last DESC LIMIT 5")]
        for n in networks:
            n["devices"] = [{**dict(r), "changing": changing(r["mac"])}
                            for r in c.execute("SELECT * FROM devices WHERE network=? ORDER BY known, last DESC", (n["id"],))]
    return networks

def find(ip, db=None):
    """Devices that last used an address. Private addresses repeat, so there can be one per network."""
    with connect(db) as c:
        setup(c)
        return [dict(r) for r in c.execute("SELECT d.*, n.name AS network_name FROM devices d JOIN networks n ON n.id=d.network"
                                           " WHERE d.ip=? ORDER BY d.last DESC", (ip,))]

def alerts(since, db=None):
    with connect(db) as c:
        setup(c)
        rows = [dict(r) for r in c.execute("SELECT d.*, n.name AS network_name FROM devices d JOIN networks n ON n.id=d.network"
                                           " WHERE d.known=0 AND n.watched IS NOT NULL AND d.first>=?", (since,))]
    return [{"kind": KIND, "src_ip": r["ip"], "score": 40, "severity": "Medium", "confidence": "Low", "time": r["first"],
             "why": [f"+40 {r['mac']} joined {r['network_name']}" + (" (may be a known phone with a new address)" if changing(r["mac"]) else "")]}
            for r in rows]

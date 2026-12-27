"""Interfaces, gateway, DNS, public IP and address-change history."""
import ipaddress, json, socket, subprocess, time, urllib.request
from datetime import datetime, timezone
import psutil
from .core import connect

CGNAT = ipaddress.ip_network("100.64.0.0/10")
PUBLIC_SERVICES = ("https://api.ipify.org", "https://checkip.amazonaws.com")
SCRIPT = ("$g=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue | % NextHop);"
          "$d=@(Get-DnsClientServerAddress | % ServerAddresses);"
          "@{gateways=$g;dns=$d} | ConvertTo-Json -Compress")
_public = (0.0, None)

def classify(text):
    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return "invalid"
    if ip.is_loopback: return "loopback"
    if ip.is_link_local: return "link-local"
    if ip.version == 4 and ip in CGNAT: return "shared (CGNAT or VPN)"
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved: return "reserved"
    return "public" if ip.is_global else "private"

def interfaces():
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        ips = [a.address.split("%")[0] for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)]
        ips = [i for i in ips if classify(i) not in ("loopback", "link-local", "invalid")]
        if ips:
            out.append({"name": name, "addresses": sorted(ips), "scopes": sorted({classify(i) for i in ips})})
    return out

def system_servers():
    try:
        run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
                             capture_output=True, text=True, timeout=15, check=True)
        data = json.loads(run.stdout)
        clean = lambda v: sorted({x for x in v if x not in ("0.0.0.0", "::") and classify(x) != "invalid"
                                  and not x.lower().startswith("fec0:")})
        return {"gateways": clean(data["gateways"]), "dns": clean(data["dns"])}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return {"gateways": [], "dns": []}

def public_ip():
    """Cached for 10 minutes. None means unknown."""
    global _public
    if time.monotonic() - _public[0] < 600 and _public[1]:
        return _public[1]
    for url in PUBLIC_SERVICES:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                text = r.read(64).decode().strip()
            if classify(text) == "public":
                _public = (time.monotonic(), text)
                return text
        except (OSError, UnicodeDecodeError):
            continue
    return None

def record(current, db=None):
    """Save changes. Unknown values never count as a change."""
    with connect(db) as c:
        c.execute("CREATE TABLE IF NOT EXISTS ip_state(name TEXT PRIMARY KEY, value TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS ip_changes(ts TEXT, name TEXT, old TEXT, new TEXT)")
        for name, value in current.items():
            if not value:
                continue
            row = c.execute("SELECT value FROM ip_state WHERE name=?", (name,)).fetchone()
            if row and row["value"] != value:
                c.execute("INSERT INTO ip_changes VALUES (?,?,?,?)",
                          (datetime.now(timezone.utc).isoformat(), name, row["value"], value))
            c.execute("INSERT OR REPLACE INTO ip_state VALUES (?,?)", (name, value))
        return [dict(r) for r in c.execute("SELECT * FROM ip_changes ORDER BY ts DESC LIMIT 20")]

def snapshot():
    ifaces, public = interfaces(), public_ip()
    current = {i["name"]: ", ".join(a for a in i["addresses"] if ":" not in a) for i in ifaces}
    current["public IP"] = public
    return {"interfaces": ifaces, "public_ip": public, **system_servers(), "changes": record(current)}

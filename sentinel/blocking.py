"""Manual, expiring IP blocks. The API only requests; the elevated collector applies."""
import hashlib, ipaddress, subprocess, time
from . import ps
from .core import connect
from .netinfo import CGNAT, interfaces, system_servers

HEAD = "$ErrorActionPreference='Stop';"
# Each block is two rules, so the address can neither reach this laptop nor be contacted by it.
BLOCK = HEAD + """
foreach($way in 'Inbound','Outbound'){
 $name=$env:DS_NAME; if($way -eq 'Outbound'){$name+='-Out'}
 if(-not(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)){
  New-NetFirewallRule -Name $name -DisplayName "Digital Sentinel $env:DS_IP $way" -Group DigitalSentinel -Direction $way -Action Block -RemoteAddress $env:DS_IP | Out-Null}
 $r=Get-NetFirewallRule -PolicyStore ActiveStore -Name $name
 if("$($r.Enabled)" -ne 'True' -or "$($r.Action)" -ne 'Block' -or "$($r.Direction)" -ne $way){throw "$way rule is not active"}
 $seen=($r | Get-NetFirewallAddressFilter).RemoteAddress
 if($way -eq 'Inbound'){$first=$seen}elseif("$seen" -ne "$first"){throw 'The two rules do not match'}
}
$first
"""
UNBLOCK = HEAD + """
foreach($name in $env:DS_NAME,"$env:DS_NAME-Out"){
 Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
 if(Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue){throw 'Rule still present'}
}
"""

def check(text):
    """Return the canonical address, or raise ValueError saying why it is refused."""
    if "%" in text or "/" in text:
        raise ValueError("Enter one plain IP address")
    ip = ipaddress.ip_address(text.strip())
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved \
            or getattr(ip, "ipv4_mapped", None):
        raise ValueError("Local or special addresses cannot be blocked")
    if ip.version == 4 and (ip in CGNAT or str(ip).endswith(".255")):
        raise ValueError("Shared, VPN or broadcast addresses cannot be blocked")
    servers = system_servers()
    if not servers["gateways"] or not servers["dns"]:
        raise ValueError("Cannot read your gateway and DNS, so blocking is refused")
    own = [a for i in interfaces() for a in i["addresses"]]
    protected = {ipaddress.ip_address(a.split("%")[0]) for a in own + servers["gateways"] + servers["dns"]}
    if ip in protected:
        raise ValueError("This is your own device, gateway or DNS server")
    return str(ip)

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS blocks(ip TEXT PRIMARY KEY, status TEXT, minutes INT, until REAL, detail TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS block_log(ts REAL, ip TEXT, result TEXT)")

def log(c, ip, result):
    c.execute("INSERT INTO block_log VALUES (?,?,?)", (time.time(), ip, result))

def request_block(text, minutes, db=None):
    ip = check(text)
    with connect(db) as c:
        setup(c)
        row = c.execute("SELECT status FROM blocks WHERE ip=?", (ip,)).fetchone()
        if row and row["status"] in ("pending", "active", "remove"):
            raise ValueError("That address already has a block")
        c.execute("INSERT OR REPLACE INTO blocks VALUES (?,'pending',?,?,'')", (ip, minutes, time.time() + 300))
        log(c, ip, f"block requested for {minutes} min")

def request_unblock(ip, db=None):
    with connect(db) as c:
        setup(c)
        if c.execute("UPDATE blocks SET status='remove' WHERE ip=? AND status IN ('pending','active')", (ip,)).rowcount:
            log(c, ip, "unblock requested")

def listing(db=None):
    with connect(db) as c:
        setup(c)
        return [dict(r) for r in c.execute("SELECT * FROM blocks ORDER BY until DESC")]

def history(ip, db=None):
    with connect(db) as c:
        setup(c)
        return [dict(r) for r in c.execute("SELECT ts, result FROM block_log WHERE ip=? ORDER BY ts", (ip,))]

def powershell(script, ip):
    name = "DigitalSentinel-" + hashlib.sha256(ip.encode()).hexdigest()[:16]
    return ps.run(script, {"DS_IP": ip, "DS_NAME": name}, timeout=30)

def process(db=None, run=powershell):
    """Apply pending requests and remove expired or unwanted rules."""
    for b in listing(db):
        ip, status, now = b["ip"], b["status"], time.time()
        until, detail = b["until"], ""
        try:
            if status == "pending" and now > until:
                status, detail = "failed", "Request expired before the collector saw it"
            elif status == "pending":
                applied = run(BLOCK, check(ip)).split("/")[0]
                if ipaddress.ip_address(applied) != ipaddress.ip_address(ip):
                    raise RuntimeError("Windows rule does not match the address")
                status, until = "active", now + b["minutes"] * 60
            elif status == "remove" or (status == "active" and now > until):
                status = "remove"
                run(UNBLOCK, ip)
                status = "removed"
            else:
                continue
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
            detail = str(e)[:200]
            if status == "pending":
                status = "remove"  # clean up anything half created
        with connect(db) as c:
            c.execute("UPDATE blocks SET status=?, until=?, detail=? WHERE ip=?", (status, until, detail, ip))
            if status != b["status"] or detail != b["detail"]:
                log(c, ip, f"{status} {detail}".strip())

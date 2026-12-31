"""Report which programs are listening. Read-only: nothing is closed or changed."""
import ipaddress, socket
import psutil

# port: (attention, what it is, suggested check)
KNOWN = {
    22: ("High", "SSH remote login", "Stop the SSH server if you do not use it"),
    135: ("Medium", "Windows RPC", "Needed by Windows. Keep it blocked from untrusted networks"),
    139: ("Medium", "NetBIOS file sharing", "Turn off file sharing if you do not use it"),
    445: ("High", "Windows file sharing (SMB)", "Turn off file sharing on public networks"),
    902: ("Medium", "Usually VMware authentication", "Check whether you need remote VMware access"),
    912: ("Medium", "Usually VMware authentication", "Check whether you need remote VMware access"),
    3389: ("High", "Remote Desktop", "Turn off Remote Desktop if you do not use it"),
    5355: ("Medium", "LLMNR name lookup", "Consider disabling LLMNR"),
    5985: ("High", "Windows remote management", "Turn off WinRM if you do not use it"),
}

def program(pid):
    try:
        return psutil.Process(pid).name() if pid else "unknown"
    except (psutil.Error, ValueError):
        return "unknown"

def audit(connections=None, name=program):
    connections = psutil.net_connections("inet") if connections is None else connections
    found = {}
    for c in connections:
        tcp = c.type == socket.SOCK_STREAM
        if not c.laddr or (tcp and c.status != psutil.CONN_LISTEN):
            continue
        ip, port = ipaddress.ip_address(c.laddr.ip.split("%")[0]), c.laddr.port
        if not tcp and (c.raddr or port >= 49152):
            continue  # ordinary outgoing UDP sockets
        reach = "this laptop only" if ip.is_loopback else "all networks" if ip.is_unspecified else "one network"
        attention, what, advice = KNOWN.get(port, ("-", "-", "-"))
        program_name = name(c.pid)
        if port == 443 and program_name.lower() == "vmware-hostd.exe":
            attention, what, advice = "Medium", "VMware VM sharing", "Turn off VM sharing if you do not use it"
        if ip.is_loopback:
            attention, advice = "-", "-"
        key = ("TCP" if tcp else "UDP", port, program_name, reach)
        found[key] = dict(zip(("protocol", "port", "program", "reach"), key),
                          attention=attention, what=what, advice=advice)
    order = {"High": 0, "Medium": 1, "-": 2}
    return sorted(found.values(), key=lambda r: (order[r["attention"]], r["reach"] == "this laptop only", r["port"]))

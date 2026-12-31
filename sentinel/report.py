"""Turn stored evidence about one source into a Markdown incident report."""
import ipaddress
from datetime import datetime, timedelta
from .detect import is_probe


def local(value):
    """Format an ISO timestamp or a Unix time in the laptop's own time zone."""
    when = datetime.fromisoformat(value) if isinstance(value, str) else datetime.fromtimestamp(value).astimezone()
    return when.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def scan_events(alert, events, minutes=10):
    """Only the probes around the alert, not the source's unrelated traffic."""
    centre, reach = datetime.fromisoformat(alert["time"]), timedelta(minutes=minutes)
    return sorted((e for e in events if e["src_ip"] == alert["src_ip"] and is_probe(e)
                   and abs(datetime.fromisoformat(e["ts"]) - centre) <= reach), key=lambda e: e["ts"])


def build(alert, events, servers, listening=(), reputation=None, responses=()):
    ip = alert["src_ip"]
    seen = scan_events(alert, events)
    ports = sorted({(e["protocol"], e["dst_port"]) for e in seen})
    allowed = sum(e["action"] == "ALLOW" for e in seen)
    public = ipaddress.ip_address(ip).is_global
    technique = ("T1595 Active Scanning (Reconnaissance)" if public
                 else "T1046 Network Service Discovery (Discovery)")

    actions = ["Confirm whether this device and activity are expected or authorised."]
    if ip in servers["gateways"] or ip in servers["dns"]:
        actions.append("Do NOT block: this address is currently your gateway or DNS server.")
    elif allowed:
        actions.append("Some traffic was allowed. Check the program behind that port and consider a temporary block.")
    else:
        actions.append("All logged attempts were dropped. Consider a temporary block only if they continue.")
    actions.append("Turn off any targeted service that you do not need.")

    programs = {(r["protocol"], r["port"]): r["program"] for r in listening if r["reach"] != "this laptop only"}
    if reputation:
        rep = f"AbuseIPDB score {reputation['score']}/100, checked {local(reputation['checked'])}"
    elif public:
        rep = "Not checked. Use the Reputation section of the dashboard, then create this report again."
    else:
        rep = "Not applicable: this is not a public address."

    out = [f"# Incident report: possible port scan from {ip}", "",
           f"Created {datetime.now().astimezone():%Y-%m-%d %H:%M} (laptop time)", "",
           "## Summary", "",
           f"- Severity: {alert['severity']} (score {alert['score']} of 100)",
           f"- Confidence: {alert['confidence']}",
           f"- First attempt: {local(seen[0]['ts'])}",
           f"- Last attempt: {local(seen[-1]['ts'])}",
           f"- Attempts logged: {len(seen)} ({allowed} allowed, {len(seen) - allowed} dropped)", "",
           "## Why it was flagged", ""]
    out += [f"- {why}" for why in alert["why"]]
    out += ["", "## Targeted ports", "", "| Port | Protocol | Program listening when this report was created |", "|---|---|---|"]
    out += [f"| {port} | {proto} | {programs.get((proto, port), 'none found')} |" for proto, port in ports]
    out += ["", "## Source reputation", "", rep, "",
            "## Response taken", ""]
    out += [f"- {local(r['ts'])}: {r['result']}" for r in responses] or ["No block has been requested for this address."]
    out += ["", "## Recommended actions", ""]
    out += [f"{n}. {action}" for n, action in enumerate(actions, 1)]
    out += ["", "## Framework mapping", "",
            f"- MITRE ATT&CK: {technique}. Inferred from the traffic pattern.",
            "- NIST CSF 2.0: DE.CM-01 (networks are monitored) and DE.AE-02 (adverse events are analysed).", "",
            "## Timeline", "", "| Time | Protocol | Port | Action |", "|---|---|---|---|"]
    out += [f"| {local(e['ts'])} | {e['protocol']} | {e['dst_port']} | {e['action']} |" for e in seen[:100]]
    if len(seen) > 100:
        out += ["", f"{len(seen) - 100} more attempts are not shown."]
    out += ["", "## Limitations", "",
            "- Evidence comes from the Windows Firewall log on this laptop, which does not record every attempt.",
            "- A source address can be shared or faked and does not identify a person.", "",
            "## Analyst notes", "", "_Write your conclusion here._", ""]
    return "\n".join(out)

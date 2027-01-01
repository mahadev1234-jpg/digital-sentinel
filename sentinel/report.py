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


def build_logons(alert, failures, servers, reputation=None, responses=()):
    src, centre = alert["src_ip"], datetime.fromisoformat(alert["time"])
    seen = sorted((f for f in failures if f["src_ip"] == src
                   and abs(datetime.fromisoformat(f["ts"]) - centre) <= timedelta(minutes=30)), key=lambda f: f["ts"])
    is_local = src == "this laptop"
    actions = ["Ask whether you or someone you know mistyped a password at these times.",
               "If nobody did, change the password of the targeted account and turn on Windows Hello."]
    if is_local:
        actions.append("No address can be blocked, because the attempts were made on this laptop.")
    elif src in servers["gateways"] or src in servers["dns"]:
        actions.append("Do NOT block: this address is currently your gateway or DNS server.")
    else:
        actions.append("If the attempts continue, block the address and turn off file sharing and Remote Desktop.")
    rep = (f"AbuseIPDB score {reputation['score']}/100, checked {local(reputation['checked'])}" if reputation
           else "No stored result.")
    out = [f"# Incident report: repeated failed logons from {src}", "",
           f"Created {datetime.now().astimezone():%Y-%m-%d %H:%M} (laptop time)", "",
           "## Summary", "",
           f"- Severity: {alert['severity']} (score {alert['score']} of 100)",
           f"- Confidence: {alert['confidence']}",
           f"- First attempt: {local(seen[0]['ts'])}",
           f"- Last attempt: {local(seen[-1]['ts'])}",
           f"- Failed logons: {len(seen)}", "",
           "## Why it was flagged", ""]
    out += [f"- {why}" for why in alert["why"]]
    out += ["", "## Source reputation", "", rep, "", "## Response taken", ""]
    out += [f"- {local(r['ts'])}: {r['result']}" for r in responses] or ["No block has been requested for this source."]
    out += ["", "## Recommended actions", ""]
    out += [f"{n}. {action}" for n, action in enumerate(actions, 1)]
    out += ["", "## Framework mapping", "",
            "- MITRE ATT&CK: T1110 Brute Force (Credential Access). Inferred, because mistyped passwords look the same.",
            "- NIST CSF 2.0: DE.CM-03 (user activity is monitored) and DE.AE-02 (adverse events are analysed).", "",
            "## Timeline", "", "| Time | Account | How | Reason |", "|---|---|---|---|"]
    out += [f"| {local(f['ts'])} | {f['account']} | {f['kind']} | {f['reason']} |" for f in seen[:100]]
    if len(seen) > 100:
        out += ["", f"{len(seen) - 100} more attempts are not shown."]
    out += ["", "## Limitations", "",
            "- Evidence comes from Windows Security event 4625. Some failures, such as a wrong PIN, may not appear.",
            "- Unrecognised account names are not stored, because people sometimes type a password there.", "",
            "## Analyst notes", "", "_Write your conclusion here._", ""]
    return "\n".join(out)


def simple(title, alert, mapping, nist, body, actions, responses, limits):
    """The parts that every incident report shares."""
    out = [f"# Incident report: {title}", "", f"Created {datetime.now().astimezone():%Y-%m-%d %H:%M} (laptop time)", "",
           "## Summary", "", f"- Severity: {alert['severity']} (score {alert['score']} of 100)",
           f"- Confidence: {alert['confidence']}", f"- Source: {alert['src_ip']}", f"- Time: {local(alert['time'])}", "",
           "## Why it was flagged", "", *[f"- {w}" for w in alert["why"]], "", *body, "",
           "## Response taken", ""]
    out += [f"- {local(r['ts'])}: {r['result']}" for r in responses] or ["No block has been requested."]
    out += ["", "## Recommended actions", "", *[f"{n}. {a}" for n, a in enumerate(actions, 1)], "",
            "## Framework mapping", "", f"- MITRE ATT&CK v19: {mapping}. Inferred from one kind of record.", f"- NIST CSF 2.0: {nist}", "",
            "## Limitations", "", *[f"- {text}" for text in limits], "",
            "## Analyst notes", "", "_Write your conclusion here._", ""]
    return "\n".join(out)


def build_signs(alert, rows, kind, servers, responses=()):
    _, mapping, first = kind
    body = ["## What Windows recorded", "", "| Time | Detail |", "|---|---|", *[f"| {local(r['ts'])} | {r['detail']} |" for r in rows[:100]]]
    actions = [first, "Check what else happened around the same time on the Incidents and Event log pages."]
    if alert["src_ip"] in servers["gateways"] or alert["src_ip"] in servers["dns"]:
        actions.append("Do NOT block: this address is currently your gateway or DNS server.")
    elif alert["src_ip"] != "this laptop":
        actions.append("If you do not recognise the device, block its address and change your Windows password.")
    actions.append("If you cannot explain it, follow part C of RECOVERY_PLAN.md.")
    return simple(f"{alert['kind'].lower()} on this laptop", alert, mapping,
                  "DE.CM-03 (user activity is monitored) and DE.AE-02 (adverse events are analysed)", body, actions, responses,
                  ["The record shows what happened, not why. Normal maintenance can look the same.",
                   "An attacker with administrator rights could turn off or change these records."])


def build_outgoing(alert, rows, responses=()):
    body = ["## Programs that contacted it", "", "| Program | Port | First seen | Last seen |", "|---|---|---|---|",
            *[f"| {r['program']} | {r['port']} | {local(r['first'])} | {local(r['last'])} |" for r in rows[:50]], "",
            f"AbuseIPDB score {rows[0]['score']}/100. Network: {str(rows[0]['isp'] or 'unknown').replace('|', ' ')}"]
    return simple(f"contact with a reported address, {alert['src_ip']}", alert, "T1071 Application Layer Protocol (Command and Control)",
                  "DE.CM-01 (networks are monitored) and DE.AE-02 (adverse events are analysed)", body,
                  ["Check whether you recognise the program and installed it yourself.",
                   "Run a full Microsoft Defender scan if you do not.",
                   "Block the address on the Defend page. This stops contact in both directions, and may break the program."],
                  responses, ["Many websites and programs can share one address, so a good program can contact a reported one.",
                              "Connections are sampled every 10 seconds, so short ones can be missed."])


def build_device(alert, found, responses=()):
    body = ["## Device", "", "| Network | Hardware address | First seen | Last seen |", "|---|---|---|---|",
            *[f"| {d['network_name']} | {d['mac']} | {local(d['first'])} | {local(d['last'])} |" for d in found]]
    return simple(f"new device {alert['src_ip']} on a watched network", alert, "T1200 Hardware Additions (Initial Access)",
                  "ID.AM-01 (hardware is inventoried) and DE.CM-01 (networks are monitored)", body,
                  ["Ask the people at home whether it is theirs. Most new devices are a phone, a TV or a guest.",
                   "If it is known, give it a name on the Investigate page. This closes the alert.",
                   "If nobody knows it, change the Wi-Fi password and check the router's list of connected devices."],
                  responses, ["Only devices that this laptop has noticed are listed. The router has the full list.",
                              "Phones can change their hardware address, so a known phone can look new."])

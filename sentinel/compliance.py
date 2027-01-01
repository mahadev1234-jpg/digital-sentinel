"""Map what this tool really does to NIST CSF 2.0 outcomes, using stored evidence.

Status meanings
  Supported    the tool does this on this laptop, and there is evidence of it
  Partial      only part of the outcome is met, even when everything works
  No evidence  the feature exists, but there is no (recent) proof that it was used
  Gap          not done by this tool
"""
import time
from datetime import datetime, timedelta, timezone
from . import policy
from .core import connect

ORDER = ("Supported", "Partial", "No evidence", "Gap")
FUNCTIONS = {"GV": "Govern", "ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover"}

# Outcomes this tool does not cover: id, outcome in plain words, why, next step
GAPS = [
    ("PR.DS-01", "Stored data is protected", "The database is not encrypted by this tool",
     "Turn on Windows device encryption or BitLocker, if available"),
]

def count(c, table, where="1=1", args=()):
    """Rows in a table that may not exist yet. Table names come only from this file."""
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
        return 0
    return c.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", args).fetchone()[0]

def assess(incidents, listening, db=None):
    day = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    with connect(db) as c:
        events = count(c, "events", "ts>=?", (day,))
        dropped = count(c, "events", "ts>=? AND action='DROP' AND path='RECEIVE'", (day,))
        users = count(c, "users")
        lookups = count(c, "intel")
        exposure = count(c, "exposure")
        failures = count(c, "logons", "ts>=?", (day,))
        watching = count(c, "logon_state", "checked>=?", (time.time() - 86400,)) and count(c, "signs_state", "checked>=?", (time.time() - 86400,))
        backed_up = count(c, "backup_log", "action='backup' AND ok=1 AND ts>=?", (time.time() - 7 * 86400,))
        tested = count(c, "backup_log", "action='restore test' AND ok=1 AND ts>=?", (time.time() - 30 * 86400,))
        on_watch = "network IN (SELECT id FROM networks WHERE watched IS NOT NULL)"
        listed = count(c, "devices", on_watch)
        unknown = count(c, "devices", on_watch + " AND known=0")
        blocked = count(c, "block_log", "result='active'")
    flagged = sum(r["attention"] != "-" for r in listening)
    rows = []

    def add(code, outcome, best, proven, evidence, step):
        rows.append({"id": code, "outcome": outcome, "status": best if proven else "No evidence",
                     "evidence": evidence, "next": step})

    rules = policy.status(db)
    problem = ("No written policy" if not rules["version"] else "The policy is written but not approved" if not rules["approved"]
               else "No weekly review recorded in the last 7 days" if not rules["review_ok"] else "")
    add("GV.PO-01", "A cybersecurity policy is set and followed", "Partial", not problem,
        problem or f"Policy {rules['version']} approved, and the weekly review is up to date",
        "Keep a regular record of weekly reviews" if not problem else "Approve the policy and record a review")
    add("PR.DS-11", "Backups are made and tested", "Partial", backed_up and tested,
        "Backup in the last 7 days and a restore test in the last 30" if backed_up and tested
        else "Needs a backup in the last 7 days and a restore test in the last 30",
        "Keep a second copy on a USB drive")
    plan = (policy.FILE.parent / "RECOVERY_PLAN.md").exists()
    add("RC.RP-01", "Recovery plans are carried out after an incident", "Partial", plan and tested,
        "Recovery plan written and a restore test passed" if plan and tested
        else "Needs a recovery plan and a restore test in the last 30 days", "Practise a full recovery once")
    add("ID.AM-01", "Hardware is inventoried", "Partial", listed and not unknown,
        f"{listed} devices listed on watched networks, {unknown} not reviewed" if listed else "No network is being watched for new devices",
        "Name every device on the Investigate page")
    add("ID.AM-02", "Software and services are inventoried", "Partial", listening,
        f"{len(listening)} listening ports found now", "Installed software is not listed yet")
    add("ID.RA-01", "Weaknesses are found and recorded", "Partial", listening or exposure,
        f"{flagged} listening ports flagged, {exposure} public exposure results stored",
        "Record a decision for each flagged port")
    add("ID.RA-02", "Threat intelligence is received", "Partial", lookups,
        f"{lookups} AbuseIPDB results stored", "Check public addresses automatically when an alert is raised")
    add("PR.AA-03", "Users are authenticated", "Partial", users,
        "Dashboard login with Argon2 and lockout" if users else "No account created", "Add a second factor")
    add("PR.PS-04", "Logs are produced for monitoring", "Supported", events,
        f"{events} firewall events collected in 24 hours", "Keep the collector running" if events else "Start the collector")
    add("PR.IR-01", "Networks are protected from unauthorised access", "Partial", dropped,
        f"{dropped} incoming events dropped by the firewall in 24 hours", "Turn off flagged services you do not need")
    add("DE.CM-01", "Networks are monitored", "Supported", events,
        f"{events} firewall events collected in 24 hours", "Keep the collector running")
    add("DE.AE-02", "Suspicious events are analysed", "Partial", incidents,
        f"{len(incidents)} alerts scored in 30 days", "Add more kinds of detection")
    add("DE.AE-03", "Information from several sources is correlated", "Partial", events and watching,
        "Firewall events and failed logons are compared by address" if events and watching
        else "Needs recent firewall events and logon checks", "Add more sources, such as Sysmon")
    add("DE.CM-03", "User activity is monitored", "Partial", watching,
        f"Sign-ins, accounts and services are watched. {failures} failed logons in 24 hours" if watching else "The Windows logs were not read in 24 hours",
        "Also watch changes to important files")
    add("RS.AN-03", "Incidents are investigated", "Partial", incidents,
        f"{len(incidents)} incident reports available", "Complete the analyst notes in each report")
    add("RS.MI-01", "Incidents are contained", "Partial", blocked,
        f"{blocked} blocks applied and verified", "Blocking is manual and needs the collector running")
    rows += [{"id": i, "outcome": o, "status": "Gap", "evidence": why, "next": step} for i, o, why, step in GAPS]
    codes = list(FUNCTIONS)
    rows.sort(key=lambda r: (codes.index(r["id"][:2]), r["id"]))
    for r in rows:
        r["function"] = FUNCTIONS[r["id"][:2]]
    return {"summary": {s: sum(r["status"] == s for r in rows) for s in ORDER}, "rows": rows}

def markdown(result):
    out = ["# Digital Sentinel: NIST CSF 2.0 self-assessment", "",
           f"Created {datetime.now().astimezone():%Y-%m-%d %H:%M} (laptop time)", "",
           "Scope: one Windows laptop. This is a self-assessment of selected outcomes, not a certification or an audit.", "",
           "## Summary", ""]
    out += [f"- {status}: {n}" for status, n in result["summary"].items()]
    out += ["", "## Assessment", "", "| Function | Outcome | Status | Evidence or reason | Next step |", "|---|---|---|---|---|"]
    out += [f"| {r['function']} | {r['id']}: {r['outcome']} | {r['status']} | {r['evidence']} | {r['next']} |"
            for r in result["rows"]]
    out += ["", "## Status meanings", "",
            "- Supported: the tool does this on this laptop, with evidence.",
            "- Partial: only part of the outcome is met.",
            "- No evidence: the feature exists, but there is no (recent) proof of use.",
            "- Gap: not done by this tool.", "",
            f"Only {len(result['rows'])} outcomes are assessed. The framework has more, and outcome wording is simplified.",
            "Official text: NIST CSWP 29, https://doi.org/10.6028/NIST.CSWP.29", ""]
    return "\n".join(out)

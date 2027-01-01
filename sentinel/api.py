import getpass, ipaddress, socket, threading, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import psutil
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import auth as accounts, backup, compliance, core, devices, exposure, logons, notify, outgoing, policy, profile, report, signs
from .blocking import history as block_history, listing, request_block, request_unblock
from .core import connect
from .detect import alerts
from . import intel
from .intel import cached, enrich, lookup
from .netinfo import snapshot, system_servers
from .stats import summarise
from .surface import audit

app = FastAPI(title="Digital Sentinel", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

def auth(x_sentinel: str = Header(""), sentinel_session: str = Cookie("")):
    # The custom header stops other websites from using the cookie.
    if x_sentinel != "1" or not accounts.valid(sentinel_session):
        raise HTTPException(401, "Sign in first")

class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)

@app.post("/api/login")
def sign_in(body: Login, response: Response, x_sentinel: str = Header("")):
    token = accounts.login(body.username, body.password) if x_sentinel == "1" else None
    if not token:
        raise HTTPException(401, "Wrong username or password, or too many attempts. Wait 15 minutes after 5 failures.")
    response.set_cookie("sentinel_session", token, max_age=accounts.SESSION, httponly=True, samesite="strict")

@app.post("/api/logout", dependencies=[Depends(auth)])
def sign_out(response: Response, sentinel_session: str = Cookie("")):
    accounts.logout(sentinel_session)
    response.delete_cookie("sentinel_session")

class Remember:
    """Keep a slow result for a few seconds. Requests that arrive together wait for one calculation."""
    def __init__(self, seconds, work):
        self.seconds, self.work, self.lock, self.saved = seconds, work, threading.Lock(), None

    def __call__(self):
        with self.lock:
            if not self.saved or self.saved[0] != core.DB or time.monotonic() > self.saved[1]:
                value = self.work()
                self.saved = (core.DB, time.monotonic() + self.seconds, value)
            return self.saved[2]

    def clear(self):
        with self.lock:
            self.saved = None

def read_addresses():
    return {ipaddress.ip_address(a.address.split("%")[0])
            for addrs in psutil.net_if_addrs().values() for a in addrs
            if a.family in (socket.AF_INET, socket.AF_INET6)}

own_addresses = Remember(10, read_addresses)

def external(since):
    """Inbound events since an ISO time that did not come from this laptop itself, newest first."""
    with connect() as c:
        rows = c.execute("SELECT ts, action, protocol, src_ip, dst_ip, dst_port, tcpflags, path FROM events"
                         " WHERE ts>=? AND path='RECEIVE' ORDER BY ts DESC", (since,)).fetchall()
    own, outside = own_addresses(), {}
    for text in {r["src_ip"] for r in rows}:   # check each address once, not once per event
        src = ipaddress.ip_address(text)
        outside[text] = not (src.is_loopback or src in own)
    return [dict(r) for r in rows if outside[r["src_ip"]]]

def failed_logons(since):
    return logons.recent(since, {str(a) for a in own_addresses()})

def break_in_signs(since, failures):
    return signs.recent(since, failures, {str(a) for a in own_addresses()})

def find_alerts(inbound, failures, since):
    """Everything worth reviewing, most serious first. Failed logons are compared with the scans."""
    scans = alerts(inbound)
    found = enrich(scans + logons.alerts(failures, scans))
    found += signs.alerts(break_in_signs(since, failures)) + outgoing.alerts(outgoing.recent(since)) + devices.alerts(since)
    return sorted(found, key=lambda a: -a["score"])

@app.get("/")
def page():
    return FileResponse(Path(__file__).with_name("dashboard.html"), headers={"Cache-Control": "no-store"})

def day_alerts():
    """Alerts from the last 24 hours and the collector's last check, for notifications."""
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    return find_alerts(external(since), failed_logons(since), since), logons.state()["checked"]

@app.post("/api/notify/test", dependencies=[Depends(auth)])
def notify_test():
    try:
        notify.send("Test notification", "Digital Sentinel can reach you.")
    except Exception as e:
        raise HTTPException(500, f"Windows did not show it: {str(e)[:150]}")

def private_names():
    """Words that Hide addresses should also cover."""
    networks = devices.listing()
    names = {getpass.getuser(), socket.gethostname()} | {n["name"] for n in networks} | {d["name"] for n in networks for d in n["devices"]}
    return sorted((n for n in names if len(n) > 2 and n not in ("Router", "Unnamed network")), key=len, reverse=True)

@app.get("/api/overview", dependencies=[Depends(auth)])
def overview():
    now = datetime.now(timezone.utc)
    since = (now - timedelta(hours=24)).isoformat()
    inbound = external(since)
    return {"inbound": len(inbound), "sources": len({r["src_ip"] for r in inbound}),
            "blocked": sum(r["action"] == "DROP" for r in inbound),
            "alerts": find_alerts(inbound, failed_logons(since), since), "recent": inbound[:100],
            "collector": logons.state()["checked"], "names": private_names(), **summarise(inbound, now)}

@app.get("/api/network", dependencies=[Depends(auth)])
def network():
    return snapshot()

class Block(BaseModel):
    ip: str = Field(max_length=45)
    minutes: int = Field(ge=1, le=1440)

@app.get("/api/blocks", dependencies=[Depends(auth)])
def blocks():
    return listing()

@app.post("/api/blocks", dependencies=[Depends(auth)])
def block(body: Block):
    try:
        request_block(body.ip, body.minutes)
    except ValueError as e:
        raise HTTPException(400, str(e))

@app.delete("/api/blocks", dependencies=[Depends(auth)])
def unblock(ip: str):
    request_unblock(ip)

@app.get("/api/reputation", dependencies=[Depends(auth)])
def reputation(ip: str):
    try:
        return lookup(ip)
    except ValueError:
        raise HTTPException(400, "Not a valid IP address")
    finally:
        recent_history.clear()   # a new score can change an alert

@app.get("/api/exposure", dependencies=[Depends(auth)])
def public_exposure():
    return exposure.lookup()

@app.get("/api/surface", dependencies=[Depends(auth)])
def surface():
    return audit()

def read_history():
    """External events, failed logons and alerts from the last 30 days."""
    since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    events, failures = external(since), failed_logons(since)
    return events, failures, find_alerts(events, failures, since)

recent_history = Remember(15, read_history)
servers = Remember(60, system_servers)   # for reports only. Blocking always reads the current gateway and DNS.

@app.get("/api/logons", dependencies=[Depends(auth)])
def logon_view():
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    rows = failed_logons(since)
    return {**logons.state(), "total": len(rows), "recent": rows[:50]}

@app.get("/api/signs", dependencies=[Depends(auth)])
def signs_view():
    since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
    rows = [r for r in break_in_signs(since, failed_logons(since)) if r["kind"] != "Sign-in"]
    return {**signs.state(), "recent": rows[:100]}

class Switch(BaseModel):
    on: bool

@app.get("/api/outgoing", dependencies=[Depends(auth)])
def outgoing_view():
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    rows = outgoing.recent(since)
    programs = {}
    for r in rows:
        p = programs.setdefault(r["program"], {"program": r["program"], "addresses": set(), "last": r["last"], "checked": set(), "worst": None, "ip": None})
        p["addresses"].add(r["ip"])
        if r["score"] is not None:
            p["checked"].add(r["ip"])
            if p["worst"] is None or r["score"] > p["worst"]:
                p["worst"], p["ip"] = r["score"], r["ip"]
    return {"auto": outgoing.automatic(),
            "programs": [{**p, "addresses": len(p["addresses"]), "checked": len(p["checked"])} for p in programs.values()]}

@app.post("/api/outgoing/auto", dependencies=[Depends(auth)])
def outgoing_auto(body: Switch):
    return {"auto": outgoing.automatic(turn=body.on)}

@app.get("/api/incidents", dependencies=[Depends(auth)])
def incidents():
    return recent_history()[2]

@app.get("/api/report", dependencies=[Depends(auth)], response_class=PlainTextResponse)
def incident_report(ip: str, kind: str = "Port scan"):
    find = lambda: next((a for a in recent_history()[2] if a["src_ip"] == ip and a["kind"] == kind), None)
    alert = find()
    if not alert:   # it may be newer than the remembered result
        recent_history.clear()
        alert = find()
    if not alert:
        raise HTTPException(404, "No such incident in the last 30 days")
    events, failures, _ = recent_history()
    if kind == "Failed logons":
        return report.build_logons(alert, failures, servers(), cached(ip), block_history(ip))
    since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    if kind in signs.KINDS:
        rows = [r for r in break_in_signs(since, failures) if r["kind"] == kind and r["src_ip"] == ip]
        return report.build_signs(alert, rows, signs.KINDS[kind], servers(), block_history(ip))
    if kind == devices.KIND:
        return report.build_device(alert, devices.find(ip), block_history(ip))
    if kind == outgoing.KIND:
        return report.build_outgoing(alert, [r for r in outgoing.recent(since) if r["ip"] == ip], block_history(ip))
    return report.build(alert, events, servers(), audit(), cached(ip), block_history(ip))

@app.get("/api/compliance", dependencies=[Depends(auth)])
def compliance_view():
    result = compliance.assess(recent_history()[2], audit())
    return {**result, "markdown": compliance.markdown(result)}

class Review(BaseModel):
    note: str = Field("", max_length=300)

@app.get("/api/policy", dependencies=[Depends(auth)])
def policy_view():
    return policy.status()

@app.post("/api/policy/approve", dependencies=[Depends(auth)])
def policy_approve():
    try:
        policy.approve()
    except ValueError as e:
        raise HTTPException(400, str(e))

@app.post("/api/reviews", dependencies=[Depends(auth)])
def review_done(body: Review):
    policy.review(len(recent_history()[2]), body.note)

@app.get("/api/backup", dependencies=[Depends(auth)])
def backup_view():
    return backup.status()

@app.post("/api/backup", dependencies=[Depends(auth)])
def backup_now():
    try:
        backup.create()
    except ValueError as e:
        raise HTTPException(500, str(e))

@app.post("/api/backup/test", dependencies=[Depends(auth)])
def backup_test():
    try:
        backup.test()
    except ValueError as e:
        raise HTTPException(400, str(e))

@app.get("/api/profile", dependencies=[Depends(auth)])
def address_profile(ip: str):
    try:
        found = profile.build(ip)
    except ValueError:
        raise HTTPException(400, "Not a valid IP address")
    ip, since = found["ip"], (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    block = next((b for b in listing() if b["ip"] == ip), None)
    return {**found, "alerts": [a for a in recent_history()[2] if a["src_ip"] == ip], "reputation": intel.stored(ip),
            "programs": [{k: r[k] for k in ("program", "port", "first", "last")} for r in outgoing.recent(since) if r["ip"] == ip],
            "block": block["status"] if block else None, "blocks": block_history(ip),
            "devices": devices.find(ip), "own": ip in {str(a) for a in own_addresses()}}

class Watch(BaseModel):
    network: str = Field(max_length=17)
    on: bool

class Name(BaseModel):
    network: str = Field(max_length=17)
    mac: str = Field(max_length=17)
    name: str = Field("", max_length=40)

@app.get("/api/devices", dependencies=[Depends(auth)])
def devices_view():
    return devices.listing()

@app.post("/api/devices/watch", dependencies=[Depends(auth)])
def devices_watch(body: Watch):
    devices.watch(body.network, body.on)
    recent_history.clear()

@app.post("/api/devices/name", dependencies=[Depends(auth)])
def devices_name(body: Name):
    devices.rename(body.network, body.mac, body.name)
    recent_history.clear()

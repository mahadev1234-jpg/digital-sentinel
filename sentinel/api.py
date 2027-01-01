import ipaddress, socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
import psutil
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import auth as accounts, backup, compliance, exposure, logons, notify, policy, report
from .blocking import history as block_history, listing, request_block, request_unblock
from .core import connect
from .detect import alerts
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

def own_addresses():
    return {ipaddress.ip_address(a.address.split("%")[0])
            for addrs in psutil.net_if_addrs().values() for a in addrs
            if a.family in (socket.AF_INET, socket.AF_INET6)}

def external(rows):
    """Inbound events that did not come from this laptop itself."""
    own = own_addresses()
    for r in rows:
        src = ipaddress.ip_address(r["src_ip"])
        if r["path"] == "RECEIVE" and not (src.is_loopback or src in own):
            yield r

def failed_logons(since):
    return logons.recent(since, {str(a) for a in own_addresses()})

def find_alerts(inbound, failures):
    """Scan alerts plus failed logon alerts, which are compared with the scans."""
    scans = alerts(inbound)
    return sorted(enrich(scans + logons.alerts(failures, scans)), key=lambda a: -a["score"])

@app.get("/")
def page():
    return FileResponse(Path(__file__).with_name("dashboard.html"))

def day_alerts():
    """Alerts from the last 24 hours and the collector's last check, for notifications."""
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    with connect() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM events WHERE ts>=?", (since,))]
    return find_alerts(list(external(rows)), failed_logons(since)), logons.state()["checked"]

@app.post("/api/notify/test", dependencies=[Depends(auth)])
def notify_test():
    try:
        notify.send("Test notification", "Digital Sentinel can reach you.")
    except Exception as e:
        raise HTTPException(500, f"Windows did not show it: {str(e)[:150]}")

@app.get("/api/overview", dependencies=[Depends(auth)])
def overview():
    now = datetime.now(timezone.utc)
    since = (now - timedelta(hours=24)).isoformat()
    with connect() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM events WHERE ts>=? ORDER BY ts DESC", (since,))]
    inbound = list(external(rows))
    return {"inbound": len(inbound), "sources": len({r["src_ip"] for r in inbound}),
            "blocked": sum(r["action"] == "DROP" for r in inbound),
            "alerts": find_alerts(inbound, failed_logons(since)), "recent": inbound[:100],
            "collector": logons.state()["checked"], **summarise(inbound, now)}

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

@app.get("/api/exposure", dependencies=[Depends(auth)])
def public_exposure():
    return exposure.lookup()

@app.get("/api/surface", dependencies=[Depends(auth)])
def surface():
    return audit()

def recent_history():
    """External events, failed logons and alerts from the last 30 days."""
    since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    with connect() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM events WHERE ts>=?", (since,))]
    events, failures = list(external(rows)), failed_logons(since)
    return events, failures, find_alerts(events, failures)

@app.get("/api/logons", dependencies=[Depends(auth)])
def logon_view():
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    rows = failed_logons(since)
    return {**logons.state(), "total": len(rows), "recent": rows[:50]}

@app.get("/api/incidents", dependencies=[Depends(auth)])
def incidents():
    return recent_history()[2]

@app.get("/api/report", dependencies=[Depends(auth)], response_class=PlainTextResponse)
def incident_report(ip: str, kind: str = "Port scan"):
    events, failures, found = recent_history()
    alert = next((a for a in found if a["src_ip"] == ip and a["kind"] == kind), None)
    if not alert:
        raise HTTPException(404, "No such incident in the last 30 days")
    if kind == "Failed logons":
        return report.build_logons(alert, failures, system_servers(), cached(ip), block_history(ip))
    return report.build(alert, events, system_servers(), audit(), cached(ip), block_history(ip))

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

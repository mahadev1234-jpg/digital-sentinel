import ipaddress, socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
import psutil
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import auth as accounts, compliance, exposure, report
from .blocking import history as block_history, listing, request_block, request_unblock
from .core import connect
from .detect import alerts
from .intel import cached, enrich, lookup
from .netinfo import snapshot, system_servers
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

def external(rows):
    """Inbound events that did not come from this laptop itself."""
    own = {ipaddress.ip_address(a.address.split("%")[0])
           for addrs in psutil.net_if_addrs().values() for a in addrs
           if a.family in (socket.AF_INET, socket.AF_INET6)}
    for r in rows:
        src = ipaddress.ip_address(r["src_ip"])
        if r["path"] == "RECEIVE" and not (src.is_loopback or src in own):
            yield r

@app.get("/")
def page():
    return FileResponse(Path(__file__).with_name("dashboard.html"))

@app.get("/api/overview", dependencies=[Depends(auth)])
def overview():
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    with connect() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM events WHERE ts>=? ORDER BY ts DESC", (since,))]
    inbound = list(external(rows))
    return {"inbound": len(inbound), "sources": len({r["src_ip"] for r in inbound}),
            "blocked": sum(r["action"] == "DROP" for r in inbound),
            "alerts": enrich(alerts(inbound)), "recent": inbound[:100]}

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
    """External events and alerts from the last 30 days."""
    since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    with connect() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM events WHERE ts>=?", (since,))]
    events = list(external(rows))
    return events, enrich(alerts(events))

@app.get("/api/incidents", dependencies=[Depends(auth)])
def incidents():
    return recent_history()[1]

@app.get("/api/report", dependencies=[Depends(auth)], response_class=PlainTextResponse)
def incident_report(ip: str):
    events, found = recent_history()
    alert = next((a for a in found if a["src_ip"] == ip), None)
    if not alert:
        raise HTTPException(404, "No incident for that address in the last 30 days")
    return report.build(alert, events, system_servers(), audit(), cached(ip), block_history(ip))

@app.get("/api/compliance", dependencies=[Depends(auth)])
def compliance_view():
    result = compliance.assess(recent_history()[1], audit())
    return {**result, "markdown": compliance.markdown(result)}

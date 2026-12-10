import requests
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import auth
import ratelimit
import soc
import wazuh_client as wazuh
from db import User, get_db, init_db

CLIENT_NAME = auth.CLIENT_NAME
AGENT_ID = r"^[0-9]{3,6}$"
CATEGORY = r"^(threats|posture)$"
CLIENT_MIN_LEVEL = 7  # the client role never sees alerts below this level

init_db()
auth.secret()  # refuse to start if there is no signing secret

app = FastAPI(title="Yeam Ops API", version="0.4.0")


@app.exception_handler(requests.HTTPError)
async def wazuh_error(request, exc):
    code = exc.response.status_code if exc.response is not None else "unknown"
    return JSONResponse(
        status_code=502,
        content={"detail": f"Wazuh returned an error (status {code})"},
    )


class NewClient(BaseModel):
    name: str = Field(pattern=CLIENT_NAME)


@app.get("/health")
def health():
    return {"status": "ok", "service": "yeam-ops"}


@app.post("/login")
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    ukey = "u:" + form.username.lower()[:64]
    ikey = "ip:" + (request.client.host if request.client else "unknown")
    wait = ratelimit.retry_after(ukey, ikey)
    if wait:
        raise HTTPException(
            status_code=429,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )
    user = auth.authenticate(db, form.username, form.password)
    if user is None:
        ratelimit.record_failure(ukey, ikey)
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    ratelimit.clear(ukey)
    if user.totp_enabled:
        # Password was right; the second factor is still needed (see security.py /login/mfa).
        return {"mfa_required": True, "mfa_token": auth.create_token(user.username, "mfa", 5)}
    return {
        "access_token": auth.create_token(user.username),
        "token_type": "bearer",
        "role": user.role,
    }


@app.post("/token/refresh")
def token_refresh(user: User = Depends(auth.current_user)):
    """Swap a still-valid token for a fresh one (the dashboard calls this while the user is active)."""
    return {"access_token": auth.create_token(user.username), "token_type": "bearer"}


@app.get("/me")
def me(user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    return {
        "username": user.username,
        "role": user.role,
        "clients": sorted(auth.allowed_clients(user)),
        "mfa": bool(user.totp_enabled),
        "mfa_required": __import__("security").mfa_required(db, user),
    }


@app.get("/agents", dependencies=[Depends(auth.admin_only)])
def agents():
    return wazuh.list_agents()


@app.get("/alerts", dependencies=[Depends(auth.admin_only)])
def alerts(
    limit: int = Query(20, ge=1, le=100),
    min_level: int = Query(0, ge=0, le=15),
    category: str | None = Query(None, pattern=CATEGORY),
):
    return wazuh.latest_alerts(limit, min_level=min_level, category=category)


@app.get("/clients")
def clients(user: User = Depends(auth.current_user)):
    items = wazuh.list_clients()
    if user.role == "admin":
        return items
    allowed = auth.allowed_clients(user)
    return [c for c in items if c["name"] in allowed]


@app.post("/clients", status_code=201, dependencies=[Depends(auth.admin_only)])
def add_client(body: NewClient):
    wazuh.create_client(body.name)
    return {"created": body.name}


@app.get("/clients/{name}/agents")
def client_agents(name: str = Depends(auth.client_access)):
    return wazuh.client_agents(name)


@app.put(
    "/clients/{name}/agents/{agent_id}",
    dependencies=[Depends(auth.admin_only)],
)
def assign_agent(
    name: str = Path(..., pattern=CLIENT_NAME),
    agent_id: str = Path(..., pattern=AGENT_ID),
):
    wazuh.assign_agent(agent_id, name)
    return {"client": name, "agent": agent_id, "assigned": True}


@app.get("/clients/{name}/alerts")
def client_alerts(
    name: str = Depends(auth.client_access),
    limit: int = Query(20, ge=1, le=500),
    min_level: int = Query(0, ge=0, le=15),
    category: str | None = Query(None, pattern=CATEGORY),
    status: str = Query("all", pattern=r"^(all|open|ack|fp|escalated)$"),
    show_suppressed: bool = False,
    user: User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    ids = [a["id"] for a in wazuh.client_agents(name)]
    if user.role == "client":
        min_level = max(min_level, CLIENT_MIN_LEVEL)
        limit = min(limit, 100)
    # Over-fetch when filtering, so hidden alerts don't leave the page short.
    filtering = user.role != "client" and (status != "all" or not show_suppressed)
    fetch = min(500, limit * 3) if filtering else limit
    alerts = wazuh.latest_alerts(fetch, agent_ids=ids, min_level=min_level, category=category)
    if user.role == "client":
        return [wazuh.redact_for_client(a) for a in alerts]
    soc.decorate(db, name, alerts)
    return soc.filter_view(alerts, status, show_suppressed)[:limit]


# ---- Dashboard (static files) ----
import pathlib

from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


@app.middleware("http")
async def dashboard_headers(request, call_next):
    resp = await call_next(request)
    if request.url.path.startswith("/app"):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/app/")


app.mount(
    "/app",
    StaticFiles(directory=pathlib.Path(__file__).parent / "static", html=True),
    name="app",
)


@app.get("/clients/{name}/summary")
def client_summary(
    name: str = Depends(auth.client_access),
    hours: int = Query(24, ge=1, le=168),
):
    ids = [a["id"] for a in wazuh.client_agents(name)]
    return wazuh.alert_summary(ids, hours)


@app.get("/clients/{name}/status")
def client_status(name: str = Depends(auth.client_access)):
    return [
        {
            "id": a.get("id"),
            "name": a.get("name"),
            "status": a.get("status"),
            "last_seen": a.get("lastKeepAlive"),
            "os": (a.get("os") or {}).get("name"),
        }
        for a in wazuh.client_agents(name)
    ]


# ---- Respond (Shuffle) ----
import ipaddress
import logging
import time
import uuid
from collections import defaultdict, deque

import shuffle_client

log = logging.getLogger("uvicorn.error")
_recent_calls = defaultdict(deque)


class HelloRequest(BaseModel):
    client: str = Field(pattern=CLIENT_NAME)
    ip: str = Field(max_length=45)


def _responder_access(user, client):
    if user.role == "client":
        raise HTTPException(status_code=403, detail="Not allowed")
    if user.role != "admin" and client not in auth.allowed_clients(user):
        raise HTTPException(status_code=404, detail="Client not found")


def _throttle(username, limit=10, window=60):
    now = time.time()
    q = _recent_calls[username]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="Too many requests, slow down")
    q.append(now)


@app.post("/respond/hello", status_code=202)
def respond_hello(body: HelloRequest, user: User = Depends(auth.current_user)):
    _responder_access(user, body.client)
    try:
        ip = ipaddress.ip_address(body.ip)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    if not ip.is_global:
        raise HTTPException(status_code=422, detail="Only public IP addresses are accepted")
    _throttle(user.username)
    request_id = str(uuid.uuid4())
    try:
        execution_id = shuffle_client.trigger("SHUFFLE_HELLO_WEBHOOK", {
            "request_id": request_id,
            "client": body.client,
            "ip": str(ip),
            "requested_by": user.username,
        })
    except shuffle_client.ShuffleError as e:
        log.warning("shuffle trigger failed: %s", e)
        raise HTTPException(status_code=502, detail="Could not reach the automation engine")
    log.info("respond/hello user=%s client=%s ip=%s request=%s", user.username, body.client, ip, request_id)
    return {"queued": True, "request_id": request_id, "execution_id": execution_id}


# ---- Respond: IP reputation lookup (Shuffle round trip) ----
import hmac
import os

from fastapi import Header

from db import LookupResult


class Callback(BaseModel):
    request_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    score: int = Field(ge=0, le=100)
    country: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")
    reports: int = Field(default=0, ge=0, le=1000000)
    isp: str | None = Field(default=None, max_length=300)
    usage_type: str | None = Field(default=None, max_length=300)
    domain: str | None = Field(default=None, max_length=300)
    reporters: int | None = Field(default=None, ge=0, le=10000000)
    last_reported: str | None = Field(default=None, max_length=60)
    is_tor: str | None = Field(default=None, max_length=10)


@app.post("/respond/lookup", status_code=202)
def respond_lookup(
    body: HelloRequest,
    user: User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    _responder_access(user, body.client)
    try:
        ip = ipaddress.ip_address(body.ip)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    if not ip.is_global:
        raise HTTPException(status_code=422, detail="Only public IP addresses are accepted")
    _throttle(user.username)
    request_id = str(uuid.uuid4())
    row = LookupResult(
        request_id=request_id, client=body.client, ip=str(ip),
        requested_by=user.username, status="pending", created=time.time(),
    )
    db.add(row)
    db.commit()
    try:
        shuffle_client.trigger("SHUFFLE_LOOKUP_WEBHOOK", {"request_id": request_id, "ip": str(ip)})
    except shuffle_client.ShuffleError as e:
        db.delete(row)
        db.commit()
        log.warning("shuffle lookup trigger failed: %s", e)
        raise HTTPException(status_code=502, detail="Could not reach the automation engine")
    log.info("respond/lookup user=%s client=%s ip=%s request=%s", user.username, body.client, ip, request_id)
    return {"queued": True, "request_id": request_id}


@app.get("/respond/lookup/{request_id}")
def lookup_status(
    request_id: str = Path(..., pattern=r"^[0-9a-f-]{36}$"),
    user: User = Depends(auth.current_user),
    db: Session = Depends(get_db),
):
    row = db.get(LookupResult, request_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    _responder_access(user, row.client)
    return {
        "request_id": row.request_id, "client": row.client, "ip": row.ip,
        "status": row.status, "score": row.score,
        "country": row.country, "reports": row.reports,
        **_details(db, row.request_id),
    }


@app.post("/respond/callback")
def respond_callback(
    body: Callback,
    x_yeam_secret: str = Header(default=""),
    db: Session = Depends(get_db),
):
    expected = os.environ.get("SHUFFLE_CALLBACK_SECRET", "")
    if len(expected) < 32 or not hmac.compare_digest(x_yeam_secret.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")
    row = db.get(LookupResult, body.request_id)
    if row is None or row.status != "pending" or time.time() - row.created > 600:
        raise HTTPException(status_code=404, detail="Unknown or expired request")
    row.status = "done"
    row.score = body.score
    row.country = body.country.upper() if body.country else None
    row.reports = body.reports
    db.merge(LookupDetail(
        request_id=row.request_id,
        isp=_clean(body.isp, 120), usage_type=_clean(body.usage_type, 60),
        domain=_clean(body.domain, 120), reporters=body.reporters,
        last_reported=_clean(body.last_reported, 40), is_tor=_tor(body.is_tor),
    ))
    db.commit()
    soc.save_reputation(
        db, row.ip, body.score, row.country, body.reports, _clean(body.isp, 120),
        _clean(body.usage_type, 60), _clean(body.domain, 120), _tor(body.is_tor),
        _clean(body.last_reported, 40),
    )
    return {"ok": True}


@app.get("/clients/{name}/timeline")
def client_timeline(
    name: str = Depends(auth.client_access),
    hours: int = Query(24, ge=1, le=48),
):
    ids = [a["id"] for a in wazuh.client_agents(name)]
    return wazuh.alert_timeline(ids, hours)


# ---- IP lookup details ----
from db import LookupDetail


def _clean(value, limit):
    if value is None:
        return None
    v = str(value).strip()
    return None if v.lower() in ("", "null", "none") else v[:limit]


def _tor(value):
    if value is None:
        return None
    v = str(value).strip().lower()
    return True if v == "true" else False if v == "false" else None


def _details(db, request_id):
    d = db.get(LookupDetail, request_id)
    return {
        "isp": d.isp if d else None,
        "usage_type": d.usage_type if d else None,
        "domain": d.domain if d else None,
        "reporters": d.reporters if d else None,
        "last_reported": d.last_reported if d else None,
        "is_tor": d.is_tor if d else None,
    }


@app.get("/clients/{name}/machines")
def client_machines(
    name: str = Depends(auth.client_access),
    user: User = Depends(auth.current_user),
):
    out = wazuh.machines(name, with_ip=(user.role != "client"))
    import detect
    from db import SessionLocal
    with SessionLocal() as db:
        for mach in out:
            mach["maintenance"] = detect.maintenance_info(db, mach["id"])
    return out


# ---- Admin API ----
import admin
import audit

audit.ensure()
app.include_router(admin.router)


# ---- SOC workflow: triage, suppressions, cases ----
app.include_router(soc.router)

# ---- Automation: detection rules settings ----
import detect

app.include_router(detect.router)

# ---- Containment: block IPs via Wazuh active response ----
import respond

app.include_router(respond.router)

# ---- Tier 2: analytics, vulnerabilities, FIM ----
import insights

app.include_router(insights.router)

# ---- Two-factor login ----
import security

app.include_router(security.router)

# ---- Client security reports ----
import reports

app.include_router(reports.router)

# ---- Data retention ----
import retention

app.include_router(retention.router)

# ---- SOC performance and SLA ----
import metrics

app.include_router(metrics.router)

# ---- Investigation: entities, playbooks, threat intel ----
import entity  # noqa: E402
import intel  # noqa: E402
import playbooks  # noqa: E402

app.include_router(entity.router)
app.include_router(playbooks.router)
app.include_router(intel.router)

import soar  # noqa: E402

app.include_router(soar.router)

import report_delivery  # noqa: E402

app.include_router(report_delivery.router)

# ---- All-clients overview for staff ----
import fleet  # noqa: E402

app.include_router(fleet.router)

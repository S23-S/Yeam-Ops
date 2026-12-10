import hashlib
import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import audit
import auth
import wazuh_client as wazuh
from db import AuditLog, LinkCode, TelegramLink, User, UserClient, get_db

router = APIRouter(prefix="/admin", dependencies=[Depends(auth.admin_only)])
USERNAME = r"^[a-z0-9._-]{3,32}$"


class NewUser(BaseModel):
    username: str = Field(pattern=USERNAME)
    role: str = Field(pattern=r"^(admin|analyst|client)$")
    clients: list[str] = Field(default_factory=list, max_length=50)


class UserPatch(BaseModel):
    active: bool | None = None
    clients: list[str] | None = Field(default=None, max_length=50)


def _view(u, db):
    return {
        "username": u.username,
        "role": u.role,
        "active": u.active,
        "clients": sorted(c.client_name for c in u.clients),
        "telegram": db.get(TelegramLink, u.id) is not None,
        "mfa": bool(u.totp_enabled),
    }


def _check_clients(names):
    known = {c["name"] for c in wazuh.list_clients()}
    for n in names:
        if not re.match(auth.CLIENT_NAME, n) or n not in known:
            raise HTTPException(status_code=422, detail="Unknown client: " + n[:40])


def _user(db, username):
    u = db.query(User).filter_by(username=username).first()
    if u is None:
        raise HTTPException(status_code=404, detail="No such user")
    return u


@router.get("/users")
def list_users(db: Session = Depends(get_db)):
    return [_view(u, db) for u in db.query(User).order_by(User.username)]


@router.post("/users", status_code=201)
def create_user(body: NewUser, actor: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if db.query(User).filter_by(username=body.username).first():
        raise HTTPException(status_code=409, detail="User already exists")
    clients = sorted(set(body.clients)) if body.role != "admin" else []
    _check_clients(clients)
    password = secrets.token_urlsafe(12)
    u = User(username=body.username, password_hash=auth.hash_password(password), role=body.role)
    db.add(u)
    db.flush()
    for c in clients:
        db.add(UserClient(user_id=u.id, client_name=c))
    db.commit()
    audit.record(db, actor.username, "user.create", body.username,
                 "role=" + body.role + " clients=" + ",".join(clients))
    return {"username": body.username, "password": password}


@router.patch("/users/{username}")
def patch_user(
    body: UserPatch,
    username: str = Path(..., pattern=USERNAME),
    actor: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    u = _user(db, username)
    events = []
    if body.active is not None and body.active != u.active:
        if body.active is False:
            if u.id == actor.id:
                raise HTTPException(status_code=409, detail="You cannot disable your own account")
            if u.role == "admin" and db.query(User).filter_by(role="admin", active=True).count() <= 1:
                raise HTTPException(status_code=409, detail="Cannot disable the last active admin")
        u.active = body.active
        events.append(("user.enable" if body.active else "user.disable", ""))
    if body.clients is not None:
        if u.role == "admin":
            raise HTTPException(status_code=422, detail="Admins can see every client")
        clients = sorted(set(body.clients))
        _check_clients(clients)
        db.query(UserClient).filter_by(user_id=u.id).delete()
        for c in clients:
            db.add(UserClient(user_id=u.id, client_name=c))
        events.append(("user.clients", ",".join(clients)))
    db.commit()
    for action, detail in events:
        audit.record(db, actor.username, action, username, detail)
    db.refresh(u)
    return _view(u, db)


@router.post("/users/{username}/reset-password")
def reset_password(
    username: str = Path(..., pattern=USERNAME),
    actor: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    u = _user(db, username)
    password = secrets.token_urlsafe(12)
    u.password_hash = auth.hash_password(password)
    db.commit()
    audit.record(db, actor.username, "user.reset_password", username)
    return {"username": username, "password": password}


@router.post("/users/{username}/telegram-code")
def telegram_code(
    username: str = Path(..., pattern=USERNAME),
    actor: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    u = _user(db, username)
    if not u.active:
        raise HTTPException(status_code=409, detail="User is disabled")
    raw = secrets.token_urlsafe(6)
    db.query(LinkCode).filter_by(user_id=u.id).delete()
    db.add(LinkCode(code_hash=hashlib.sha256(raw.encode()).hexdigest(),
                    user_id=u.id, expires=time.time() + 900))
    db.commit()
    audit.record(db, actor.username, "user.telegram_code", username)
    return {"code": raw, "expires_minutes": 15}


@router.get("/audit")
def audit_list(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    return [{"time": r.ts, "actor": r.actor, "action": r.action,
             "target": r.target, "detail": r.detail} for r in rows]


# ---- Pending machines ----
from db import ApprovedAgent


@router.get("/pending")
def pending():
    out = []
    for c in wazuh.list_clients():
        if c["name"] == "default":
            continue
        for a in wazuh.pending_agents(c["name"]):
            out.append({
                "agent_id": a.get("id"), "name": a.get("name"), "client": c["name"],
                "ip": a.get("ip"), "status": a.get("status"), "added": a.get("dateAdd"),
            })
    return out


@router.post("/pending/{client}/{agent_id}/approve")
def approve_machine(
    client: str = Path(..., pattern=auth.CLIENT_NAME),
    agent_id: str = Path(..., pattern=r"^[0-9]{3,6}$"),
    actor: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    if agent_id not in {a.get("id") for a in wazuh.pending_agents(client)}:
        raise HTTPException(status_code=404, detail="No such pending machine")
    db.add(ApprovedAgent(agent_id=agent_id, client=client, approved_by=actor.username, ts=time.time()))
    db.commit()
    audit.record(db, actor.username, "machine.approve", agent_id, "client=" + client)
    return {"approved": agent_id, "client": client}


# ---- Clients: create, rename, install commands ----
import os

from fastapi import Request

from db import ClientProfile, Suppression

AGENT_VERSION = "4.14.6"
AGENT_NAME = r"^[A-Za-z0-9._-]{1,40}$"


class NewClientBody(BaseModel):
    name: str = Field(pattern=auth.CLIENT_NAME)
    display_name: str | None = Field(default=None, max_length=80)


class ClientPatch(BaseModel):
    display_name: str | None = Field(default=None, max_length=80)


def _display(value):
    if value is None:
        return None
    v = " ".join(str(value).split())[:80]
    return v or None


def _known_clients():
    return {c["name"] for c in wazuh.list_clients()}


@router.post("/clients", status_code=201)
def create_client(body: NewClientBody, actor: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if body.name == "default":
        raise HTTPException(status_code=422, detail="That name is reserved")
    if body.name in _known_clients():
        raise HTTPException(status_code=409, detail="Client already exists")
    wazuh.create_client(body.name)
    display = _display(body.display_name)
    if display:
        db.add(ClientProfile(client=body.name, display_name=display,
                             created_by=actor.username, ts=time.time()))
        db.commit()
    audit.record(db, actor.username, "client.create", body.name, "display=" + (display or ""))
    return {"name": body.name, "display": display}


@router.patch("/clients/{name}")
def edit_client(
    body: ClientPatch,
    name: str = Path(..., pattern=auth.CLIENT_NAME),
    actor: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    if name == "default" or name not in _known_clients():
        raise HTTPException(status_code=404, detail="No such client")
    display = _display(body.display_name)
    row = db.get(ClientProfile, name)
    if display is None:
        if row:
            db.delete(row)
    elif row:
        row.display_name = display
    else:
        db.add(ClientProfile(client=name, display_name=display,
                             created_by=actor.username, ts=time.time()))
    db.commit()
    audit.record(db, actor.username, "client.rename", name, "display=" + (display or ""))
    return {"name": name, "display": display}


@router.get("/clients")
def client_overview(db: Session = Depends(get_db)):
    """Every client with its machines, waiting machines, logins and open cases, for the Admin Clients tab."""
    from db import Case
    from soc import CLOSED

    profiles = {p.client: p for p in db.query(ClientProfile)}
    logins = {}
    for link, username in db.query(UserClient, User.username).join(User, User.id == UserClient.user_id):
        logins.setdefault(link.client_name, []).append(username)
    open_cases = {}
    for (client,) in db.query(Case.client).filter(Case.status.notin_(CLOSED)):
        open_cases[client] = open_cases.get(client, 0) + 1
    out = []
    for c in wazuh.list_clients():
        name = c["name"]
        if name == "default":
            continue
        try:
            raw = wazuh._raw_client_agents(name)
        except Exception:
            raw = []
        approved = wazuh._approved_ids(name)
        prof = profiles.get(name)
        out.append({
            "name": name,
            "display": prof.display_name if prof else None,
            "created_by": prof.created_by if prof else None,
            "created": prof.ts if prof else None,
            "machines": [{"id": a.get("id"), "name": a.get("name"), "ip": a.get("ip"),
                          "status": a.get("status"), "approved": a.get("id") in approved} for a in raw],
            "logins": sorted(logins.get(name, [])),
            "open_cases": open_cases.get(name, 0),
        })
    return sorted(out, key=lambda c: (c["display"] or c["name"]).lower())


@router.delete("/clients/{name}")
def delete_client(
    name: str = Path(..., pattern=auth.CLIENT_NAME),
    actor: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    """Remove a client that has no machines: its Wazuh group, display name and login access."""
    if name == "default" or name not in _known_clients():
        raise HTTPException(status_code=404, detail="No such client")
    machines = wazuh._raw_client_agents(name)
    if machines:
        raise HTTPException(
            status_code=409,
            detail=f"This client still has {len(machines)} machine(s). Uninstall or move them first.",
        )
    wazuh.delete_client(name)
    links = db.query(UserClient).filter_by(client_name=name).all()
    ids = [row.user_id for row in links]
    logins = sorted(u.username for u in db.query(User).filter(User.id.in_(ids))) if ids else []
    for row in links:
        db.delete(row)
    db.query(ApprovedAgent).filter_by(client=name).delete()
    db.query(Suppression).filter_by(client=name).delete()
    prof = db.get(ClientProfile, name)
    if prof:
        db.delete(prof)
    db.commit()
    audit.record(db, actor.username, "client.delete", name, "logins=" + ",".join(logins))
    return {"deleted": name, "logins_unlinked": logins}


@router.get("/clients/{name}/install")
def install_commands(
    request: Request,
    name: str = Path(..., pattern=auth.CLIENT_NAME),
    agent_name: str | None = Query(default=None, pattern=AGENT_NAME),
    actor: User = Depends(auth.admin_only),
    db: Session = Depends(get_db),
):
    if name == "default" or name not in _known_clients():
        raise HTTPException(status_code=404, detail="No such client")
    password = os.environ.get("WAZUH_ENROLL_PASSWORD", "")
    if len(password) < 16:
        raise HTTPException(status_code=503, detail="Enrollment password is not configured")
    host = os.environ.get("YEAM_MANAGER_HOST") or request.url.hostname or ""
    if not re.match(r"^[A-Za-z0-9.-]{1,100}$", host):
        raise HTTPException(status_code=500, detail="Manager address is not configured")
    extra = " WAZUH_AGENT_NAME='" + agent_name + "'" if agent_name else ""
    env = "WAZUH_MANAGER='" + host + "' WAZUH_AGENT_GROUP='" + name + "'" + extra \
        + " WAZUH_REGISTRATION_PASSWORD='" + password + "'"
    v = AGENT_VERSION
    audit.record(db, actor.username, "client.install_command", name,
                 "agent_name=" + (agent_name or ""))
    return {
        "group": name,
        "windows": [
            "Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-" + v
            + "-1.msi -OutFile $env:tmp\\wazuh-agent; msiexec.exe /i $env:tmp\\wazuh-agent /q " + env,
            "NET START Wazuh",
        ],
        "linux": [
            "wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_" + v + "-1_amd64.deb",
            "sudo " + env + " dpkg -i ./wazuh-agent_" + v + "-1_amd64.deb",
            "sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent",
        ],
    }

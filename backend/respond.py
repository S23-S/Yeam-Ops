"""Containment: block a source IP on the attacked machines through Wazuh active response.

Blocks always expire (Wazuh's API cannot remove a block early), so durations are short and
fixed: 10 min / 1 h / 24 h. These map to <active-response> entries added to the manager config
(firewall-drop<N> for Linux, netsh<N> for Windows).

Safety: never block localhost, the manager, any enrolled agent's own IP, or anything on the
never-block list. Automatic blocks are limited to public IPs unless an admin allows private ones.
"""
import ipaddress
import json
import time

import requests
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import audit
import auth
import soc
import wazuh_client as wazuh
from db import KV, Case, CaseAlert, IpBlock, User, get_db

DURATIONS = (600, 3600, 86400)
DEFAULT_ALLOW = "127.0.0.1, ::1"

router = APIRouter()


def kv(db, key, default=None):
    row = db.get(KV, key)
    return row.value if row else default


def kv_put(db, key, value):
    row = db.get(KV, key)
    if row:
        row.value = value
    else:
        db.add(KV(key=key, value=value))
    db.commit()


def response_settings(db):
    try:
        dur = int(kv(db, "block_seconds", "3600"))
    except ValueError:
        dur = 3600
    return {
        "duration": dur if dur in DURATIONS else 3600,
        "auto_private": kv(db, "auto_block_private", "0") == "1",
        "allowlist": kv(db, "block_allowlist", DEFAULT_ALLOW),
    }


def _agents():
    try:
        return {a["id"]: a for a in wazuh.list_agents()}
    except Exception:
        return {}


def protected(db, ip, agents=None):
    """Reason string if this IP must never be blocked, else None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "not a valid IP address"
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return "a loopback/reserved address"
    for item in (kv(db, "block_allowlist", DEFAULT_ALLOW) or "").replace("\n", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            if addr in ipaddress.ip_network(item, strict=False):
                return f"on the never-block list ({item})"
        except ValueError:
            continue
    for a in (agents if agents is not None else _agents()).values():
        if a.get("ip") == ip or a.get("registerIP") == ip:
            return f"one of your own machines ({a.get('name')})"
    return None


def can_auto_block(db, ip):
    if not ip:
        return False, "no source IP"
    why = protected(db, ip)
    if why:
        return False, why
    if not soc.is_public(ip) and not response_settings(db)["auto_private"]:
        return False, "private IP (automatic blocking is limited to public IPs)"
    return True, None


def case_agents(db, case):
    """Agent ids the case's alerts came from (the machines under attack)."""
    ids = set()
    for link in db.query(CaseAlert).filter_by(case_id=case.id):
        try:
            a = json.loads(link.snapshot)
        except ValueError:
            continue
        if a.get("agent_id") and (not case.source_ip or a.get("src_ip") == case.source_ip):
            ids.add(str(a["agent_id"]))
    allowed = {a["id"] for a in wazuh.client_agents(case.client)}
    return sorted(ids & allowed)


def _ar(agent_ids, command, ip):
    tok = wazuh.get_token()
    r = requests.put(
        f"{wazuh.WAZUH_API}/active-response",
        params={"agents_list": ",".join(agent_ids)},
        headers={"Authorization": f"Bearer {tok}"},
        json={"command": command, "alert": {"data": {"srcip": ip}}},
        verify=wazuh.VERIFY_API, timeout=15,
    )
    d = r.json()
    ok = [str(x) for x in d.get("data", {}).get("affected_items", [])]
    failed = d.get("data", {}).get("failed_items", [])
    return ok, failed


def block(db, case, actor, duration=None, ip=None):
    """Block ip (default: the case's source IP) on the case's agents. Returns (ok, message)."""
    ip = ip or case.source_ip
    if not ip:
        return False, "This case has no source IP to block."
    agents = _agents()
    why = protected(db, ip, agents)
    if why:
        return False, f"Not blocked: {ip} is {why}."
    duration = duration if duration in DURATIONS else response_settings(db)["duration"]
    targets = case_agents(db, case)
    if not targets:
        return False, "No machines of this client are linked to the case."
    done, errors = [], []
    by_cmd = {}
    for aid in targets:
        plat = ((agents.get(aid) or {}).get("os") or {}).get("platform", "")
        cmd = ("netsh" if plat == "windows" else "firewall-drop") + str(duration)
        by_cmd.setdefault(cmd, []).append(aid)
    now = time.time()
    for cmd, ids in by_cmd.items():
        try:
            ok, failed = _ar(ids, cmd, ip)
        except Exception as e:
            errors.append(f"{cmd}: {type(e).__name__}")
            continue
        for aid in ok:
            name = (agents.get(aid) or {}).get("name", aid)
            db.add(IpBlock(ip=ip, agent_id=aid, agent=name, client=case.client, case_id=case.id,
                           command=cmd, actor=actor, ts=now, until=now + duration))
            done.append(name)
        for f in failed:
            errors.append(str((f.get("error") or {}).get("message", "failed"))[:80])
    until = now + duration
    human = time.strftime("%H:%M", time.localtime(until))
    if done:
        case.action_state = "done"
        case.action_until = until
        case.action_detail = f"Blocked {ip} on {', '.join(done)} until {human}"
        soc._event(db, case, actor, "action",
                   f"🛡 Blocked {ip} on {', '.join(done)} for {duration // 60} min (auto-expires {human})"
                   + (f". Errors: {'; '.join(errors)}" if errors else ""))
        db.commit()
        audit.record(db, actor, "ip.block", ip, f"{soc.case_ref(case.id)} {', '.join(done)} {duration}s")
        return True, case.action_detail
    case.action_state = "failed"
    case.action_detail = f"Block failed: {'; '.join(errors) or 'no agent accepted the command'}"[:300]
    soc._event(db, case, actor, "action", case.action_detail)
    db.commit()
    return False, case.action_detail


# ---------- API ----------
class BlockReq(BaseModel):
    duration: int | None = Field(default=None)


class ResponseSettings(BaseModel):
    duration: int = Field(default=3600)
    auto_private: bool = False
    allowlist: str = Field(default=DEFAULT_ALLOW, max_length=2000)


@router.post("/cases/{cid}/block")
def block_case_ip(body: BlockReq, cid: int = Path(..., ge=1), user: User = Depends(soc.analyst),
                  db: Session = Depends(get_db)):
    c = soc._get_case(db, user, cid)
    ok, msg = block(db, c, user.username, body.duration)
    if not ok:
        raise HTTPException(status_code=409, detail=msg)
    if c.status == "new":
        soc.patch_case(soc.CasePatch(status="contained"), cid=cid, user=user, db=db)
    return {"ok": True, "detail": msg}


@router.get("/soc/blocks")
def list_blocks(client: str | None = Query(None, pattern=auth.CLIENT_NAME), active: bool = True,
                user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    q = db.query(IpBlock)
    if client:
        soc._can(user, client)
        q = q.filter(IpBlock.client == client)
    elif user.role != "admin":
        q = q.filter(IpBlock.client.in_(auth.allowed_clients(user)))
    if active:
        q = q.filter(IpBlock.until > time.time())
    return [{"ip": b.ip, "agent": b.agent, "client": b.client, "case": soc.case_ref(b.case_id) if b.case_id else None,
             "case_id": b.case_id, "by": b.actor, "ts": b.ts, "until": b.until}
            for b in q.order_by(IpBlock.ts.desc()).limit(200)]


@router.get("/soc/blockable/{ip}")
def blockable(ip: str = Path(..., max_length=45), user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    why = protected(db, ip)
    return {"ip": ip, "blockable": why is None, "reason": why}


@router.get("/automation/response")
def get_response(user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    return response_settings(db)


@router.put("/automation/response")
def put_response(body: ResponseSettings, user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if body.duration not in DURATIONS:
        raise HTTPException(status_code=422, detail="Duration must be 600, 3600 or 86400 seconds")
    clean = []
    for item in body.allowlist.replace("\n", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Not an IP or network: {item[:45]}")
        clean.append(item)
    kv_put(db, "block_seconds", str(body.duration))
    kv_put(db, "auto_block_private", "1" if body.auto_private else "0")
    kv_put(db, "block_allowlist", ", ".join(clean))
    audit.record(db, user.username, "automation.response", str(body.duration),
                 f"auto_private={body.auto_private} allow={', '.join(clean)}"[:300])
    return response_settings(db)

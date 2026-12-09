"""SOC workflow: IP reputation, alert triage, suppression rules and case management.

Only admins and analysts use these endpoints; the client role gets 403.
"""
import ipaddress
import json
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

import audit
import auth
import wazuh_client as wazuh
from db import (AlertState, Case, CaseAlert, CaseEvent, IpReputation, Suppression,
                User, get_db)

ALERT_ID = r"^[0-9.]{1,40}$"
SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("new", "investigating", "contained", "resolved", "false_positive")
CLOSED = ("resolved", "false_positive")
BAD_SCORE = 75        # AbuseIPDB confidence at or above this = known bad
SUS_SCORE = 25
REPUTATION_TTL = 24 * 3600

router = APIRouter()


# ---------- helpers ----------
def analyst(user: User = Depends(auth.current_user)):
    if user.role not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Not allowed")
    return user


def _can(user, client):
    if user.role != "admin" and client not in auth.allowed_clients(user):
        raise HTTPException(status_code=404, detail="Client not found")


def _agent_ids(client):
    return [a["id"] for a in wazuh.client_agents(client)]


def band(level):
    level = level or 0
    return "critical" if level >= 12 else "high" if level >= 9 else "medium" if level >= 7 else "low"


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False


def verdict(score):
    return "bad" if score >= BAD_SCORE else "suspicious" if score >= SUS_SCORE else "clean"


def rep_view(r):
    if r is None:
        return None
    return {
        "score": r.score, "verdict": verdict(r.score), "country": r.country, "reports": r.reports,
        "isp": r.isp, "usage_type": r.usage_type, "domain": r.domain, "is_tor": r.is_tor,
        "last_reported": r.last_reported, "checked_at": r.checked_at,
    }


def save_reputation(db, ip, score, country, reports, isp, usage_type, domain, is_tor, last_reported):
    """Called from the Shuffle callback so manual and automatic lookups both fill the cache."""
    db.merge(IpReputation(
        ip=ip, score=score, country=country, reports=reports, isp=isp, usage_type=usage_type,
        domain=domain, is_tor=is_tor, last_reported=last_reported, checked_at=time.time(),
    ))
    db.commit()


def _active_suppressions(db, client):
    now = time.time()
    return [s for s in db.query(Suppression).filter_by(client=client)
            if s.expires is None or s.expires > now]


def _matches(s, a):
    return (str(a.get("rule_id")) == s.rule_id
            and (s.agent is None or a.get("agent") == s.agent)
            and (s.src_ip is None or a.get("src_ip") == s.src_ip))


def decorate(db, client, alerts):
    """Attach reputation, triage state and suppression to alerts (analyst/admin view)."""
    ips = {a.get("src_ip") for a in alerts if is_public(a.get("src_ip"))}
    reps = {r.ip: r for r in db.query(IpReputation).filter(IpReputation.ip.in_(ips))} if ips else {}
    ids = [a["id"] for a in alerts if a.get("id")]
    states = {s.alert_id: s for s in db.query(AlertState).filter(AlertState.alert_id.in_(ids))} if ids else {}
    sups = _active_suppressions(db, client)
    for a in alerts:
        ip = a.get("src_ip")
        a["ip_scope"] = None if not ip else ("public" if is_public(ip) else "internal")
        a["rep"] = rep_view(reps.get(ip))
        s = states.get(a.get("id"))
        a["state"] = {"status": s.status, "actor": s.actor, "ts": s.ts, "case_id": s.case_id,
                      "note": s.note} if s else None
        hit = next((x for x in sups if _matches(x, a)), None)
        a["suppressed"] = hit.id if hit else None
    return alerts


def filter_view(alerts, status, show_suppressed):
    out = []
    for a in alerts:
        if a.get("suppressed") and not show_suppressed:
            continue
        st = (a.get("state") or {}).get("status")
        if status == "open" and st in ("ack", "fp"):
            continue
        if status in ("ack", "fp", "escalated") and st != status:
            continue
        out.append(a)
    return out


# ---------- reputation ----------
@router.get("/soc/reputation/{ip}")
def reputation(ip: str = Path(..., max_length=45), user: User = Depends(analyst),
               db: Session = Depends(get_db)):
    if not is_public(ip):
        return {"ip": ip, "scope": "internal", "rep": None}
    return {"ip": ip, "scope": "public", "rep": rep_view(db.get(IpReputation, ip))}


# ---------- triage ----------
class Triage(BaseModel):
    alert_ids: list[str] = Field(min_length=1, max_length=200)
    action: str = Field(pattern=r"^(ack|fp|reopen)$")
    note: str | None = Field(default=None, max_length=300)


@router.post("/soc/{client}/triage")
def triage(body: Triage, client: str = Path(..., pattern=auth.CLIENT_NAME),
           user: User = Depends(analyst), db: Session = Depends(get_db)):
    _can(user, client)
    ids = [i for i in body.alert_ids if re.match(ALERT_ID, i)]
    found = {a["id"] for a in wazuh.alerts_by_ids(ids, _agent_ids(client))}
    if not found:
        raise HTTPException(status_code=404, detail="No matching alerts")
    for aid in found:
        row = db.get(AlertState, aid)
        if body.action == "reopen":
            if row is not None and row.status != "escalated":
                db.delete(row)
            continue
        if row is not None and row.status == "escalated":
            continue  # alerts in a case are handled through the case
        db.merge(AlertState(alert_id=aid, client=client, status=body.action, actor=user.username,
                            ts=time.time(), note=body.note, case_id=None))
    db.commit()
    audit.record(db, user.username, "alert." + body.action, client, f"{len(found)} alert(s)")
    return {"updated": len(found)}


# ---------- suppressions ----------
class NewSuppression(BaseModel):
    rule_id: str = Field(pattern=r"^[0-9]{1,12}$")
    agent: str | None = Field(default=None, max_length=64)
    src_ip: str | None = Field(default=None, max_length=45)
    reason: str = Field(min_length=3, max_length=200)
    days: int | None = Field(default=None, ge=1, le=365)


def _sup_view(s):
    return {"id": s.id, "rule_id": s.rule_id, "agent": s.agent, "src_ip": s.src_ip,
            "reason": s.reason, "created_by": s.created_by, "created": s.created, "expires": s.expires}


@router.get("/soc/{client}/suppressions")
def list_suppressions(client: str = Path(..., pattern=auth.CLIENT_NAME),
                      user: User = Depends(analyst), db: Session = Depends(get_db)):
    _can(user, client)
    return [_sup_view(s) for s in _active_suppressions(db, client)]


@router.post("/soc/{client}/suppressions", status_code=201)
def add_suppression(body: NewSuppression, client: str = Path(..., pattern=auth.CLIENT_NAME),
                    user: User = Depends(analyst), db: Session = Depends(get_db)):
    _can(user, client)
    s = Suppression(client=client, rule_id=body.rule_id, agent=body.agent or None,
                    src_ip=body.src_ip or None, reason=body.reason.strip(), created_by=user.username,
                    created=time.time(),
                    expires=time.time() + body.days * 86400 if body.days else None)
    db.add(s)
    db.commit()
    audit.record(db, user.username, "suppress.add", client,
                 f"rule {s.rule_id} agent={s.agent or '*'} ip={s.src_ip or '*'}: {s.reason}")
    return _sup_view(s)


@router.delete("/soc/{client}/suppressions/{sid}")
def delete_suppression(client: str = Path(..., pattern=auth.CLIENT_NAME), sid: int = Path(..., ge=1),
                       user: User = Depends(analyst), db: Session = Depends(get_db)):
    _can(user, client)
    s = db.get(Suppression, sid)
    if s is None or s.client != client:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(s)
    db.commit()
    audit.record(db, user.username, "suppress.remove", client, f"rule {s.rule_id}")
    return {"deleted": sid}


# ---------- cases ----------
def case_ref(cid):
    return f"CASE-{cid:04d}"


def _event(db, case, actor, kind, text):
    now = time.time()
    db.add(CaseEvent(case_id=case.id, ts=now, actor=actor, kind=kind, text=text[:2000]))
    case.updated = now


def _case_view(db, c, counts=None):
    n = counts.get(c.id, 0) if counts is not None else \
        db.query(func.count(CaseAlert.alert_id)).filter_by(case_id=c.id).scalar()
    return {
        "id": c.id, "ref": case_ref(c.id), "client": c.client, "title": c.title,
        "severity": c.severity, "status": c.status, "assignee": c.assignee,
        "source_ip": c.source_ip, "created_by": c.created_by, "created": c.created,
        "updated": c.updated, "acked": c.acked, "resolved": c.resolved, "alerts": n,
        "rule_key": c.rule_key, "reason": c.reason, "action_state": c.action_state,
        "action_detail": c.action_detail, "action_until": c.action_until,
        "sla": sla_state(c, sla_settings(db)),
    }


def _get_case(db, user, cid):
    c = db.get(Case, cid)
    if c is None:
        raise HTTPException(status_code=404, detail="Case not found")
    _can(user, c.client)
    return c


def link_alerts(db, case, alerts, actor):
    """Attach alert snapshots to a case and mark them escalated. Returns how many were new."""
    added = 0
    for a in alerts:
        if db.get(CaseAlert, (case.id, a["id"])) is not None:
            continue
        db.add(CaseAlert(case_id=case.id, alert_id=a["id"], snapshot=json.dumps(a, default=str)[:20000]))
        db.merge(AlertState(alert_id=a["id"], client=case.client, status="escalated", actor=actor,
                            ts=time.time(), note=None, case_id=case.id))
        added += 1
    return added


def open_case(db, client, title, severity, actor, alerts=(), note=None, source_ip=None,
              rule_key=None, group_key=None, reason=None):
    now = time.time()
    c = Case(client=client, title=title[:160], severity=severity, status="new", assignee=None,
             source_ip=source_ip, created_by=actor, created=now, updated=now,
             rule_key=rule_key, group_key=group_key, reason=reason[:400] if reason else None)
    db.add(c)
    db.flush()
    _event(db, c, actor, "created", f"Case opened with {len(alerts)} alert(s)" + (f": {reason}" if reason else ""))
    if alerts:
        link_alerts(db, c, alerts, actor)
    if note:
        _event(db, c, actor, "note", note)
    db.commit()
    audit.record(db, actor, "case.create", case_ref(c.id), f"{client}: {title}"[:300])
    return c


class NewCase(BaseModel):
    client: str = Field(pattern=auth.CLIENT_NAME)
    title: str = Field(min_length=3, max_length=160)
    severity: str | None = Field(default=None, pattern=r"^(low|medium|high|critical)$")
    alert_ids: list[str] = Field(default_factory=list, max_length=200)
    note: str | None = Field(default=None, max_length=2000)


class CasePatch(BaseModel):
    status: str | None = Field(default=None, pattern=r"^(new|investigating|contained|resolved|false_positive)$")
    assignee: str | None = Field(default=None, max_length=64)   # "" = unassign
    severity: str | None = Field(default=None, pattern=r"^(low|medium|high|critical)$")
    title: str | None = Field(default=None, min_length=3, max_length=160)


class Note(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


class LinkAlerts(BaseModel):
    alert_ids: list[str] = Field(min_length=1, max_length=200)


@router.get("/cases")
def list_cases(client: str | None = Query(None, pattern=auth.CLIENT_NAME),
               status: str = Query("open", pattern=r"^(open|closed|all|decision|contained|investigating)$"),
               mine: bool = False,
               user: User = Depends(analyst), db: Session = Depends(get_db)):
    q = db.query(Case)
    if client:
        _can(user, client)
        q = q.filter(Case.client == client)
    elif user.role != "admin":
        q = q.filter(Case.client.in_(auth.allowed_clients(user)))
    if status == "open":
        q = q.filter(Case.status.notin_(CLOSED))
    elif status == "decision":
        q = q.filter(Case.status == "new")
    elif status in ("contained", "investigating"):
        q = q.filter(Case.status == status)
    elif status == "closed":
        q = q.filter(Case.status.in_(CLOSED))
    if mine:
        q = q.filter(Case.assignee == user.username)
    rows = q.order_by(Case.updated.desc()).limit(500).all()
    counts = dict(db.query(CaseAlert.case_id, func.count(CaseAlert.alert_id))
                  .filter(CaseAlert.case_id.in_([c.id for c in rows])).group_by(CaseAlert.case_id).all()) if rows else {}
    return [_case_view(db, c, counts) for c in rows]


@router.get("/cases/metrics")
def case_metrics(client: str | None = Query(None, pattern=auth.CLIENT_NAME),
                 user: User = Depends(analyst), db: Session = Depends(get_db)):
    q = db.query(Case)
    if client:
        _can(user, client)
        q = q.filter(Case.client == client)
    elif user.role != "admin":
        q = q.filter(Case.client.in_(auth.allowed_clients(user)))
    rows = q.all()
    since = time.time() - 30 * 86400
    open_ = [c for c in rows if c.status not in CLOSED]
    acked = [c.acked - c.created for c in rows if c.acked and c.created >= since]
    solved = [c.resolved - c.created for c in rows if c.resolved and c.created >= since]
    avg = lambda xs: round(sum(xs) / len(xs)) if xs else None
    return {
        "open": len(open_),
        "decision": sum(1 for c in open_ if c.status == "new"),
        "contained": sum(1 for c in open_ if c.status == "contained"),
        "investigating": sum(1 for c in open_ if c.status == "investigating"),
        "unassigned": sum(1 for c in open_ if not c.assignee),
        "critical_open": sum(1 for c in open_ if c.severity == "critical"),
        "by_status": {s: sum(1 for c in rows if c.status == s) for s in STATUSES},
        "mtta_seconds": avg(acked), "mttr_seconds": avg(solved),
        "resolved_30d": len(solved),
    }


@router.get("/cases/assignees")
def assignees(client: str = Query(..., pattern=auth.CLIENT_NAME),
              user: User = Depends(analyst), db: Session = Depends(get_db)):
    _can(user, client)
    out = []
    for u in db.query(User).filter(User.active.is_(True)).order_by(User.username):
        if u.role == "admin" or (u.role == "analyst" and client in auth.allowed_clients(u)):
            out.append(u.username)
    return out


@router.post("/cases", status_code=201)
def create_case(body: NewCase, user: User = Depends(analyst), db: Session = Depends(get_db)):
    _can(user, body.client)
    ids = [i for i in body.alert_ids if re.match(ALERT_ID, i)]
    alerts = wazuh.alerts_by_ids(ids, _agent_ids(body.client)) if ids else []
    if ids and not alerts:
        raise HTTPException(status_code=404, detail="No matching alerts")
    sev = body.severity or (band(max(a.get("level") or 0 for a in alerts)) if alerts else "medium")
    ips = {a.get("src_ip") for a in alerts if a.get("src_ip") and a.get("src_ip") not in ("127.0.0.1", "::1", "-")}
    c = open_case(db, body.client, body.title.strip(), sev, user.username, alerts, body.note,
                  source_ip=ips.pop() if len(ips) == 1 else None)
    return _case_view(db, c)


@router.get("/cases/{cid}")
def get_case(cid: int = Path(..., ge=1), user: User = Depends(analyst), db: Session = Depends(get_db)):
    c = _get_case(db, user, cid)
    events = db.query(CaseEvent).filter_by(case_id=cid).order_by(CaseEvent.ts.asc()).all()
    links = db.query(CaseAlert).filter_by(case_id=cid).all()
    alerts = []
    for l in links:
        try:
            alerts.append(json.loads(l.snapshot))
        except ValueError:
            alerts.append({"id": l.alert_id})
    alerts.sort(key=lambda a: a.get("time") or "", reverse=True)
    decorate(db, c.client, alerts)
    rep = rep_view(db.get(IpReputation, c.source_ip)) if c.source_ip else None
    from db import IpBlock
    blocks = [{"ip": b.ip, "agent": b.agent, "by": b.actor, "ts": b.ts, "until": b.until}
              for b in db.query(IpBlock).filter_by(case_id=cid).order_by(IpBlock.ts.desc())]
    why_not = None
    if c.source_ip:
        import respond
        why_not = respond.protected(db, c.source_ip)
    return {**_case_view(db, c), "source_rep": rep, "blocks": blocks,
            "source_scope": ("public" if is_public(c.source_ip) else "internal") if c.source_ip else None,
            "block_blocked_reason": why_not,
            "events": [{"ts": e.ts, "actor": e.actor, "kind": e.kind, "text": e.text} for e in events],
            "alert_list": alerts}


@router.patch("/cases/{cid}")
def patch_case(body: CasePatch, cid: int = Path(..., ge=1), user: User = Depends(analyst),
               db: Session = Depends(get_db)):
    c = _get_case(db, user, cid)
    now = time.time()
    changes = []
    if body.title is not None and body.title.strip() != c.title:
        c.title = body.title.strip()
        changes.append(("note", f"Renamed to “{c.title}”"))
    if body.severity is not None and body.severity != c.severity:
        changes.append(("severity", f"Severity {c.severity} → {body.severity}"))
        c.severity = body.severity
    if body.assignee is not None:
        new = body.assignee or None
        if new is not None and new not in assignees(client=c.client, user=user, db=db):
            raise HTTPException(status_code=422, detail="That user cannot work on this client")
        if new != c.assignee:
            changes.append(("assign", f"Assigned to {new}" if new else "Unassigned"))
            c.assignee = new
            if new and c.acked is None:
                c.acked = now
    if body.status is not None and body.status != c.status:
        changes.append(("status", f"Status {c.status} → {body.status}"))
        c.status = body.status
        if body.status != "new" and c.acked is None:
            c.acked = now
        c.resolved = now if body.status in CLOSED else None
    for kind, text in changes:
        _event(db, c, user.username, kind, text)
    db.commit()
    if changes:
        audit.record(db, user.username, "case.update", case_ref(c.id), "; ".join(t for _, t in changes)[:300])
    return _case_view(db, c)


@router.post("/cases/{cid}/notes", status_code=201)
def add_note(body: Note, cid: int = Path(..., ge=1), user: User = Depends(analyst),
             db: Session = Depends(get_db)):
    c = _get_case(db, user, cid)
    _event(db, c, user.username, "note", body.text.strip())
    db.commit()
    return {"ok": True}


@router.post("/cases/{cid}/alerts")
def add_alerts(body: LinkAlerts, cid: int = Path(..., ge=1), user: User = Depends(analyst),
               db: Session = Depends(get_db)):
    c = _get_case(db, user, cid)
    ids = [i for i in body.alert_ids if re.match(ALERT_ID, i)]
    alerts = wazuh.alerts_by_ids(ids, _agent_ids(c.client))
    if not alerts:
        raise HTTPException(status_code=404, detail="No matching alerts")
    n = link_alerts(db, c, alerts, user.username)
    if n:
        _event(db, c, user.username, "link", f"Linked {n} alert(s)")
    db.commit()
    return {"linked": n}


class BulkCases(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=200)
    status: str = Field(pattern=r"^(investigating|resolved|false_positive)$")
    note: str | None = Field(default=None, max_length=500)


@router.post("/cases/bulk")
def bulk_cases(body: BulkCases, user: User = Depends(analyst), db: Session = Depends(get_db)):
    """Close or move many cases at once (e.g. a burst of noise). Each case keeps its own timeline entry."""
    done, skipped = [], []
    for cid in body.ids:
        c = db.get(Case, cid)
        if c is None or (user.role != "admin" and c.client not in auth.allowed_clients(user)) or c.status == body.status:
            skipped.append(cid)
            continue
        patch_case(CasePatch(status=body.status), cid=cid, user=user, db=db)
        if body.note:
            _event(db, c, user.username, "note", body.note.strip())
            db.commit()
        done.append(cid)
    return {"updated": done, "skipped": skipped}



# ---------- SLA: time limits per severity ----------
SLA_DEFAULTS = {"critical": {"ack": 15, "resolve": 240}, "high": {"ack": 60, "resolve": 1440},
                "medium": {"ack": 240, "resolve": 4320}, "low": {"ack": 1440, "resolve": 10080}}   # minutes
AT_RISK = 0.8   # 80 % of the time used = at risk


def sla_settings(db):
    from db import KV
    row = db.get(KV, "sla")
    out = {k: dict(v) for k, v in SLA_DEFAULTS.items()}
    if row:
        try:
            for sev, v in json.loads(row.value).items():
                if sev in out:
                    out[sev].update({k: int(x) for k, x in v.items() if k in ("ack", "resolve")})
        except (ValueError, TypeError):
            pass
    return out


def _stage(start, done, limit_min, now):
    """ok / at_risk / breached for an open stage; met / missed for a finished one."""
    due = start + limit_min * 60
    if done is not None:
        return {"state": "met" if done <= due else "missed", "due": due, "took": done - start}
    used = (now - start) / (limit_min * 60)
    return {"state": "breached" if now > due else "at_risk" if used >= AT_RISK else "ok", "due": due,
            "left": due - now}


def sla_state(case, settings=None, now=None):
    now = now or time.time()
    lim = (settings or SLA_DEFAULTS).get(case.severity, SLA_DEFAULTS["medium"])
    closed = case.status in CLOSED
    ack = _stage(case.created, case.acked or (case.resolved if closed else None), lim["ack"], now)
    res = _stage(case.created, case.resolved if closed else None, lim["resolve"], now)
    current = res if (case.acked or closed) else ack
    return {"ack": ack, "resolve": res, "stage": "resolve" if (case.acked or closed) else "ack",
            "state": current["state"], "due": current["due"], "ack_min": lim["ack"], "resolve_min": lim["resolve"]}

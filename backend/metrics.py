"""SOC performance: SLA compliance, MTTD/MTTA/MTTR, rule quality, analyst workload, SLA escalation."""
import datetime as dt
import json
import statistics
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import audit
import auth
import soc
from db import KV, Case, CaseAlert, User, get_db

router = APIRouter()
SEV = ("critical", "high", "medium", "low")


def _med(xs):
    xs = [x for x in xs if x is not None]
    return round(statistics.median(xs)) if xs else None


def _pct(n, d):
    return round(100 * n / d) if d else None


def _ts(s):
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00").replace("+0000", "+00:00")).timestamp()
    except ValueError:
        return None


def _first_alert(db, case_id):
    """Earliest alert time linked to the case (for time-to-detect)."""
    times = []
    for (snap,) in db.query(CaseAlert.snapshot).filter_by(case_id=case_id).limit(200):
        try:
            t = _ts(json.loads(snap).get("time"))
        except ValueError:
            t = None
        if t:
            times.append(t)
    return min(times) if times else None


def _scope(db, user, client):
    q = db.query(Case)
    if client:
        soc._can(user, client)
        q = q.filter(Case.client == client)
    elif user.role != "admin":
        q = q.filter(Case.client.in_(auth.allowed_clients(user)))
    return q


@router.get("/soc/metrics")
def performance(client: str | None = Query(None, pattern=auth.CLIENT_NAME), days: int = Query(30, ge=1, le=365),
                user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    now = time.time()
    since = now - days * 86400
    lim = soc.sla_settings(db)
    allc = _scope(db, user, client).all()
    period = [c for c in allc if c.created >= since]
    closed = [c for c in allc if c.resolved and c.resolved >= since]
    open_now = [c for c in allc if c.status not in soc.CLOSED]
    states = {c.id: soc.sla_state(c, lim, now) for c in allc}

    # time to detect: first linked alert -> case opened (automatic cases only: manual ones depend on people)
    ttd = []
    for c in period:
        if c.created_by in ("automation", "enricher"):
            first = _first_alert(db, c.id)
            if first and c.created >= first:
                ttd.append(c.created - first)

    by_sev = []
    for s in SEV:
        cs = [c for c in period if c.severity == s]
        ack_done = [states[c.id]["ack"] for c in cs if states[c.id]["ack"]["state"] in ("met", "missed")]
        res_done = [states[c.id]["resolve"] for c in cs if states[c.id]["resolve"]["state"] in ("met", "missed")]
        by_sev.append({
            "severity": s, "cases": len(cs), "ack_target_min": lim[s]["ack"], "resolve_target_min": lim[s]["resolve"],
            "ack_met_pct": _pct(sum(1 for x in ack_done if x["state"] == "met"), len(ack_done)),
            "resolve_met_pct": _pct(sum(1 for x in res_done if x["state"] == "met"), len(res_done)),
            "mtta": _med([x["took"] for x in ack_done]), "mttr": _med([x["took"] for x in res_done]),
            "open": sum(1 for c in open_now if c.severity == s),
        })
    ack_all = [states[c.id]["ack"] for c in period if states[c.id]["ack"]["state"] in ("met", "missed")]
    res_all = [states[c.id]["resolve"] for c in period if states[c.id]["resolve"]["state"] in ("met", "missed")]

    # daily trend: opened vs closed
    day0 = int(now // 86400) * 86400
    nd = min(days, 90)
    trend = []
    for i in range(nd - 1, -1, -1):
        a, b = day0 - i * 86400, day0 - i * 86400 + 86400
        trend.append({"t": a * 1000, "opened": sum(1 for c in allc if a <= c.created < b),
                      "closed": sum(1 for c in allc if c.resolved and a <= c.resolved < b)})

    # rule quality: how often each rule's cases end as false positives
    import detect
    rules = {}
    for c in period:
        k = c.rule_key or "manual"
        r = rules.setdefault(k, {"rule": k, "label": detect.RULES.get(k, {}).get("label", "Manual / other"),
                                 "cases": 0, "false_positive": 0, "closed": 0, "handle": []})
        r["cases"] += 1
        if c.status in soc.CLOSED:
            r["closed"] += 1
            if c.status == "false_positive":
                r["false_positive"] += 1
            if c.resolved:
                r["handle"].append(c.resolved - c.created)
    rule_rows = []
    for r in rules.values():
        fp = _pct(r["false_positive"], r["closed"])
        tip = None
        if r["closed"] >= 3 and (fp or 0) >= 60:
            tip = "Mostly false positives: tune this rule (thresholds, ignore lists) or add suppressions."
        elif r["closed"] >= 3 and (fp or 0) >= 30:
            tip = "Many false positives: review recent dismissals for a common pattern."
        rule_rows.append({**{k: v for k, v in r.items() if k != "handle"}, "fp_pct": fp,
                          "median_close": _med(r["handle"]), "tip": tip})
    rule_rows.sort(key=lambda x: (x["fp_pct"] or 0, x["cases"]), reverse=True)

    # analyst workload
    people = {}
    for c in allc:
        if not c.assignee:
            continue
        p = people.setdefault(c.assignee, {"analyst": c.assignee, "open": 0, "closed": 0, "breaches": 0, "handle": []})
        if c.status not in soc.CLOSED:
            p["open"] += 1
        if c.resolved and c.resolved >= since:
            p["closed"] += 1
            if c.acked:
                p["handle"].append(c.resolved - c.acked)
        st = states[c.id]
        if c.created >= since and ("missed" in (st["ack"]["state"], st["resolve"]["state"]) or st["state"] == "breached"):
            p["breaches"] += 1
    workload = sorted(({**{k: v for k, v in p.items() if k != "handle"}, "median_handle": _med(p["handle"])}
                       for p in people.values()), key=lambda x: (x["open"], x["closed"]), reverse=True)

    at_risk = sorted(({"id": c.id, "ref": soc.case_ref(c.id), "title": c.title, "client": c.client,
                       "severity": c.severity, "assignee": c.assignee, "status": c.status,
                       "sla": states[c.id]} for c in open_now if states[c.id]["state"] in ("at_risk", "breached")),
                     key=lambda x: x["sla"]["due"])
    fp_total = sum(1 for c in period if c.status == "false_positive")
    closed_in_period = sum(1 for c in period if c.status in soc.CLOSED)
    return {
        "days": days, "sla": lim,
        "summary": {
            "opened": len(period), "closed": len(closed), "open_now": len(open_now),
            "auto_opened_pct": _pct(sum(1 for c in period if c.created_by in ("automation", "enricher")), len(period)),
            "auto_contained": sum(1 for c in period if c.action_state == "done"),
            "ack_met_pct": _pct(sum(1 for x in ack_all if x["state"] == "met"), len(ack_all)),
            "resolve_met_pct": _pct(sum(1 for x in res_all if x["state"] == "met"), len(res_all)),
            "mttd": _med(ttd), "mtta": _med([x["took"] for x in ack_all]), "mttr": _med([x["took"] for x in res_all]),
            "fp_pct": _pct(fp_total, closed_in_period), "at_risk": sum(1 for x in at_risk if x["sla"]["state"] == "at_risk"),
            "breached": sum(1 for x in at_risk if x["sla"]["state"] == "breached"),
        },
        "by_severity": by_sev, "trend": trend, "rules": rule_rows, "workload": workload, "at_risk": at_risk[:30],
    }


class SlaRow(BaseModel):
    ack: int = Field(ge=1, le=10080)          # minutes
    resolve: int = Field(ge=5, le=43200)


class SlaBody(BaseModel):
    critical: SlaRow
    high: SlaRow
    medium: SlaRow
    low: SlaRow


@router.put("/soc/sla")
def put_sla(body: SlaBody, actor: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    val = {s: getattr(body, s).model_dump() for s in SEV}
    for s in SEV:
        if val[s]["resolve"] < val[s]["ack"]:
            raise HTTPException(status_code=422, detail=f"{s}: resolve time must be at least the acknowledge time")
    row = db.get(KV, "sla")
    if row:
        row.value = json.dumps(val)
    else:
        db.add(KV(key="sla", value=json.dumps(val)))
    db.commit()
    audit.record(db, actor.username, "sla.update", "all clients",
                 ", ".join(f"{s} {v['ack']}m/{v['resolve']}m" for s, v in val.items())[:300])
    return soc.sla_settings(db)


# ---------- escalation (called by the detection cycle) ----------
def _fmt_left(sec):
    sec = abs(int(sec))
    return f"{sec // 60} min" if sec < 3600 else f"{sec / 3600:.1f} h"


def sla_watch(db):
    """Telegram the assignee (or the client's people) once per case and stage when an SLA is at risk or breached."""
    import detect
    lim = soc.sla_settings(db)
    now = time.time()
    sent = 0
    seeding = db.get(KV, "sla_watch_seeded") is None     # first run: remember what is already late, send nothing
    for c in db.query(Case).filter(Case.status.notin_(soc.CLOSED)):
        st = soc.sla_state(c, lim, now)
        if st["state"] not in ("at_risk", "breached"):
            continue
        key = f"sla_note:{c.id}:{st['stage']}:{st['state']}"
        if db.get(KV, key) is not None:
            continue
        db.add(KV(key=key, value=str(now)))
        db.commit()
        if seeding:
            continue
        what = "acknowledged" if st["stage"] == "ack" else "resolved"
        if st["state"] == "breached":
            head = f"⏰ SLA BREACHED · {soc.case_ref(c.id)} ({c.severity.upper()})"
            line = f"Not {what} within {_fmt_left(st['ack_min' if st['stage'] == 'ack' else 'resolve_min'] * 60)}."
        else:
            head = f"⏳ SLA at risk · {soc.case_ref(c.id)} ({c.severity.upper()})"
            line = f"{_fmt_left(st['due'] - now)} left to get it {what}."
        detect.notify(db, c.client, f"{head}\n{c.title}\nClient: {c.client}\n{line}\n"
                                    + (f"Assigned to {c.assignee}." if c.assignee else "Nobody is assigned."), c.assignee)
        sent += 1
    if seeding:
        db.add(KV(key="sla_watch_seeded", value=str(now)))
        db.commit()
    return sent

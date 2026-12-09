"""Entity investigation: everything Yeam knows about one IP, user account or machine, on one screen."""
import ipaddress
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

import auth
import intel
import soc
import wazuh_client as wazuh
from db import Case, IpBlock, IpReputation, User, get_db

router = APIRouter()

IP_FIELDS = ["data.srcip", "data.dstip", "data.win.eventdata.ipAddress", "data.win.eventdata.destinationIp"]
USER_FIELDS = ["data.srcuser", "data.dstuser", "data.win.eventdata.targetUserName", "data.win.eventdata.subjectUserName"]
FAILED = ["authentication_failed", "authentication_failures", "win_authentication_failed", "invalid_login"]


def _scope(user, client):
    """(clients, agent ids, {agent id: name}) the user may see."""
    if client:
        soc._can(user, client)
        clients = [client]
    elif user.role == "admin":
        clients = [c["name"] for c in wazuh.list_clients()]
    else:
        clients = sorted(auth.allowed_clients(user))
    agents = {}
    for c in clients:
        for a in wazuh.client_agents(c):
            agents[a["id"]] = a
    return clients, agents


def _match(kind, value):
    if kind == "ip":
        return {"bool": {"should": [{"term": {f: value}} for f in IP_FIELDS], "minimum_should_match": 1}}
    if kind == "user":
        return {"bool": {"should": [{"term": {f: {"value": value, "case_insensitive": True}}} for f in USER_FIELDS],
                         "minimum_should_match": 1}}
    return {"term": {"agent.name": value}}


def _buckets(res, name):
    return [{"key": b["key"], "n": b["doc_count"]} for b in res.get("aggregations", {}).get(name, {}).get("buckets", [])]


@router.get("/soc/entity")
def entity(kind: str = Query(..., pattern=r"^(ip|user|host)$"), value: str = Query(..., min_length=1, max_length=128),
           client: str | None = Query(None, pattern=auth.CLIENT_NAME), days: int = Query(7, ge=1, le=90),
           user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    value = value.strip()
    if kind == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid IP address")
    clients, agents = _scope(user, client)
    if kind == "host" and not any(a.get("name") == value for a in agents.values()):
        raise HTTPException(status_code=404, detail="Machine not found")
    ids = list(agents)
    out = {"kind": kind, "value": value, "days": days, "clients": clients}

    # ---- alerts ----
    aggs = {"days": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "min_doc_count": 0,
                                        "extended_bounds": {"min": f"now-{days - 1}d/d", "max": "now/d"}}},
            "rules": {"terms": {"field": "rule.description", "size": 8}},
            "max_level": {"max": {"field": "rule.level"}},
            "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}
    if kind != "host":
        aggs["agents"] = {"terms": {"field": "agent.name", "size": 10}}
    if kind != "ip":
        aggs["src_ips"] = {"terms": {"field": "data.srcip", "size": 8}}
        aggs["win_ips"] = {"terms": {"field": "data.win.eventdata.ipAddress", "size": 8}}
    if kind != "user":
        for i, f in enumerate(USER_FIELDS):
            aggs[f"u{i}"] = {"terms": {"field": f, "size": 8}}
    if kind in ("user", "ip"):
        aggs["failed"] = {"filter": {"terms": {"rule.groups": FAILED}}}
        aggs["success"] = {"filter": {"terms": {"rule.groups": ["authentication_success"]}}}
    alerts, total = [], 0
    if ids:
        body = {"size": 60, "track_total_hits": True, "sort": [{"timestamp": "desc"}], "_source": wazuh.ALERT_FIELDS,
                "query": {"bool": {"filter": [{"terms": {"agent.id": ids}},
                                              {"range": {"@timestamp": {"gte": f"now-{days}d"}}}, _match(kind, value)]}},
                "aggs": aggs}
        try:
            res = wazuh._search(body)
        except Exception as e:
            raise HTTPException(status_code=502, detail="Search failed: " + type(e).__name__)
        total = res["hits"]["total"]["value"]
        alerts = [wazuh._slim(h["_source"]) for h in res["hits"]["hits"]]
        soc.decorate(db, client or (clients[0] if len(clients) == 1 else ""), alerts)
        ag = res.get("aggregations", {})
        users = {}
        for i in range(len(USER_FIELDS)):
            for b in _buckets(res, f"u{i}"):
                if b["key"] and b["key"] not in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") and not b["key"].endswith("$"):
                    users[b["key"]] = users.get(b["key"], 0) + b["n"]
        ips = {}
        for name in ("src_ips", "win_ips"):
            for b in _buckets(res, name):
                if b["key"] not in ("-", "127.0.0.1", "::1"):
                    ips[b["key"]] = ips.get(b["key"], 0) + b["n"]
        out.update({
            "total": total, "max_level": (ag.get("max_level") or {}).get("value"),
            "first_seen": (ag.get("first") or {}).get("value_as_string"), "last_seen": (ag.get("last") or {}).get("value_as_string"),
            "trend": [{"t": b["key"], "n": b["n"]} for b in _buckets(res, "days")],
            "rules": _buckets(res, "rules"), "agents": _buckets(res, "agents"),
            "users": sorted(({"key": k, "n": n} for k, n in users.items()), key=lambda x: -x["n"])[:8],
            "ips": sorted(({"key": k, "n": n} for k, n in ips.items()), key=lambda x: -x["n"])[:8],
            "logins": {"failed": ag.get("failed", {}).get("doc_count"), "success": ag.get("success", {}).get("doc_count")}
            if "failed" in ag else None,
        })
    else:
        out.update({"total": 0, "trend": [], "rules": [], "agents": [], "users": [], "ips": [], "logins": None})
    out["alerts"] = alerts

    # ---- cases ----
    like = f"%{value}%"
    q = db.query(Case).filter(Case.client.in_(clients))
    if kind == "ip":
        q = q.filter(or_(Case.source_ip == value, Case.title.like(like), Case.reason.like(like)))
    elif kind == "host":
        aid = next((a["id"] for a in agents.values() if a.get("name") == value), "?")
        q = q.filter(or_(Case.title.like(like), Case.group_key.like(f"%|{aid}"), Case.group_key.like(f"%|{aid}|%")))
    else:
        q = q.filter(or_(Case.title.like(like), Case.reason.like(like)))
    cases = q.order_by(Case.created.desc()).limit(30).all()
    out["cases"] = [{"id": c.id, "ref": soc.case_ref(c.id), "title": c.title, "severity": c.severity, "status": c.status,
                     "created": c.created, "client": c.client} for c in cases]

    # ---- kind-specific context ----
    if kind == "ip":
        out["scope"] = "public" if soc.is_public(value) else "internal"
        out["reputation"] = soc.rep_view(db.get(IpReputation, value))
        out["intel"] = intel.lookup(db, [value]).get(value.lower())
        now = time.time()
        out["blocks"] = [{"agent": b.agent, "by": b.actor, "ts": b.ts, "until": b.until, "active": b.until > now,
                          "case": soc.case_ref(b.case_id) if b.case_id else None}
                         for b in db.query(IpBlock).filter(IpBlock.ip == value, IpBlock.client.in_(clients))
                         .order_by(IpBlock.ts.desc()).limit(20)]
        out["own_machine"] = next((a.get("name") for a in agents.values() if a.get("ip") == value), None)
    elif kind == "host":
        a = next(a for a in agents.values() if a.get("name") == value)
        os_ = a.get("os") or {}
        full = a   # group listing already carries status, IP, version and last keep-alive
        import detect
        out["machine"] = {"id": a["id"], "ip": a.get("ip") or full.get("ip"), "status": full.get("status") or a.get("status"),
                          "os": " ".join(filter(None, [os_.get("name"), os_.get("version")])) or os_.get("platform"),
                          "version": full.get("version"), "last_seen": full.get("lastKeepAlive"),
                          "maintenance": detect.maintenance_info(db, a["id"])}
    risk = "low"
    if out.get("intel") or (out.get("reputation") or {}).get("verdict") == "malicious" or (out.get("max_level") or 0) >= 12:
        risk = "critical"
    elif any(c["status"] not in soc.CLOSED for c in out["cases"]) or (out.get("max_level") or 0) >= 9:
        risk = "high"
    elif total:
        risk = "medium"
    out["risk"] = risk
    return out

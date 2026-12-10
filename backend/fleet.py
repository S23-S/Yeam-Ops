"""All-clients overview for staff: one card per client, worst first, plus totals across clients.

Admins see every client; analysts only the clients assigned to them; client logins get 403.
Alert numbers come from one indexer query over all machines of the visible clients.
"""
import time

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

import auth
import soc
import wazuh_client as wazuh
from db import Case, ClientProfile, User, get_db

router = APIRouter()
SEVS = ("critical", "high", "medium", "low")
BANDS = [
    {"key": "low", "to": 7},
    {"key": "medium", "from": 7, "to": 9},
    {"key": "high", "from": 9, "to": 12},
    {"key": "critical", "from": 12},
]
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def visible_clients(user):
    names = [c["name"] for c in wazuh.list_clients() if c["name"] != "default"]
    if user.role != "admin":
        allowed = auth.allowed_clients(user)
        names = [n for n in names if n in allowed]
    return names


def _slots(hours):
    step = 3600 if hours <= 48 else 6 * 3600
    end = int(time.time() // step) * step
    n = hours * 3600 // step
    return step, [end - step * i for i in range(n - 1, -1, -1)]


def alert_stats(agent_ids, hours):
    """Per-agent severity counts, alerts over time and top rules, in one indexer query."""
    step, slots = _slots(hours)
    per_agent = {i: dict.fromkeys(SEVS, 0) for i in agent_ids}
    counts = dict.fromkeys(slots, 0)
    rules = []
    if agent_ids:
        from insights import _search

        body = {
            "size": 0,
            "query": {"bool": {
                "filter": [{"terms": {"agent.id": agent_ids}}, {"range": {"@timestamp": {"gte": f"now-{hours}h"}}}],
                "must_not": [{"term": {"rule.groups": "sca"}}],
            }},
            "aggs": {
                "a": {"terms": {"field": "agent.id", "size": 500},
                      "aggs": {"bands": {"range": {"field": "rule.level", "keyed": True, "ranges": BANDS}}}},
                "h": {"date_histogram": {"field": "@timestamp", "fixed_interval": f"{step // 3600}h"}},
                "r": {"terms": {"field": "rule.id", "size": 8},
                      "aggs": {"d": {"terms": {"field": "rule.description", "size": 1}},
                               "lvl": {"max": {"field": "rule.level"}}}},
            },
        }
        aggs = _search("wazuh-alerts-*", body).get("aggregations", {})
        for b in aggs.get("a", {}).get("buckets", []):
            key = str(b["key"])
            if key in per_agent:
                for k in SEVS:
                    per_agent[key][k] = b["bands"]["buckets"].get(k, {}).get("doc_count", 0)
        for b in aggs.get("h", {}).get("buckets", []):
            k = (b["key"] // 1000) // step * step
            if k in counts:
                counts[k] += b["doc_count"]
        for b in aggs.get("r", {}).get("buckets", []):
            d = b["d"]["buckets"]
            rules.append({"id": str(b["key"]), "count": b["doc_count"],
                          "description": d[0]["key"] if d else "", "level": int(b["lvl"]["value"] or 0)})
    return per_agent, [{"t": s * 1000, "n": counts[s]} for s in slots], rules


def _status(c):
    a = c["alerts"]
    if c["sla_breached"] or a["critical"] or c["worst_open"] == "critical":
        return "action"
    if a["high"] or c["open_cases"] or c["machines"]["offline"]:
        return "watch"
    return "ok"


@router.get("/fleet")
def fleet(
    hours: int = Query(24, ge=1, le=168),
    user: User = Depends(soc.analyst),
    db: Session = Depends(get_db),
):
    names = visible_clients(user)
    members, errors = {}, []
    for n in names:
        try:
            members[n] = wazuh.client_agents(n)
        except Exception:
            members[n] = []
            errors.append(n)
    agent_ids = sorted({a["id"] for agents in members.values() for a in agents})
    try:
        per_agent, timeline, rules = alert_stats(agent_ids, hours)
    except Exception:
        per_agent, timeline, rules = {i: dict.fromkeys(SEVS, 0) for i in agent_ids}, [], []
        errors.append("alerts")

    display = {p.client: p.display_name for p in db.query(ClientProfile)}
    settings = soc.sla_settings(db)
    now = time.time()
    cases = {}
    if names:
        for c in db.query(Case).filter(Case.client.in_(names), Case.status.notin_(soc.CLOSED)):
            cases.setdefault(c.client, []).append(c)

    out = []
    for n in names:
        agents = members[n]
        alerts = dict.fromkeys(SEVS, 0)
        for a in agents:
            for k in SEVS:
                alerts[k] += per_agent.get(a["id"], {}).get(k, 0)
        open_cases = cases.get(n, [])
        states = [soc.sla_state(c, settings, now)["state"] for c in open_cases]
        worst = max((c.severity for c in open_cases), key=lambda s: SEV_RANK.get(s, 0), default=None)
        offline = [{"name": a.get("name"), "status": a.get("status"), "last_seen": a.get("lastKeepAlive")}
                   for a in agents if a.get("status") != "active"]
        row = {
            "name": n,
            "display": display.get(n),
            "alerts": alerts,
            "open_cases": len(open_cases),
            "new_cases": sum(1 for c in open_cases if c.status == "new"),
            "worst_open": worst,
            "sla_breached": states.count("breached"),
            "sla_at_risk": states.count("at_risk"),
            "machines": {"total": len(agents), "online": len(agents) - len(offline), "offline": len(offline)},
            "offline": offline[:5],
        }
        row["status"] = _status(row)
        out.append(row)

    rank = {"action": 0, "watch": 1, "ok": 2}
    out.sort(key=lambda c: (rank[c["status"]], -c["sla_breached"], -c["alerts"]["critical"], -c["alerts"]["high"],
                            -c["open_cases"], (c["display"] or c["name"]).lower()))

    # Totals count each machine once, even when it is approved for several clients.
    tot_alerts = dict.fromkeys(SEVS, 0)
    for i in agent_ids:
        for k in SEVS:
            tot_alerts[k] += per_agent.get(i, {}).get(k, 0)
    seen = {}
    for n, agents in members.items():
        for a in agents:
            seen.setdefault(a["id"], {"id": a["id"], "name": a.get("name"), "status": a.get("status"), "clients": []})
            seen[a["id"]]["clients"].append(display.get(n) or n)
    noisy = []
    for i, m in seen.items():
        total = sum(per_agent.get(i, {}).values())
        if total:
            noisy.append({**m, "alerts": total, "high": per_agent[i]["critical"] + per_agent[i]["high"]})
    noisy.sort(key=lambda m: (-m["high"], -m["alerts"]))

    return {
        "hours": hours,
        "generated": now,
        "totals": {
            "clients": len(out),
            "needs_action": sum(1 for c in out if c["status"] == "action"),
            "alerts": tot_alerts,
            "open_cases": sum(c["open_cases"] for c in out),
            "new_cases": sum(c["new_cases"] for c in out),
            "sla_breached": sum(c["sla_breached"] for c in out),
            "sla_at_risk": sum(c["sla_at_risk"] for c in out),
            "machines": len(seen),
            "online": sum(1 for m in seen.values() if m["status"] == "active"),
        },
        "clients": out,
        "timeline": timeline,
        "top_rules": rules,
        "noisy_machines": noisy[:8],
        "errors": errors,
    }

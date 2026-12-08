"""Client security report: one JSON document the dashboard renders as a printable page (Save as PDF)."""
import time

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

import auth
import insights
import soc
import wazuh_client as wazuh
from db import Case, ClientProfile, IpBlock, User, get_db

router = APIRouter()


def _avg(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs)) if xs else None


@router.get("/clients/{name}/report")
def client_report(name: str = Depends(auth.client_access), days: int = Query(7, ge=1, le=90),
                  user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    now = time.time()
    since = now - days * 86400
    prof = db.get(ClientProfile, name)
    agents = wazuh.client_agents(name)
    ids = [a["id"] for a in agents]

    # Alerts (posture/vulnerability scans excluded), activity, attackers
    sev = wazuh.alert_summary(ids, days * 24)
    an = insights.analytics(name=name, days=days, user=user, db=db)
    # Machines and posture
    try:
        machines = wazuh.machines(name)
    except Exception:
        machines = []
    online = sum(1 for m in machines if m.get("status") == "active")
    posture = _avg([(m.get("posture") or {}).get("score") for m in machines])

    # Cases in the period
    rows = db.query(Case).filter(Case.client == name).all()
    opened = [c for c in rows if c.created >= since]
    closed = [c for c in rows if c.resolved and c.resolved >= since]
    still_open = [c for c in rows if c.status not in soc.CLOSED]
    mtta = _avg([c.acked - c.created for c in opened if c.acked])
    mttr = _avg([c.resolved - c.created for c in opened if c.resolved])
    staff = user.role != "client"
    incidents = [{
        "ref": soc.case_ref(c.id), "title": c.title, "severity": c.severity, "status": c.status,
        "created": c.created, "resolved": c.resolved, "auto": c.created_by in ("automation", "enricher"),
        "action": c.action_detail if (staff or c.action_state == "done") else None,
    } for c in sorted(opened, key=lambda c: (soc.SEVERITIES.index(c.severity) if c.severity in soc.SEVERITIES else 0, c.created), reverse=True)][:25]

    # Containment
    blocks = db.query(IpBlock).filter(IpBlock.client == name, IpBlock.ts >= since).all()

    # Vulnerabilities and file integrity
    vu = insights.vuln_summary(name)
    try:
        fim = insights.fim_overview(name=name, days=days, user=user)
        fim_counts = fim.get("counts", {})
        fim_recent = [{"time": c["time"], "agent": c["agent"], "path": c["path"], "event": c["event"]} for c in fim.get("changes", [])[:8]]
    except Exception:
        fim_counts, fim_recent = {}, []

    # Recommendations, most important first
    rec = []
    crit, high = vu["by_severity"].get("Critical", 0), vu["by_severity"].get("High", 0)
    if crit:
        top = next((p for p in vu["top_packages"] if p["critical"]), None)
        rec.append(("critical", f"Patch {crit} critical vulnerabilities"
                    + (f", starting with {top['package']} on {top['agent']}" + (f" ({top['fix']})" if top.get("fix") else "") if top else "") + "."))
    crit_open = [c for c in still_open if c.severity == "critical"]
    if crit_open:
        rec.append(("critical", f"{len(crit_open)} critical case(s) still open: " + ", ".join(soc.case_ref(c.id) for c in crit_open[:5]) + "."))
    offline = [m["name"] for m in machines if m.get("status") != "active"]
    if offline:
        rec.append(("high", f"{len(offline)} machine(s) not reporting ({', '.join(offline[:5])}). Check they are on and the agent is running."))
    if an.get("failed_logins", 0) >= 20:
        rec.append(("high", f"{an['failed_logins']} failed logins this period. Enforce strong passwords and lockout, "
                            "and limit who can reach SSH/RDP from the network."))
    if posture is not None and posture < 60:
        rec.append(("medium", f"Average configuration score is {posture}%. Work through the failed CIS checks on the Machines page."))
    if high:
        rec.append(("medium", f"Plan updates for {high} high-severity vulnerabilities."))
    changes = sum(fim_counts.values()) if fim_counts else 0
    if changes:
        rec.append(("medium", f"Review {changes} change(s) to monitored files and confirm they were planned."))
    if not rec:
        rec.append(("low", "No urgent actions. Keep machines updated and review this report every week."))

    return {
        "client": name, "display": prof.display_name if prof else name, "days": days,
        "period": {"from": since, "to": now}, "generated": now, "generated_by": user.username, "audience": user.role,
        "summary": {
            "alerts": an.get("total", 0), "high_critical": sev.get("critical", 0) + sev.get("high", 0),
            "by_severity": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
            "cases_opened": len(opened), "cases_closed": len(closed), "cases_open_now": len(still_open),
            "mtta_seconds": mtta, "mttr_seconds": mttr,
            "blocked_ips": len({b.ip for b in blocks}), "blocks": len(blocks),
            "failed_logins": an.get("failed_logins", 0),
            "machines": len(machines), "online": online, "posture": posture,
            "vulns": vu["by_severity"], "fim_changes": fim_counts,
        },
        "daily": an.get("daily", []),
        "incidents": incidents,
        "attackers": an.get("top_ips", [])[:8],
        "accounts": an.get("accounts", [])[:6],
        "mitre": [{"name": c["name"], "techniques": c["techniques"][:3]} for c in an.get("mitre", []) if c["techniques"]],
        "top_vulns": vu["top_packages"][:6],
        "machines": [{"name": m["name"], "status": m.get("status"), "os": m.get("os"),
                      "posture": (m.get("posture") or {}).get("score"), "alerts": m.get("alerts")} for m in machines],
        "fim_recent": fim_recent,
        "recommendations": [{"level": l, "text": t} for l, t in rec],
    }

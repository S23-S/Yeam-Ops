"""Tier 2 insight pages: threat analytics, vulnerabilities, file integrity monitoring (FIM)."""
import os
import re
import time

import requests
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

import audit
import auth
import soc
import wazuh_client as wazuh
from db import KV, IpBlock, IpReputation, User, get_db

router = APIRouter()
VULN_INDEX = "wazuh-states-vulnerabilities-*"
FAILED = ["authentication_failed", "authentication_failures", "win_authentication_failed", "invalid_login"]
SUCCESS = ["authentication_success"]
NOISE = ["sca", "vulnerability-detector"]
SEV_ORDER = ["Critical", "High", "Medium", "Low", "-"]
SAFE_Q = re.compile(r"[^A-Za-z0-9._\-: ]")


def _ids(name):
    return [a["id"] for a in wazuh.client_agents(name)]


def _search(index, body):
    r = requests.post(f"{wazuh.INDEXER}/{index}/_search", json=body, verify=wazuh.VERIFY_INDEXER, timeout=15,
                      auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]))
    r.raise_for_status()
    return r.json()


def _fix(cond):
    """Only conditions that name a fixed version are useful ("Package less than 7.0.16")."""
    if cond and re.search(r"less than|lower than|<", cond, re.I):
        m = re.search(r"(?:less than|lower than|<)\s*(?:or equal to\s*)?([\w.:~+-]+)", cond, re.I)
        return ("Update to " + m.group(1) + " or later") if m and "equal" not in cond.lower() else cond
    return None


def _buckets(aggs, name):
    return (aggs.get(name) or {}).get("buckets", [])


# =====================================================================
# Vulnerabilities
# =====================================================================
@router.get("/clients/{name}/vulns/summary")
def vuln_summary(name: str = Depends(auth.client_access)):
    ids = _ids(name)
    empty = {"by_severity": {s: 0 for s in SEV_ORDER}, "total": 0, "machines": [], "top_packages": []}
    if not ids:
        return empty
    body = {"size": 0, "query": {"terms": {"agent.id": ids}}, "aggs": {
        "sev": {"terms": {"field": "vulnerability.severity", "size": 10}},
        "agents": {"terms": {"field": "agent.name", "size": 100},
                   "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 10}},
                            "id": {"terms": {"field": "agent.id", "size": 1}}}},
        "pkg": {"terms": {"field": "package.name", "size": 300},
                "aggs": {"agent": {"terms": {"field": "agent.name", "size": 20},
                                   "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 10}},
                                            "max": {"max": {"field": "vulnerability.score.base"}},
                                            "top": {"top_hits": {"size": 1, "sort": [{"vulnerability.score.base": "desc"}],
                                                                 "_source": ["package.version", "vulnerability.scanner.condition",
                                                                             "vulnerability.id"]}}}}}},
    }}
    try:
        aggs = _search(VULN_INDEX, body)["aggregations"]
    except Exception:
        return {**empty, "error": "Vulnerability data is not available"}
    by_sev = {s: 0 for s in SEV_ORDER}
    for b in _buckets(aggs, "sev"):
        by_sev[b["key"] if b["key"] in by_sev else "-"] += b["doc_count"]
    machines = []
    for b in _buckets(aggs, "agents"):
        s = {x["key"]: x["doc_count"] for x in _buckets(b, "sev")}
        machines.append({"agent": b["key"], "agent_id": (_buckets(b, "id") or [{}])[0].get("key"),
                         "total": b["doc_count"], **{k.lower() if k != "-" else "untriaged": s.get(k, 0) for k in SEV_ORDER}})
    pkgs = []
    for p in _buckets(aggs, "pkg"):
        for a in _buckets(p, "agent"):
            s = {x["key"]: x["doc_count"] for x in _buckets(a, "sev")}
            hit = (a["top"]["hits"]["hits"] or [{}])[0].get("_source", {})
            crit, high = s.get("Critical", 0), s.get("High", 0)
            pkgs.append({
                "package": p["key"], "agent": a["key"], "cves": a["doc_count"], "critical": crit, "high": high,
                "medium": s.get("Medium", 0), "low": s.get("Low", 0), "max_score": a["max"]["value"],
                "version": (hit.get("package") or {}).get("version"),
                "fix": _fix(((hit.get("vulnerability") or {}).get("scanner") or {}).get("condition")),
                "priority": crit * 1000 + high * 50 + (a["max"]["value"] or 0) + a["doc_count"] * 0.1,
            })
    pkgs.sort(key=lambda x: x["priority"], reverse=True)
    return {"by_severity": by_sev, "total": sum(by_sev.values()),
            "machines": sorted(machines, key=lambda m: (m["critical"], m["high"], m["total"]), reverse=True),
            "top_packages": pkgs[:15]}


@router.get("/clients/{name}/vulns")
def vuln_list(name: str = Depends(auth.client_access),
              severity: str | None = Query(None, pattern=r"^(Critical|High|Medium|Low|-)$"),
              agent: str | None = Query(None, max_length=64),
              package: str | None = Query(None, max_length=200),
              q: str | None = Query(None, max_length=60),
              limit: int = Query(200, ge=1, le=500)):
    ids = _ids(name)
    if not ids:
        return {"total": 0, "items": []}
    flt = [{"terms": {"agent.id": ids}}]
    if severity:
        flt.append({"term": {"vulnerability.severity": severity}})
    if agent:
        flt.append({"term": {"agent.name": agent}})
    if package:
        flt.append({"term": {"package.name": package}})
    must = []
    q = SAFE_Q.sub("", q or "").strip()
    if q:
        must.append({"bool": {"should": [
            {"wildcard": {"vulnerability.id": {"value": f"*{q.upper()}*"}}},
            {"wildcard": {"package.name": {"value": f"*{q}*", "case_insensitive": True}}},
            {"match": {"vulnerability.description": q}},
        ], "minimum_should_match": 1}})
    body = {"size": limit, "track_total_hits": True,
            "sort": [{"vulnerability.score.base": {"order": "desc", "missing": "_last"}}],
            "query": {"bool": {"filter": flt, "must": must}},
            "_source": ["agent.name", "agent.id", "package.name", "package.version", "package.type",
                        "vulnerability.id", "vulnerability.severity", "vulnerability.score.base",
                        "vulnerability.description", "vulnerability.reference", "vulnerability.published_at",
                        "vulnerability.detected_at", "vulnerability.scanner.condition", "host.os.full"]}
    try:
        res = _search(VULN_INDEX, body)
    except Exception:
        return {"total": 0, "items": [], "error": "Vulnerability data is not available"}
    items = []
    for h in res["hits"]["hits"]:
        s = h["_source"]
        v, p = s.get("vulnerability", {}), s.get("package", {})
        items.append({
            "cve": v.get("id"), "severity": v.get("severity"), "score": (v.get("score") or {}).get("base"),
            "description": (v.get("description") or "")[:600], "reference": v.get("reference"),
            "published": v.get("published_at"), "detected": v.get("detected_at"),
            "fix": _fix((v.get("scanner") or {}).get("condition")), "package": p.get("name"), "version": p.get("version"),
            "pkg_type": p.get("type"), "agent": (s.get("agent") or {}).get("name"), "os": ((s.get("host") or {}).get("os") or {}).get("full"),
        })
    return {"total": res["hits"]["total"]["value"], "items": items}


# =====================================================================
# Threat analytics (admins and analysts)
# =====================================================================
@router.get("/clients/{name}/analytics")
def analytics(name: str = Depends(auth.client_access), days: int = Query(30, ge=1, le=90),
              user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    ids = _ids(name)
    if not ids:
        return {"days": days, "total": 0}
    base = [{"terms": {"agent.id": ids}}, {"range": {"@timestamp": {"gte": f"now-{days}d/d"}}}]
    auth_filter = lambda groups: {"filter": {"terms": {"rule.groups": groups}}}
    body = {"size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": base, "must_not": [{"terms": {"rule.groups": NOISE}}]}},
            "aggs": {
                "daily": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "min_doc_count": 0,
                                             "extended_bounds": {"min": f"now-{days - 1}d/d", "max": "now/d"}},
                          "aggs": {"hc": {"filter": {"range": {"rule.level": {"gte": 9}}}}}},
                "ip1": {"terms": {"field": "data.srcip", "size": 15},
                        "aggs": {"last": {"max": {"field": "@timestamp"}}, "fail": auth_filter(FAILED),
                                 "lvl": {"max": {"field": "rule.level"}}}},
                "ip2": {"terms": {"field": "data.win.eventdata.ipAddress", "size": 15},
                        "aggs": {"last": {"max": {"field": "@timestamp"}}, "fail": auth_filter(FAILED),
                                 "lvl": {"max": {"field": "rule.level"}}}},
                "rules": {"terms": {"field": "rule.id", "size": 10},
                          "aggs": {"d": {"terms": {"field": "rule.description", "size": 1}},
                                   "lvl": {"max": {"field": "rule.level"}}}},
                "agents": {"terms": {"field": "agent.name", "size": 20},
                           "aggs": {"hc": {"filter": {"range": {"rule.level": {"gte": 9}}}}}},
                "mitre": {"terms": {"field": "rule.mitre.id", "size": 60}},
                "failed": {"filter": {"terms": {"rule.groups": FAILED}}, "aggs": {
                    "u1": {"terms": {"field": "data.srcuser", "size": 10}},
                    "u2": {"terms": {"field": "data.dstuser", "size": 10}},
                    "u3": {"terms": {"field": "data.win.eventdata.targetUserName", "size": 10}},
                    "daily": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "min_doc_count": 0,
                                                 "extended_bounds": {"min": f"now-{days - 1}d/d", "max": "now/d"}}}}},
                "success": {"filter": {"terms": {"rule.groups": SUCCESS}}, "aggs": {
                    "u2": {"terms": {"field": "data.dstuser", "size": 10}},
                    "u3": {"terms": {"field": "data.win.eventdata.targetUserName", "size": 10}},
                    "daily": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "min_doc_count": 0,
                                                 "extended_bounds": {"min": f"now-{days - 1}d/d", "max": "now/d"}}}}},
            }}
    res = _search("wazuh-alerts-*", body)
    a = res["aggregations"]

    daily = [{"t": b["key"], "total": b["doc_count"], "high": b["hc"]["doc_count"],
              "other": b["doc_count"] - b["hc"]["doc_count"]} for b in _buckets(a, "daily")]
    fd = {b["key"]: b["doc_count"] for b in _buckets(a["failed"], "daily")}
    sd = {b["key"]: b["doc_count"] for b in _buckets(a["success"], "daily")}
    auth_daily = [{"t": d["t"], "failed": fd.get(d["t"], 0), "success": sd.get(d["t"], 0)} for d in daily]

    # source IPs: merge Linux + Windows fields, enrich with reputation / blocks / own machine
    import respond
    agents_all = respond._agents()
    ips = {}
    for key in ("ip1", "ip2"):
        for b in _buckets(a, key):
            ip = str(b["key"])
            if ip in ("-", "127.0.0.1", "::1"):
                continue
            x = ips.setdefault(ip, {"ip": ip, "alerts": 0, "failed": 0, "last": 0, "max_level": 0})
            x["alerts"] += b["doc_count"]
            x["failed"] += b["fail"]["doc_count"]
            x["last"] = max(x["last"], b["last"]["value"] or 0)
            x["max_level"] = max(x["max_level"], int(b["lvl"]["value"] or 0))
    now = time.time()
    for ip, x in ips.items():
        rep = db.get(IpReputation, ip)
        x["rep"] = soc.rep_view(rep)
        x["scope"] = "public" if soc.is_public(ip) else "internal"
        x["protected"] = respond.protected(db, ip, agents_all)
        blk = db.query(IpBlock).filter(IpBlock.ip == ip, IpBlock.client == name, IpBlock.until > now).first()
        x["blocked_until"] = blk.until if blk else None
        x["country"] = rep.country if rep else None
    top_ips = sorted(ips.values(), key=lambda x: (x["failed"], x["alerts"]), reverse=True)[:12]

    def users(bucket, keys):
        out = {}
        for k in keys:
            for b in _buckets(bucket, k):
                u = str(b["key"])
                if u and u not in ("-", "SYSTEM", "by"):
                    out[u] = out.get(u, 0) + b["doc_count"]
        return out
    fu, su = users(a["failed"], ("u1", "u2", "u3")), users(a["success"], ("u2", "u3"))
    accounts = sorted(({"user": u, "failed": fu.get(u, 0), "success": su.get(u, 0)} for u in set(fu) | set(su)),
                      key=lambda x: (x["failed"], x["success"]), reverse=True)[:10]

    mitre = mitre_matrix({str(b["key"]): b["doc_count"] for b in _buckets(a, "mitre")})
    return {
        "days": days, "total": res["hits"]["total"]["value"],
        "high": sum(d["high"] for d in daily), "failed_logins": a["failed"]["doc_count"],
        "success_logins": a["success"]["doc_count"], "daily": daily, "auth_daily": auth_daily,
        "top_ips": top_ips, "accounts": accounts,
        "rules": [{"rule_id": b["key"], "description": (_buckets(b, "d") or [{"key": ""}])[0]["key"],
                   "count": b["doc_count"], "level": int(b["lvl"]["value"] or 0)} for b in _buckets(a, "rules")],
        "agents": [{"agent": b["key"], "count": b["doc_count"], "high": b["hc"]["doc_count"]} for b in _buckets(a, "agents")],
        "mitre": mitre,
    }


# ATT&CK enterprise tactic order (columns of the heatmap)
TACTIC_ORDER = ["TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006",
                "TA0007", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040"]
_mitre_cache = {"tactics": None, "tech": {}}


def _mitre_tactics():
    if _mitre_cache["tactics"] is None:
        r = _wapi("GET", "/mitre/tactics", params={"limit": 50, "select": "id,name,external_id"})
        _mitre_cache["tactics"] = {t["id"]: t for t in r.json()["data"]["affected_items"]}
    return _mitre_cache["tactics"]


def _mitre_tech(ext_id):
    if ext_id not in _mitre_cache["tech"]:
        r = _wapi("GET", "/mitre/techniques", params={"q": f"external_id={ext_id}", "select": "external_id,name,tactics"})
        items = r.json()["data"]["affected_items"] if r.ok else []
        _mitre_cache["tech"][ext_id] = items[0] if items else {"external_id": ext_id, "name": ext_id, "tactics": []}
    return _mitre_cache["tech"][ext_id]


def mitre_matrix(counts):
    """{technique id: alert count} -> tactics in ATT&CK order, each with its observed techniques."""
    try:
        tactics = _mitre_tactics()
    except Exception:
        return []
    cols = {t["external_id"]: {"id": t["external_id"], "name": t["name"], "count": 0, "techniques": []}
            for t in tactics.values()}
    for ext, n in counts.items():
        if not re.match(r"^T\d{4}(\.\d{3})?$", ext):
            continue
        tech = _mitre_tech(ext)
        for tid in tech.get("tactics", []):
            col = cols.get((tactics.get(tid) or {}).get("external_id"))
            if col is not None:
                col["techniques"].append({"id": ext, "name": tech.get("name", ext), "count": n})
                col["count"] += n
    for c in cols.values():
        c["techniques"].sort(key=lambda x: x["count"], reverse=True)
    return [cols[k] for k in TACTIC_ORDER if k in cols]


class IpCase(BaseModel):
    ip: str


@router.post("/clients/{name}/ip-case", status_code=201)
def case_from_ip(body: IpCase, name: str = Depends(auth.client_access), user: User = Depends(soc.analyst),
                 db: Session = Depends(get_db)):
    """Open (or reuse) a case for everything one source IP did against this client in 7 days."""
    import ipaddress
    try:
        ip = str(ipaddress.ip_address(body.ip))
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address")
    from db import Case
    existing = (db.query(Case).filter(Case.client == name, Case.source_ip == ip, Case.status.notin_(soc.CLOSED))
                .order_by(Case.created.desc()).first())
    alerts = wazuh.alerts_from_ip(ip, _ids(name), hours=24 * 7, n=200)
    if existing:
        n = soc.link_alerts(db, existing, alerts, user.username)
        if n:
            soc._event(db, existing, user.username, "link", f"+{n} alert(s) from {ip} (from Threat analytics)")
        db.commit()
        return {"id": existing.id, "ref": soc.case_ref(existing.id), "reused": True}
    if not alerts:
        raise HTTPException(status_code=404, detail="No alerts from this IP in the last 7 days")
    sev = soc.band(max(x.get("level") or 0 for x in alerts))
    c = soc.open_case(db, name, f"Activity from {ip}", sev, user.username, alerts,
                      f"Opened from Threat analytics: {len(alerts)} alert(s) from {ip} in 7 days.", source_ip=ip)
    return {"id": c.id, "ref": soc.case_ref(c.id), "reused": False}


# =====================================================================
# File integrity monitoring
# =====================================================================
FIM_START, FIM_END = "<!-- yeam-fim:start -->", "<!-- yeam-fim:end -->"
FIM_BLOCK = FIM_START + """
<!-- Managed by Yeam Ops (baseline v3: FIM + Sysmon). Change it in Yeam: Admin > Automation. -->
<agent_config os="Linux">
  <syscheck>
    <directories realtime="yes" check_all="yes">/etc</directories>
    <directories realtime="yes" check_all="yes" report_changes="yes">/etc/ssh,/etc/sudoers.d,/etc/cron.d,/etc/systemd/system</directories>
    <directories realtime="yes" check_all="yes">/root/.ssh,/var/spool/cron</directories>
  </syscheck>
</agent_config>
<agent_config os="Windows">
  <syscheck>
    <directories realtime="yes" check_all="yes" report_changes="yes">C:\\Windows\\System32\\drivers\\etc</directories>
    <directories realtime="yes" check_all="yes">C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup,C:\\Windows\\System32\\Tasks</directories>
  </syscheck>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</agent_config>
""" + FIM_END
FIM_PATHS = {
    "linux": ["/etc (all files)", "/etc/ssh, /etc/sudoers.d, /etc/cron.d, /etc/systemd/system (with content diffs)",
              "/root/.ssh (SSH keys)", "/var/spool/cron (user crontabs)"],
    "windows": ["C:\\Windows\\System32\\drivers\\etc (hosts file, with diffs)", "Startup folder (all users)",
                "C:\\Windows\\System32\\Tasks (scheduled tasks)",
                "Sysmon events: processes, network connections, DNS (when Sysmon is installed)"],
}
FIM_FIELDS = ["timestamp", "agent.name", "agent.id", "rule.level", "rule.description", "syscheck.path", "syscheck.event",
              "syscheck.changed_attributes", "syscheck.uname_after", "syscheck.size_before", "syscheck.size_after",
              "syscheck.md5_before", "syscheck.md5_after", "syscheck.sha256_after", "syscheck.diff", "syscheck.mode",
              "syscheck.audit.user.name", "syscheck.audit.process.name"]


def _wapi(method, path, **kw):
    tok = wazuh.get_token()
    r = requests.request(method, f"{wazuh.WAZUH_API}{path}", headers={"Authorization": f"Bearer {tok}", **kw.pop("headers", {})},
                         verify=wazuh.VERIFY_API, timeout=15, **kw)
    return r


def _group_conf(group):
    r = _wapi("GET", f"/groups/{group}/files/agent.conf", params={"raw": "true"})
    return r.text if r.ok else "<agent_config>\n</agent_config>\n"


@router.get("/clients/{name}/fim")
def fim_overview(name: str = Depends(auth.client_access), days: int = Query(7, ge=1, le=30),
                 user: User = Depends(auth.current_user)):
    agents = wazuh.client_agents(name)
    out = []
    for a in agents:
        row = {"agent": a.get("name"), "agent_id": a["id"], "status": a.get("status"),
               "platform": (a.get("os") or {}).get("platform"), "files": None, "last_scan": None}
        try:
            r = _wapi("GET", f"/syscheck/{a['id']}", params={"limit": 1})
            row["files"] = r.json()["data"]["total_affected_items"]
            r = _wapi("GET", f"/syscheck/{a['id']}/last_scan")
            row["last_scan"] = (r.json()["data"]["affected_items"] or [{}])[0].get("end")
        except Exception:
            pass
        out.append(row)
    ids = [a["id"] for a in agents]
    changes, counts = [], {}
    if ids:
        body = {"size": 100, "sort": [{"timestamp": "desc"}], "_source": FIM_FIELDS, "track_total_hits": True,
                "query": {"bool": {"filter": [{"terms": {"agent.id": ids}}, {"term": {"rule.groups": "syscheck"}},
                                              {"range": {"@timestamp": {"gte": f"now-{days}d"}}}]}},
                "aggs": {"ev": {"terms": {"field": "syscheck.event", "size": 5}}}}
        try:
            res = _search("wazuh-alerts-*", body)
            counts = {b["key"]: b["doc_count"] for b in _buckets(res["aggregations"], "ev")}
            for h in res["hits"]["hits"]:
                s, sc = h["_source"], h["_source"].get("syscheck", {})
                changes.append({
                    "time": s.get("timestamp"), "agent": (s.get("agent") or {}).get("name"),
                    "path": sc.get("path"), "event": sc.get("event"), "changed": sc.get("changed_attributes") or [],
                    "user": sc.get("uname_after") or ((sc.get("audit") or {}).get("user") or {}).get("name"),
                    "process": ((sc.get("audit") or {}).get("process") or {}).get("name"),
                    "size_before": sc.get("size_before"), "size_after": sc.get("size_after"),
                    "md5_before": sc.get("md5_before"), "md5_after": sc.get("md5_after"),
                    "diff": (sc.get("diff") or "")[:4000] if user.role != "client" else None,
                    "level": (s.get("rule") or {}).get("level"), "mode": sc.get("mode"),
                })
        except Exception:
            pass
    try:
        realtime = _has_baseline(_group_conf(name))
    except Exception:
        realtime = None
    from db import SessionLocal
    with SessionLocal() as db:
        baseline = _kv(db, "fim_baseline", "0") == "1"
    return {"agents": out, "changes": changes, "counts": counts, "realtime": realtime, "baseline": baseline,
            "paths": FIM_PATHS, "days": days}


@router.get("/clients/{name}/fim/files")
def fim_files(name: str = Depends(auth.client_access), agent_id: str = Query(..., pattern=r"^[0-9]{3,6}$"),
              q: str | None = Query(None, max_length=80), user: User = Depends(soc.analyst)):
    if agent_id not in _ids(name):
        raise HTTPException(status_code=404, detail="Machine not found")
    params = {"limit": 50, "sort": "-mtime"}
    q = (q or "").strip()
    if q:
        params["search"] = q
    r = _wapi("GET", f"/syscheck/{agent_id}", params=params)
    if not r.ok:
        raise HTTPException(status_code=502, detail="Wazuh did not return FIM data")
    d = r.json()["data"]
    keep = ("file", "mtime", "date", "size", "uname", "perm", "type", "sha256")
    return {"total": d["total_affected_items"], "items": [{k: x.get(k) for k in keep} for x in d["affected_items"]]}


def _kv(db, key, default=None):
    row = db.get(KV, key)
    return row.value if row else default


def _kv_set(db, key, value):
    row = db.get(KV, key)
    if row:
        row.value = value
    else:
        db.add(KV(key=key, value=value))
    db.commit()


def _groups():
    return [c["name"] for c in wazuh._raw_list_clients()]


def _group_agent_ids(group):
    r = _wapi("GET", f"/groups/{group}/agents", params={"select": "id", "limit": 500})
    return [a["id"] for a in r.json()["data"]["affected_items"]] if r.ok else []


def _norm(text):
    """Wazuh re-indents agent.conf when it saves it, so compare content without whitespace."""
    return "\n".join(line.strip() for line in (text or "").splitlines() if line.strip())


def _has_baseline(conf):
    return _norm(FIM_BLOCK) in _norm(conf)


def apply_fim(db, group, enabled):
    """Make one group's agent.conf match the baseline. Returns 'unchanged', 'applied' or an error string."""
    conf = _group_conf(group)
    want = re.sub(re.escape(FIM_START) + r".*?" + re.escape(FIM_END) + r"\n?", "", conf, flags=re.S).rstrip() + "\n"
    if enabled:
        want = want.rstrip() + "\n\n" + FIM_BLOCK + "\n"
    if _norm(want) == _norm(conf) or (enabled and _has_baseline(conf)):
        return "unchanged"
    r = _wapi("PUT", f"/groups/{group}/configuration", data=want.encode(),
              headers={"Content-Type": "application/xml"})
    if not r.ok or r.json().get("error"):
        return "error: " + r.text[:160]
    # Agents restart to load shared config; detection must not treat that as tampering.
    until = str(time.time() + 600)
    for aid in _group_agent_ids(group):
        _kv_set(db, f"expected_restart:{aid}", until)
    return "applied"


def fim_status(db):
    enabled = _kv(db, "fim_baseline", "0") == "1"
    groups = []
    for g in _groups():
        try:
            conf = _group_conf(g)
            ok = _has_baseline(conf)
            groups.append({"group": g, "applied": ok, "outdated": FIM_START in conf and not ok})
        except Exception:
            groups.append({"group": g, "applied": None, "outdated": False})
    return {"enabled": enabled, "paths": FIM_PATHS, "groups": groups}


def reconcile_fim(db):
    """Called by the background service: keep every client group on the baseline (new clients included)."""
    choice = _kv(db, "fim_baseline")
    if choice is None:          # nobody has chosen yet: leave group configs alone
        return []
    if time.time() - float(_kv(db, "fim_reconcile_ts", "0") or 0) < 600:
        return []
    _kv_set(db, "fim_reconcile_ts", str(time.time()))
    enabled = choice == "1"
    done = []
    for g in _groups():
        try:
            res = apply_fim(db, g, enabled)
        except Exception as e:
            res = "error: " + type(e).__name__
        if res != "unchanged":
            done.append((g, res))
    return done


class FimBaseline(BaseModel):
    enabled: bool


@router.get("/automation/fim")
def get_fim_baseline(user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    return fim_status(db)


@router.put("/automation/fim")
def put_fim_baseline(body: FimBaseline, user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    _kv_set(db, "fim_baseline", "1" if body.enabled else "0")
    results = {}
    for g in _groups():
        try:
            results[g] = apply_fim(db, g, body.enabled)
        except Exception as e:
            results[g] = "error: " + type(e).__name__
    _kv_set(db, "fim_reconcile_ts", str(time.time()))
    audit.record(db, user.username, "fim.baseline", "all clients",
                 ("ON " if body.enabled else "OFF ") + ", ".join(f"{g}={r[:12]}" for g, r in results.items())[:280])
    return {**fim_status(db), "results": results}


# =====================================================================
# Threat hunting (admins and analysts)
# =====================================================================
HUNT_FIELDS = {
    "ip": ["data.srcip", "data.dstip", "data.win.eventdata.ipAddress", "agent.ip"],
    "user": ["data.srcuser", "data.dstuser", "data.win.eventdata.targetUserName", "data.win.eventdata.subjectUserName"],
    "file": ["syscheck.path", "data.win.eventdata.image", "data.win.eventdata.targetFilename"],
    "hash": ["syscheck.md5_after", "syscheck.sha1_after", "syscheck.sha256_after", "syscheck.md5_before",
             "syscheck.sha256_before", "data.win.eventdata.hashes"],
    "rule": ["rule.id", "rule.mitre.id"],
    "text": ["rule.description", "agent.name"],
}


def _wild(v):
    bs = chr(92)   # backslash
    return v.replace(bs, bs + bs).replace("*", bs + "*").replace("?", bs + "?")


@router.get("/clients/{name}/hunt")
def hunt(name: str = Depends(auth.client_access), q: str = Query(..., min_length=2, max_length=120),
         field: str = Query("any", pattern=r"^(any|ip|user|file|hash|rule|text)$"),
         days: int = Query(7, ge=1, le=90), agent: str | None = Query(None, max_length=64),
         rule_id: str | None = Query(None, pattern=r"^[0-9]{1,12}$"),
         user: User = Depends(soc.analyst)):
    ids = _ids(name)
    if not ids:
        return {"total": 0, "items": [], "facets": {}}
    q = q.strip()
    groups = list(HUNT_FIELDS) if field == "any" else [field]
    should = []
    for g in groups:
        for f in HUNT_FIELDS[g]:
            if g in ("rule",):
                should.append({"term": {f: q}})
            else:
                should.append({"wildcard": {f: {"value": f"*{_wild(q)}*", "case_insensitive": True}}})
    if field == "any":
        should.append({"match_phrase": {"full_log": q}})
        should.append({"match_phrase": {"data.win.system.message": q}})
    flt = [{"terms": {"agent.id": ids}}, {"range": {"@timestamp": {"gte": f"now-{days}d"}}},
           {"bool": {"should": should, "minimum_should_match": 1}}]
    if agent:
        flt.append({"term": {"agent.name": agent}})
    if rule_id:
        flt.append({"term": {"rule.id": rule_id}})
    body = {"size": 200, "track_total_hits": True, "sort": [{"timestamp": "desc"}],
            "_source": wazuh.ALERT_FIELDS + ["syscheck.path", "syscheck.event", "data.dstuser", "data.srcuser"],
            "query": {"bool": {"filter": flt}},
            "aggs": {"agents": {"terms": {"field": "agent.name", "size": 10}},
                     "rules": {"terms": {"field": "rule.id", "size": 10},
                               "aggs": {"d": {"terms": {"field": "rule.description", "size": 1}}}},
                     "days": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "min_doc_count": 1}}}}
    try:
        res = _search("wazuh-alerts-*", body)
    except requests.HTTPError as e:
        raise HTTPException(status_code=400, detail="Search failed: " + (e.response.text[:120] if e.response is not None else ""))
    items = []
    for h in res["hits"]["hits"]:
        s = h["_source"]
        a = wazuh._slim(s)
        sc = s.get("syscheck") or {}
        a["fim_path"], a["fim_event"] = sc.get("path"), sc.get("event")
        d = s.get("data") or {}
        a["users"] = [x for x in (d.get("srcuser"), d.get("dstuser"), a.get("win_target_user"), a.get("win_subject_user")) if x]
        items.append(a)
    ag = res["aggregations"]
    return {
        "total": res["hits"]["total"]["value"], "items": items,
        "facets": {
            "agents": [{"key": b["key"], "n": b["doc_count"]} for b in _buckets(ag, "agents")],
            "rules": [{"key": b["key"], "n": b["doc_count"], "label": (_buckets(b, "d") or [{"key": ""}])[0]["key"]} for b in _buckets(ag, "rules")],
            "days": [{"t": b["key"], "n": b["doc_count"]} for b in _buckets(ag, "days")],
        },
    }

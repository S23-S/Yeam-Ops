import os

import requests
import urllib3

WAZUH_API = os.environ.get("WAZUH_API_URL", "https://localhost:55000")
INDEXER = os.environ.get("WAZUH_INDEXER_URL", "https://localhost:9200")
# TLS verification: a CA bundle path per service. Without one we fall back to no verification (lab mode)
# and say so once in the log; the watchdog reports it too.
VERIFY_API = os.environ.get("WAZUH_API_CA") or False
VERIFY_INDEXER = os.environ.get("WAZUH_INDEXER_CA") or False
if not (VERIFY_API and VERIFY_INDEXER):
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    print("wazuh_client: TLS verification to Wazuh is OFF (set WAZUH_API_CA / WAZUH_INDEXER_CA)", flush=True)

# Only fetch the fields a dashboard needs, not the whole alert document.
ALERT_FIELDS = [
    "id", "timestamp", "full_log",
    "agent.id", "agent.name",
    "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre.id",
    "data.sca.check.result", "data.sca.check.title",
    "data.win.system.eventID", "data.win.system.message",
    "data.win.eventdata.targetUserName", "data.win.eventdata.subjectUserName",
    "data.win.eventdata.ipAddress", "data.win.eventdata.logonType",
]


def get_token():
    r = requests.post(
        f"{WAZUH_API}/security/user/authenticate?raw=true",
        auth=(os.environ["WAZUH_API_USER"], os.environ["WAZUH_API_PASSWORD"]),
        verify=VERIFY_API,
        timeout=10,
    )
    r.raise_for_status()
    return r.text


def _call(method, path, **kwargs):
    r = requests.request(
        method,
        f"{WAZUH_API}{path}",
        headers={"Authorization": f"Bearer {get_token()}"},
        verify=VERIFY_API,
        timeout=10,
        **kwargs,
    )
    r.raise_for_status()
    return r.json()


def list_agents():
    return _call("GET", "/agents")["data"]["affected_items"]


def list_clients():
    items = _call("GET", "/groups")["data"]["affected_items"]
    return [{"name": g["name"], "agents": g.get("count", 0)} for g in items]


def create_client(name):
    return _call("POST", "/groups", json={"group_id": name})


def delete_client(name):
    return _call("DELETE", "/groups", params={"groups_list": name})


def client_agents(name):
    return _call("GET", f"/groups/{name}/agents")["data"]["affected_items"]


def assign_agent(agent_id, name):
    return _call("PUT", f"/agents/{agent_id}/group/{name}")


def _slim(src):
    rule = src.get("rule", {})
    agent = src.get("agent", {})
    check = src.get("data", {}).get("sca", {}).get("check", {})
    win = src.get("data", {}).get("win", {})
    wsys = win.get("system", {})
    wdata = win.get("eventdata", {})
    return {
        "id": src.get("id"),
        "time": src.get("timestamp"),
        "agent_id": agent.get("id"),
        "agent": agent.get("name"),
        "level": rule.get("level"),
        "rule_id": rule.get("id"),
        "description": rule.get("description"),
        "groups": rule.get("groups", []),
        "mitre": rule.get("mitre", {}).get("id", []),
        "log": (src.get("full_log") or "")[:300],
        "check_result": check.get("result"),
        "check_title": check.get("title"),
        "win_event_id": wsys.get("eventID"),
        "win_message": (wsys.get("message") or "")[:300] or None,
        "win_target_user": wdata.get("targetUserName"),
        "win_subject_user": wdata.get("subjectUserName"),
        "win_source_ip": wdata.get("ipAddress"),
        "win_logon_type": wdata.get("logonType"),
    }


def latest_alerts(n=5, agent_ids=None, min_level=0, category=None):
    # A client with no agents must return nothing, never everything.
    if agent_ids is not None and not agent_ids:
        return []

    filters, must_not = [], []
    if agent_ids is not None:
        filters.append({"terms": {"agent.id": agent_ids}})
    if min_level:
        filters.append({"range": {"rule.level": {"gte": min_level}}})
    if category == "posture":
        filters.append({"term": {"rule.groups": "sca"}})
    elif category == "threats":
        must_not.append({"term": {"rule.groups": "sca"}})

    body = {
        "size": n,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ALERT_FIELDS,
        "query": {"bool": {"filter": filters, "must_not": must_not}},
    }
    r = requests.post(
        f"{INDEXER}/wazuh-alerts-*/_search",
        json=body,
        auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]),
        verify=VERIFY_INDEXER,
        timeout=10,
    )
    r.raise_for_status()
    return [_slim(h["_source"]) for h in r.json()["hits"]["hits"]]


def alert_summary(agent_ids, hours=24):
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "hours": hours}
    if not agent_ids:
        return out
    body = {
        "size": 0,
        "query": {"bool": {
            "filter": [
                {"terms": {"agent.id": agent_ids}},
                {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
            ],
            "must_not": [{"term": {"rule.groups": "sca"}}],
        }},
        "aggs": {"bands": {"range": {
            "field": "rule.level",
            "keyed": True,
            "ranges": [
                {"key": "low", "to": 7},
                {"key": "medium", "from": 7, "to": 9},
                {"key": "high", "from": 9, "to": 12},
                {"key": "critical", "from": 12},
            ],
        }}},
    }
    r = requests.post(
        f"{INDEXER}/wazuh-alerts-*/_search",
        json=body,
        auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]),
        verify=VERIFY_INDEXER,
        timeout=10,
    )
    r.raise_for_status()
    buckets = r.json()["aggregations"]["bands"]["buckets"]
    for k in ("critical", "high", "medium", "low"):
        out[k] = buckets.get(k, {}).get("doc_count", 0)
    return out


# Allowlist, not blocklist: anything not listed here is hidden from the client role.
CLIENT_SAFE = (
    "id", "time", "agent", "level", "description",
    "groups", "mitre", "check_result", "check_title",
)


def redact_for_client(alert):
    return {k: alert.get(k) for k in CLIENT_SAFE}


def alerts_since(ts, min_level, n=50):
    """New non-posture alerts after timestamp ts, oldest first."""
    body = {
        "size": n,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "_source": ["@timestamp", "agent.id", "agent.name", "rule.level", "rule.description", "rule.id", "data.srcip"],
        "query": {"bool": {
            "filter": [
                {"range": {"@timestamp": {"gt": ts}}},
                {"range": {"rule.level": {"gte": min_level}}},
            ],
            "must_not": [{"term": {"rule.groups": "sca"}}],
        }},
    }
    r = requests.post(
        f"{INDEXER}/wazuh-alerts-*/_search",
        json=body,
        auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]),
        verify=VERIFY_INDEXER,
        timeout=10,
    )
    r.raise_for_status()
    out = []
    for h in r.json()["hits"]["hits"]:
        s = h["_source"]
        out.append({
            "ts": s["@timestamp"],
            "agent_id": s.get("agent", {}).get("id"),
            "agent": s.get("agent", {}).get("name"),
            "level": s.get("rule", {}).get("level", 0),
            "description": s.get("rule", {}).get("description", ""),
            "rule_id": s.get("rule", {}).get("id"),
            "src_ip": (s.get("data") or {}).get("srcip"),
        })
    return out


def alert_timeline(agent_ids, hours=24):
    """Alerts per hour for the last N hours (posture checks excluded), oldest first."""
    import time as _t

    now_h = int(_t.time() // 3600) * 3600
    slots = [now_h - 3600 * i for i in range(hours - 1, -1, -1)]
    counts = {s: 0 for s in slots}
    if agent_ids:
        body = {
            "size": 0,
            "query": {"bool": {
                "filter": [
                    {"terms": {"agent.id": agent_ids}},
                    {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                ],
                "must_not": [{"term": {"rule.groups": "sca"}}],
            }},
            "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}},
        }
        r = requests.post(
            f"{INDEXER}/wazuh-alerts-*/_search",
            json=body,
            auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]),
            verify=VERIFY_INDEXER,
            timeout=10,
        )
        r.raise_for_status()
        for b in r.json()["aggregations"]["h"]["buckets"]:
            k = b["key"] // 1000
            if k in counts:
                counts[k] = b["doc_count"]
    return [{"t": s * 1000, "n": counts[s]} for s in slots]


_tok = {"v": None, "t": 0.0}


def _cached_get(path):
    """GET a Wazuh API path, reusing one login token for about 10 minutes."""
    import time as _t

    def login():
        _tok["v"], _tok["t"] = get_token(), _t.time()

    def fetch():
        return requests.get(
            f"{WAZUH_API}{path}",
            headers={"Authorization": f"Bearer {_tok['v']}"},
            verify=VERIFY_API,
            timeout=10,
        )

    if _tok["v"] is None or _t.time() - _tok["t"] > 600:
        login()
    r = fetch()
    if r.status_code == 401:
        login()
        r = fetch()
    r.raise_for_status()
    return r.json()


def agent_posture(agent_id):
    try:
        items = _cached_get(f"/sca/{agent_id}")["data"]["affected_items"]
    except Exception:
        return None
    if not items:
        return None
    p = max(items, key=lambda x: x.get("total_checks") or 0)
    return {
        "policy": p.get("name"),
        "score": p.get("score"),
        "passed": p.get("pass"),
        "failed": p.get("fail"),
        "total": p.get("total_checks"),
        "last_scan": p.get("end_scan"),
    }


def alert_counts_by_agent(agent_ids, hours=24):
    out = {i: {"critical": 0, "high": 0, "medium": 0, "low": 0} for i in agent_ids}
    if not agent_ids:
        return out
    body = {
        "size": 0,
        "query": {"bool": {
            "filter": [
                {"terms": {"agent.id": agent_ids}},
                {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
            ],
            "must_not": [{"term": {"rule.groups": "sca"}}],
        }},
        "aggs": {"a": {
            "terms": {"field": "agent.id", "size": 200},
            "aggs": {"bands": {"range": {
                "field": "rule.level",
                "keyed": True,
                "ranges": [
                    {"key": "low", "to": 7},
                    {"key": "medium", "from": 7, "to": 9},
                    {"key": "high", "from": 9, "to": 12},
                    {"key": "critical", "from": 12},
                ],
            }}},
        }},
    }
    r = requests.post(
        f"{INDEXER}/wazuh-alerts-*/_search",
        json=body,
        auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]),
        verify=VERIFY_INDEXER,
        timeout=10,
    )
    r.raise_for_status()
    for b in r.json()["aggregations"]["a"]["buckets"]:
        key = str(b["key"])
        if key in out:
            for k in out[key]:
                out[key][k] = b["bands"]["buckets"].get(k, {}).get("doc_count", 0)
    return out


def machines(name, with_ip=False):
    agents = client_agents(name)[:100]
    ids = [a["id"] for a in agents]
    counts = alert_counts_by_agent(ids)
    out = []
    for a in agents:
        os_ = a.get("os") or {}
        m = {
            "id": a.get("id"),
            "name": a.get("name"),
            "status": a.get("status"),
            "os": os_.get("name"),
            "os_version": os_.get("version"),
            "last_seen": a.get("lastKeepAlive"),
            "date_added": a.get("dateAdd"),
            "alerts": counts.get(a["id"]),
            "posture": agent_posture(a["id"]),
        }
        if with_ip:
            m["ip"] = a.get("ip")
            m["agent_version"] = a.get("version")
        out.append(m)
    return out


# ---- Approval layer: only approved machines count for a client ----
if "_raw_client_agents" not in globals():
    _raw_client_agents = client_agents


def _approved_ids(client):
    from db import ApprovedAgent, SessionLocal

    with SessionLocal() as db:
        return {r.agent_id for r in db.query(ApprovedAgent).filter_by(client=client)}


def client_agents(name):
    """Approved machines of a client. (Redefines the function defined earlier in this file.)"""
    ok = _approved_ids(name)
    return [a for a in _raw_client_agents(name) if a.get("id") in ok]


def pending_agents(name):
    ok = _approved_ids(name)
    return [a for a in _raw_client_agents(name) if a.get("id") not in ok]


def approved_groups():
    """agent id -> set of client names it is approved for."""
    from db import ApprovedAgent, SessionLocal

    out = {}
    with SessionLocal() as db:
        for r in db.query(ApprovedAgent):
            out.setdefault(r.agent_id, set()).add(r.client)
    return out


# ---- Client list with display names and approved-machine counts ----
if "_raw_list_clients" not in globals():
    _raw_list_clients = list_clients


def list_clients():
    """Clients with display names. (Redefines the function defined earlier in this file.)"""
    from db import ClientProfile, SessionLocal

    with SessionLocal() as db:
        display = {r.client: r.display_name for r in db.query(ClientProfile)}
    out = []
    for c in _raw_list_clients():
        c = dict(c)
        c["display"] = display.get(c["name"])
        if c["name"] != "default":
            c["agents"] = len(_approved_ids(c["name"]))
        out.append(c)
    return out


# ---- SOC additions: source IP on alerts, fetch by id, recent source IPs ----
ALERT_FIELDS.append("data.srcip")
if "_slim_base" not in globals():
    _slim_base = _slim


def _slim(src):
    """Adds src_ip (Linux data.srcip or Windows ipAddress). (Redefines _slim above.)"""
    out = _slim_base(src)
    out["src_ip"] = src.get("data", {}).get("srcip") or out.get("win_source_ip")
    return out


def _search(body):
    r = requests.post(
        f"{INDEXER}/wazuh-alerts-*/_search",
        json=body,
        auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]),
        verify=VERIFY_INDEXER,
        timeout=10,
    )
    r.raise_for_status()
    return r.json()


def alerts_by_ids(alert_ids, agent_ids):
    """The given alerts, but only those raised by agent_ids (so a client can't reach others)."""
    if not alert_ids or not agent_ids:
        return []
    body = {
        "size": len(alert_ids),
        "_source": ALERT_FIELDS,
        "query": {"bool": {"filter": [
            {"terms": {"id": list(alert_ids)}},
            {"terms": {"agent.id": list(agent_ids)}},
        ]}},
    }
    return [_slim(h["_source"]) for h in _search(body)["hits"]["hits"]]


def alerts_from_ip(ip, agent_ids, hours=24, n=50):
    if not agent_ids:
        return []
    body = {
        "size": n,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ALERT_FIELDS,
        "query": {"bool": {"filter": [
            {"terms": {"agent.id": list(agent_ids)}},
            {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
            {"bool": {"should": [
                {"term": {"data.srcip": ip}},
                {"term": {"data.win.eventdata.ipAddress": ip}},
            ], "minimum_should_match": 1}},
        ]}},
    }
    return [_slim(h["_source"]) for h in _search(body)["hits"]["hits"]]


def recent_source_ips(hours=2, size=200):
    """{ip: set(agent ids)} for source IPs seen in alerts in the last N hours."""
    out = {}
    for field in ("data.srcip", "data.win.eventdata.ipAddress"):
        body = {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
            "aggs": {"ip": {"terms": {"field": field, "size": size},
                            "aggs": {"ag": {"terms": {"field": "agent.id", "size": 50}}}}},
        }
        try:
            buckets = _search(body)["aggregations"]["ip"]["buckets"]
        except Exception:
            continue
        for b in buckets:
            out.setdefault(str(b["key"]), set()).update(str(x["key"]) for x in b["ag"]["buckets"])
    return out


# ---- Sysmon / endpoint fields: process, network destination, DNS, hashes, users ----
ALERT_FIELDS.extend([
    "data.dstip", "data.srcuser", "data.dstuser",
    "data.win.eventdata.image", "data.win.eventdata.commandLine", "data.win.eventdata.parentImage",
    "data.win.eventdata.destinationIp", "data.win.eventdata.destinationPort", "data.win.eventdata.queryName",
    "data.win.eventdata.hashes", "data.win.eventdata.user", "data.win.eventdata.targetFilename",
    "syscheck.sha256_after",
])
if "_slim_sysmon_base" not in globals():
    _slim_sysmon_base = _slim


def _slim(src):
    """Adds process / destination / DNS / hash / user fields when present. (Redefines _slim above.)"""
    out = _slim_sysmon_base(src)
    d = src.get("data") or {}
    w = (d.get("win") or {}).get("eventdata") or {}
    extra = {
        "dst_ip": d.get("dstip") or w.get("destinationIp"), "dst_port": w.get("destinationPort"),
        "dns_query": w.get("queryName"), "hashes": w.get("hashes"),
        "process": w.get("image"), "cmdline": (w.get("commandLine") or "")[:400] or None, "parent": w.get("parentImage"),
        "proc_user": w.get("user"), "target_file": w.get("targetFilename"),
        "src_user": d.get("srcuser"), "dst_user": d.get("dstuser"),
        "sha256": (src.get("syscheck") or {}).get("sha256_after"),
    }
    out.update({k: v for k, v in extra.items() if v})
    return out

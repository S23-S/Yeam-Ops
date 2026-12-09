"""Threat-intel feeds: download public indicator lists and match IPs, domains and file hashes.

Keyless feeds work out of the box. abuse.ch ThreatFox (IPs, domains, hashes of current malware)
needs a free Auth-Key since Oct 2026: put ABUSECH_AUTH_KEY=... in .env to turn it on.
Refreshed by the background service every few hours; indicators not seen for 14 days are dropped.
"""
import ipaddress
import json
import os
import re
import time

import requests
from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy import func
from sqlalchemy.orm import Session

import audit
import auth
import soc
from db import KV, IntelIoc, User, get_db

router = APIRouter()
REFRESH_SECONDS = int(os.environ.get("INTEL_REFRESH_HOURS", "6")) * 3600
KEEP_SECONDS = 14 * 86400
UA = {"User-Agent": "yeam-ops-intel/1.0"}
HASH = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$")
FEEDS = {
    "feodo": {"label": "abuse.ch Feodo Tracker", "about": "Botnet command-and-control servers (Emotet, Dridex, QakBot...).",
              "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json", "kinds": "IP"},
    "et_compromised": {"label": "Emerging Threats compromised IPs", "about": "Hosts known to be compromised and attacking others.",
                       "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "kinds": "IP"},
    "threatfox": {"label": "abuse.ch ThreatFox", "about": "Current malware infrastructure: IPs, domains and file hashes.",
                  "url": "https://threatfox-api.abuse.ch/api/v1/", "kinds": "IP, domain, hash", "needs_key": True},
}


def _ip(v):
    try:
        ip = ipaddress.ip_address(v.strip())
        return str(ip) if ip.is_global else None
    except ValueError:
        return None


def _get(url):
    r = requests.get(url, timeout=30, headers=UA)
    r.raise_for_status()
    return r


def fetch_feodo():
    out = []
    for row in _get(FEEDS["feodo"]["url"]).json():
        ip = _ip(str(row.get("ip_address", "")))
        if ip:
            out.append((ip, "ip", f"C2 · {row.get('malware') or 'botnet'}"))
    return out


def fetch_et_compromised():
    out = []
    for line in _get(FEEDS["et_compromised"]["url"]).text.splitlines():
        ip = _ip(line.split("#")[0])
        if ip:
            out.append((ip, "ip", "Compromised host"))
    return out


def fetch_threatfox():
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        return None
    r = requests.post(FEEDS["threatfox"]["url"], json={"query": "get_iocs", "days": 7}, timeout=60,
                      headers={**UA, "Auth-Key": key})
    r.raise_for_status()
    data = r.json()
    if data.get("query_status") not in ("ok", "no_result"):
        raise RuntimeError(str(data.get("query_status"))[:60])
    out = []
    for row in data.get("data") or []:
        ioc, kind = str(row.get("ioc") or "").strip().lower(), str(row.get("ioc_type") or "")
        label = f"{row.get('threat_type') or 'malware'} · {row.get('malware_printable') or '?'}"[:120]
        if kind.startswith("ip"):
            ip = _ip(ioc.rsplit(":", 1)[0])
            if ip:
                out.append((ip, "ip", label))
        elif kind == "domain" and "." in ioc:
            out.append((ioc, "domain", label))
        elif kind.endswith("_hash") and HASH.match(ioc):
            out.append((ioc, "hash", label))
    return out


FETCHERS = {"feodo": fetch_feodo, "et_compromised": fetch_et_compromised, "threatfox": fetch_threatfox}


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


def refresh(db, force=False):
    """Download every feed (at most every REFRESH_SECONDS unless forced). Returns {feed: count | error}."""
    if not force and time.time() - float(_kv(db, "intel_ts", "0") or 0) < REFRESH_SECONDS:
        return None
    _kv_set(db, "intel_ts", str(time.time()))
    now = time.time()
    status = {}
    for name, fn in FETCHERS.items():
        try:
            rows = fn()
        except Exception as e:
            status[name] = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:100]}", "at": now}
            continue
        if rows is None:
            status[name] = {"ok": None, "error": "Needs ABUSECH_AUTH_KEY (free at auth.abuse.ch)", "at": now}
            continue
        seen = {}
        for value, kind, label in rows:
            seen[value[:128]] = (kind, label)
        have = {r.value: r for r in db.query(IntelIoc).filter(IntelIoc.source == name)}
        for value, (kind, label) in seen.items():
            row = have.get(value) or db.get(IntelIoc, value)
            if row is None:
                db.add(IntelIoc(value=value, kind=kind, source=name, label=label, first_seen=now, last_seen=now))
            else:
                row.last_seen, row.label = now, label
        db.commit()
        status[name] = {"ok": True, "count": len(seen), "at": now}
    db.query(IntelIoc).filter(IntelIoc.last_seen < now - KEEP_SECONDS).delete()
    db.commit()
    _kv_set(db, "intel_status", json.dumps(status))
    return status


def lookup(db, values):
    """{value: {"source", "label", "kind"}} for the values found on a feed."""
    vals = {str(v).strip().lower() for v in values if v}
    if not vals:
        return {}
    out = {}
    vals = list(vals)
    for i in range(0, len(vals), 500):
        for r in db.query(IntelIoc).filter(IntelIoc.value.in_(vals[i:i + 500])):
            out[r.value] = {"source": FEEDS.get(r.source, {}).get("label", r.source), "label": r.label, "kind": r.kind}
    return out


def parse_hashes(text):
    """Sysmon 'SHA1=..,MD5=..,SHA256=..' or a bare hash -> lower-case hashes."""
    return [h.lower() for h in re.findall(r"[A-Fa-f0-9]{32,64}", str(text or "")) if HASH.match(h.lower())]


def summary(db):
    counts = dict(db.query(IntelIoc.source, func.count(IntelIoc.value)).group_by(IntelIoc.source).all())
    kinds = dict(db.query(IntelIoc.kind, func.count(IntelIoc.value)).group_by(IntelIoc.kind).all())
    try:
        status = json.loads(_kv(db, "intel_status", "{}") or "{}")
    except ValueError:
        status = {}
    feeds = []
    for k, f in FEEDS.items():
        st = status.get(k, {})
        feeds.append({"key": k, "label": f["label"], "about": f["about"], "kinds": f["kinds"],
                      "needs_key": bool(f.get("needs_key")), "key_set": bool(os.environ.get("ABUSECH_AUTH_KEY")) if f.get("needs_key") else None,
                      "count": counts.get(k, 0), "ok": st.get("ok"), "error": st.get("error"), "at": st.get("at")})
    try:
        synced = json.loads(_kv(db, "intel_sync_status", "null") or "null")
    except ValueError:
        synced = None
    return {"feeds": feeds, "kinds": kinds, "total": sum(counts.values()), "wazuh_sync": synced,
            "last_refresh": float(_kv(db, "intel_ts", "0") or 0) or None, "refresh_hours": REFRESH_SECONDS // 3600}


@router.get("/soc/intel")
def get_intel(user: User = Depends(soc.analyst), db: Session = Depends(get_db)):
    return summary(db)


@router.post("/soc/intel/refresh")
def refresh_now(user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    status = refresh(db, force=True)
    try:
        status["wazuh"] = {"count": sync_wazuh(db, force=True)}
    except Exception as e:
        status["wazuh"] = {"error": type(e).__name__}
    audit.record(db, user.username, "intel.refresh", "feeds",
                 ", ".join(f"{k}={v.get('count', v.get('error', '?'))}" for k, v in status.items())[:300])
    return summary(db)


@router.get("/soc/intel/check/{value}")
def check(value: str = Path(..., min_length=3, max_length=128), user: User = Depends(soc.analyst),
          db: Session = Depends(get_db)):
    hit = lookup(db, [value]).get(value.strip().lower())
    if hit is None:
        raise HTTPException(status_code=404, detail="Not on any threat-intel feed")
    return hit


# ---------- push indicators into Wazuh (CDB lists + rules) ----------
# Raw Sysmon network (event 3) and DNS (event 22) events are level 0 in Wazuh, so they never reach
# the alerts index. The manager itself must match them: Yeam writes the feed into CDB lists and a
# small rules file, and analysisd raises a level-12 alert on a hit. CDB lists only reload when the
# manager restarts, so the sync runs at most once a day (and right after a manual refresh).
LIST_IP, LIST_DOMAIN = "yeam-intel-ip", "yeam-intel-domains"
RULES_FILE = "yeam_intel_rules.xml"
RULES_XML = """<!-- Managed by Yeam Ops: threat-intel matches on Sysmon network and DNS events. -->
<group name="yeam_intel,">
  <rule id="100710" level="12">
    <if_group>sysmon_event3</if_group>
    <list field="win.eventdata.destinationIp" lookup="address_match_key">etc/lists/yeam-intel-ip</list>
    <description>Threat intel: connection to known malicious IP $(win.eventdata.destinationIp) by $(win.eventdata.image)</description>
    <mitre><id>T1071</id></mitre>
  </rule>
  <rule id="100711" level="12">
    <if_group>sysmon_event_22</if_group>
    <list field="win.eventdata.queryName" lookup="match_key">etc/lists/yeam-intel-domains</list>
    <description>Threat intel: DNS lookup of known malicious domain $(win.eventdata.queryName) by $(win.eventdata.image)</description>
    <mitre><id>T1071.004</id></mitre>
  </rule>
</group>
"""
SYNC_SECONDS = 20 * 3600
PLACEHOLDER = {"ip": "192.0.2.255", "domain": "yeam-placeholder.invalid"}   # CDB lists must not be empty


def _list_body(db, kind):
    rows = sorted(v for (v,) in db.query(IntelIoc.value).filter(IntelIoc.kind == kind))
    rows = [v for v in rows if ":" not in v and '"' not in v] or [PLACEHOLDER[kind]]
    return "".join(f"{v}:{kind}\n" for v in rows)


def sync_wazuh(db, force=False):
    """Upload the lists and rules file when they changed, then restart the manager. Returns a status string."""
    import hashlib
    import insights
    if not force and time.time() - float(_kv(db, "intel_sync_ts", "0") or 0) < SYNC_SECONDS:
        return None
    bodies = {LIST_IP: _list_body(db, "ip"), LIST_DOMAIN: _list_body(db, "domain")}
    digest = hashlib.sha256((RULES_XML + "".join(bodies.values())).encode()).hexdigest()
    _kv_set(db, "intel_sync_ts", str(time.time()))
    if digest == _kv(db, "intel_sync_digest"):
        return "unchanged"
    for name, body in bodies.items():
        r = insights._wapi("PUT", f"/lists/files/{name}", params={"overwrite": "true"}, data=body.encode(),
                           headers={"Content-Type": "application/octet-stream"})
        if not r.ok or r.json().get("error"):
            return f"list {name} failed: {r.text[:120]}"
    r = insights._wapi("PUT", f"/rules/files/{RULES_FILE}", params={"overwrite": "true"}, data=RULES_XML.encode(),
                       headers={"Content-Type": "application/octet-stream"})
    if not r.ok or r.json().get("error"):
        return f"rules failed: {r.text[:120]}"
    v = insights._wapi("GET", "/manager/configuration/validation")
    if not v.ok or v.json().get("error"):
        return f"validation failed, manager not restarted: {v.text[:160]}"
    r = insights._wapi("PUT", "/manager/restart")
    if not r.ok or r.json().get("error"):
        return f"restart failed: {r.text[:120]}"
    _kv_set(db, "intel_sync_digest", digest)
    _kv_set(db, "intel_sync_status", json.dumps({"at": time.time(), "ip": bodies[LIST_IP].count("\n"),
                                                 "domain": bodies[LIST_DOMAIN].count("\n")}))
    return f"synced {bodies[LIST_IP].count(chr(10))} IPs, {bodies[LIST_DOMAIN].count(chr(10))} domains; manager restarting"

"""Data retention: how long Wazuh data is kept, enforced by the indexer's ISM lifecycle policies.

    alerts (wazuh-alerts-*)                searchable for ALERTS_DAYS (default 90), then deleted
    monitoring/statistics (weekly indices) deleted after 30 days
    raw compressed alert logs on the manager: kept LOGS_DAYS (default 365) by infra/yeam-maintenance.sh

New daily indices pick the policy up automatically (ism_template). Run `python retention.py apply`
once after install; the Automation page changes the numbers later.
"""
import json
import os
import sys
import time

import requests
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

import audit
import auth
import wazuh_client as wazuh
from db import KV, User, get_db

ALERT_CHOICES = (30, 90, 180, 365)
LOG_CHOICES = (90, 180, 365, 730)
OPS_DAYS = 30
POLICIES = {
    "yeam-alerts-retention": ("wazuh-alerts-*", "Yeam Ops: delete alert indices after the retention period"),
    "yeam-ops-retention": (["wazuh-monitoring-*", "wazuh-statistics-*"], "Yeam Ops: delete monitoring indices after 30 days"),
}
router = APIRouter(prefix="/automation")


def _ix(method, path, **kw):
    r = requests.request(method, f"{wazuh.INDEXER}{path}", verify=wazuh.VERIFY_INDEXER, timeout=20,
                         auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]), **kw)
    return r


def _kv(db, k, d):
    r = db.get(KV, k)
    return r.value if r else d


def settings(db):
    return {"alerts_days": int(_kv(db, "retention_alerts_days", "90")),
            "logs_days": int(_kv(db, "retention_logs_days", "365"))}


def _policy(days, patterns, description):
    patterns = patterns if isinstance(patterns, list) else [patterns]
    return {"policy": {
        "description": description,
        "default_state": "hot",
        "states": [
            {"name": "hot", "actions": [], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
            {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
        ],
        "ism_template": [{"index_patterns": patterns, "priority": 100}],
    }}


def _put_policy(pid, body):
    cur = _ix("GET", f"/_plugins/_ism/policies/{pid}")
    if cur.status_code == 200:
        c = cur.json()
        r = _ix("PUT", f"/_plugins/_ism/policies/{pid}?if_seq_no={c['_seq_no']}&if_primary_term={c['_primary_term']}", json=body)
    else:
        r = _ix("PUT", f"/_plugins/_ism/policies/{pid}", json=body)
    if r.status_code not in (200, 201):
        raise RuntimeError(f"policy {pid}: {r.status_code} {r.text[:160]}")


def _attach(pid, pattern):
    """Attach to existing indices that have no policy; move ones on an older version to the new one."""
    added = _ix("POST", f"/_plugins/_ism/add/{pattern}", json={"policy_id": pid}).json()
    _ix("POST", f"/_plugins/_ism/change_policy/{pattern}", json={"policy_id": pid})
    return added.get("updated_indices", 0)


def apply(db):
    s = settings(db)
    out = {}
    for pid, (patterns, desc) in POLICIES.items():
        days = s["alerts_days"] if pid == "yeam-alerts-retention" else OPS_DAYS
        _put_policy(pid, _policy(days, patterns, desc))
        for p in (patterns if isinstance(patterns, list) else [patterns]):
            out[p] = _attach(pid, p)
    return out


def status():
    """What the indexer reports: policies present, indices managed, oldest alert index age."""
    have = {p["_id"] for p in _ix("GET", "/_plugins/_ism/policies").json().get("policies", [])}
    ex = _ix("GET", "/_plugins/_ism/explain/wazuh-alerts-*").json()
    managed = sum(1 for k, v in ex.items() if isinstance(v, dict) and v.get("index.plugins.index_state_management.policy_id") == "yeam-alerts-retention"
                  or isinstance(v, dict) and v.get("policy_id") == "yeam-alerts-retention")
    total = sum(1 for k, v in ex.items() if isinstance(v, dict) and k.startswith("wazuh-alerts"))
    names = sorted(k for k in ex if k.startswith("wazuh-alerts"))
    oldest_days = None
    if names:
        r = _ix("GET", f"/{names[0]}/_settings/index.creation_date")
        try:
            created = int(next(iter(r.json().values()))["settings"]["index"]["creation_date"]) / 1000
            oldest_days = round((time.time() - created) / 86400, 1)
        except Exception:
            pass
    return {"policies": sorted(have & set(POLICIES)), "alert_indices": total, "managed": managed,
            "oldest_alert_index": names[0] if names else None, "oldest_days": oldest_days}


class Retention(BaseModel):
    alerts_days: int
    logs_days: int


@router.get("/retention")
def get_retention(user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if user.role not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Not allowed")
    try:
        st = status()
    except Exception as e:
        st = {"error": type(e).__name__}
    try:
        maint = json.loads(open("/var/lib/yeam/maintenance.json").read())
    except Exception:
        maint = None
    return {**settings(db), "alert_choices": ALERT_CHOICES, "log_choices": LOG_CHOICES, "ops_days": OPS_DAYS,
            "status": st, "maintenance": maint}


@router.put("/retention")
def put_retention(body: Retention, actor: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if body.alerts_days not in ALERT_CHOICES or body.logs_days not in LOG_CHOICES:
        raise HTTPException(status_code=422, detail="Choose one of the offered periods")
    if body.logs_days < body.alerts_days:
        raise HTTPException(status_code=422, detail="Raw logs must be kept at least as long as searchable alerts")
    for k, v in (("retention_alerts_days", body.alerts_days), ("retention_logs_days", body.logs_days)):
        row = db.get(KV, k)
        if row:
            row.value = str(v)
        else:
            db.add(KV(key=k, value=str(v)))
    db.commit()
    try:
        apply(db)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Indexer rejected the policy: {e}")
    audit.record(db, actor.username, "retention.update", "wazuh",
                 f"alerts {body.alerts_days} d, raw logs {body.logs_days} d")
    # the weekly maintenance job reads the log period from this file
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "retention.env"), "w") as f:
            f.write(f"LOGS_DAYS={body.logs_days}\n")
    except OSError:
        pass
    return get_retention(user=actor, db=db)


if __name__ == "__main__":
    from db import SessionLocal, init_db
    init_db()
    with SessionLocal() as s:
        if len(sys.argv) > 1 and sys.argv[1] == "apply":
            print("attached:", apply(s))
        print(json.dumps(status(), indent=1))

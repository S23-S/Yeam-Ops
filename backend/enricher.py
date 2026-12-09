"""Automatic IP reputation: every public source IP in recent alerts is sent through the
Shuffle → AbuseIPDB workflow (same webhook and callback as the manual lookup).
Then runs the detection engine (detect.py), which opens and groups cases automatically.

Run: python enricher.py          (systemd: yeam-enrich.service)
"""
import datetime as dt
import os
import time
import uuid

import detect
import shuffle_client
import soc
import wazuh_client as wazuh
from db import KV, Case, IpReputation, LookupResult, SessionLocal, init_db

POLL_SECONDS = int(os.environ.get("ENRICH_POLL_SECONDS", "30"))
WINDOW_HOURS = int(os.environ.get("ENRICH_WINDOW_HOURS", "2"))
PER_CYCLE = int(os.environ.get("ENRICH_PER_CYCLE", "20"))
DAILY_BUDGET = int(os.environ.get("ENRICH_DAILY_BUDGET", "800"))   # AbuseIPDB free tier: 1000/day
AUTO_CASE = os.environ.get("ENRICH_AUTO_CASE", "1") == "1"


def kv_get(db, key, default=None):
    row = db.get(KV, key)
    return row.value if row else default


def kv_set(db, key, value):
    row = db.get(KV, key)
    if row:
        row.value = value
    else:
        db.add(KV(key=key, value=value))
    db.commit()


def budget_left(db):
    today = dt.date.today().isoformat()
    day, _, used = (kv_get(db, "enrich_budget", "") or "").partition(":")
    return DAILY_BUDGET - (int(used) if day == today and used.isdigit() else 0)


def spend(db):
    today = dt.date.today().isoformat()
    day, _, used = (kv_get(db, "enrich_budget", "") or "").partition(":")
    n = (int(used) if day == today and used.isdigit() else 0) + 1
    kv_set(db, "enrich_budget", f"{today}:{n}")


def needs_lookup(db, ip, now):
    rep = db.get(IpReputation, ip)
    if rep is not None and now - rep.checked_at < soc.REPUTATION_TTL:
        return False
    pending = (db.query(LookupResult)
               .filter(LookupResult.ip == ip, LookupResult.status == "pending",
                       LookupResult.created > now - 600).first())
    return pending is None


def request_lookup(db, ip):
    rid = str(uuid.uuid4())
    row = LookupResult(request_id=rid, client="_auto", ip=ip, requested_by="enricher",
                       status="pending", created=time.time())
    db.add(row)
    db.commit()
    try:
        shuffle_client.trigger("SHUFFLE_LOOKUP_WEBHOOK", {"request_id": rid, "ip": ip})
    except shuffle_client.ShuffleError as e:
        db.delete(row)
        db.commit()
        print(f"lookup trigger failed for {ip}: {e}", flush=True)
        return False
    spend(db)
    return True


def cycle(db):
    now = time.time()
    ips = {ip: ag for ip, ag in wazuh.recent_source_ips(WINDOW_HOURS).items() if soc.is_public(ip)}
    asked = 0
    for ip in ips:
        if asked >= PER_CYCLE or budget_left(db) <= 0:
            break
        if needs_lookup(db, ip, now) and request_lookup(db, ip):
            asked += 1
    if asked:
        print(f"requested {asked} lookup(s); budget left today {budget_left(db)}", flush=True)
    # Keep every client group on the FIM baseline (applies to new clients too; every 10 min)
    try:
        import insights
        for g, res in insights.reconcile_fim(db):
            print(f"fim baseline {g}: {res}", flush=True)
    except Exception as e:
        print("fim reconcile failed:", type(e).__name__, flush=True)

    # Threat-intel feeds (every few hours)
    try:
        import intel
        st = intel.refresh(db)
        if st:
            print("intel refresh:", {k: v.get("count", v.get("error")) for k, v in st.items()}, flush=True)
        sync = intel.sync_wazuh(db)
        if sync and sync != "unchanged":
            print("intel wazuh sync:", sync, flush=True)
    except Exception as ex:
        db.rollback()
        print("intel refresh failed:", type(ex).__name__, flush=True)

    # Detection rules -> automatic cases (includes the known-bad-IP rule)
    if AUTO_CASE:
        try:
            detect.cycle(db)
        except Exception as e:
            db.rollback()
            print("detect failed:", type(e).__name__, str(e)[:160], flush=True)


def main():
    init_db()
    print(f"enricher started (every {POLL_SECONDS}s, window {WINDOW_HOURS}h, budget {DAILY_BUDGET}/day)", flush=True)
    while True:
        try:
            with SessionLocal() as db:
                cycle(db)
        except Exception as e:
            print("cycle failed:", type(e).__name__, str(e)[:120], flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()

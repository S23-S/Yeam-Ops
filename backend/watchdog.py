"""Watches Yeam Ops itself and tells admins on Telegram when something breaks (and when it recovers).

Runs every 5 minutes (systemd: yeam-watchdog.timer). Results are stored in kv.watchdog_last for the
dashboard's Platform health card.
"""
import json
import os
import shutil
import subprocess
import time

import requests
import urllib3

urllib3.disable_warnings()
import wazuh_client as wazuh
from db import KV, SessionLocal, TelegramLink, User, init_db

API_URL = os.environ.get("YEAM_API_URL", "http://127.0.0.1:8000")
REMIND_EVERY = 6 * 3600


def kv_get(db, k, d=None):
    r = db.get(KV, k)
    return r.value if r else d


def kv_set(db, k, v):
    r = db.get(KV, k)
    if r:
        r.value = v
    else:
        db.add(KV(key=k, value=v))
    db.commit()


def svc(name):
    r = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True)
    return r.stdout.strip() == "active", r.stdout.strip() or "unknown"


def checks(db):
    out = {}

    def run(name, fn):
        try:
            ok, detail = fn()
        except Exception as e:
            ok, detail = False, f"{type(e).__name__}: {str(e)[:120]}"
        out[name] = {"ok": bool(ok), "detail": detail}

    run("Dashboard API", lambda: (lambda r: (r.status_code == 200, f"HTTP {r.status_code}"))(
        requests.get(API_URL + "/health", timeout=5)))
    for s in ("yeam-api", "yeam-enrich", "yeam-notify"):
        run(f"Service {s}", lambda s=s: svc(s))

    def engine():
        last = json.loads(kv_get(db, "detect_last", "null") or "null")
        if not last:
            return False, "never ran"
        age = time.time() - last["at"]
        return age < 300, f"last run {int(age)}s ago, {last.get('alerts', 0)} alerts scanned"
    run("Detection engine", engine)
    run("Wazuh API", lambda: (bool(wazuh.get_token()), "login ok"))

    def indexer():
        r = requests.get(f"{wazuh.INDEXER}/_cluster/health", timeout=8, verify=wazuh.VERIFY_INDEXER,
                         auth=(os.environ["INDEXER_USER"], os.environ["INDEXER_PASSWORD"]))
        st = r.json().get("status")
        return st in ("green", "yellow"), f"cluster {st}"
    run("Wazuh indexer", indexer)
    run("Shuffle", lambda: (lambda r: (r.status_code == 200, f"HTTP {r.status_code}"))(
        requests.get("http://127.0.0.1:5001/api/v1/health", timeout=5)))

    def disk():
        u = shutil.disk_usage("/")
        pct = round(u.used / u.total * 100)
        return pct < 85, f"{pct}% used, {u.free // 2**30} GB free"
    run("Disk space", disk)
    run("TLS to Wazuh", lambda: (bool(wazuh.VERIFY_API and wazuh.VERIFY_INDEXER),
                                 "certificates verified" if (wazuh.VERIFY_API and wazuh.VERIFY_INDEXER) else "verification OFF (lab mode)"))

    def backup():
        last = json.loads(kv_get(db, "backup_last", "null") or "null")
        if not last:
            return False, "no backup yet"
        age_h = (time.time() - last["at"]) / 3600
        if not last.get("ok"):
            return False, "last backup failed: " + last.get("error", "")
        return age_h < 36, f"last backup {age_h:.1f} h ago ({last.get('bytes', 0) // 1024} KB)"
    run("Backups", backup)

    def offsite():
        import pathlib
        d = pathlib.Path.home() / "yeam-backups"
        latest, mark = d / "latest.tar.gz.gpg", d / ".last_fetch"
        if not latest.exists():
            return False, "no encrypted copy yet (BACKUP_PASSPHRASE missing?)"
        if not mark.exists():
            return False, "the encrypted copy has never been downloaded"
        fetched = float(mark.read_text().strip() or 0)
        age_h = (time.time() - fetched) / 3600
        stale = latest.stat().st_mtime > fetched and age_h > 48
        return not stale, f"last downloaded {age_h:.1f} h ago" + (" (newer backup waiting)" if latest.stat().st_mtime > fetched else "")
    run("Off-machine copy", offsite)

    def retention():
        import retention as rt
        st = rt.status()
        days = rt.settings(db)["alerts_days"]
        if "yeam-alerts-retention" not in st["policies"]:
            return False, "no retention policy on alert indices (run: python retention.py apply)"
        if st["alert_indices"] and st["managed"] < st["alert_indices"]:
            return False, f"{st['alert_indices'] - st['managed']} alert indices have no retention policy"
        old = st["oldest_days"] or 0
        if old > days + 3:
            return False, f"oldest alerts are {old:.0f} days old but should be gone after {days}"
        return True, f"alerts kept {days} d; oldest {old:.0f} d; {st['managed']} indices managed"
    run("Data retention", retention)
    return out


def notify(db, text):
    if not os.environ.get("TELEGRAM_BOT_TOKEN"):
        return
    import notifier
    for link in db.query(TelegramLink).all():
        u = db.get(User, link.user_id)
        if u and u.active and u.role == "admin" and notifier.allowed(link.chat_id):
            notifier.tg("sendMessage", chat_id=link.chat_id, text=text)


def main():
    init_db()
    with SessionLocal() as db:
        res = checks(db)
        now = time.time()
        bad, fixed = [], []
        for name, r in res.items():
            key = "wd:" + name
            prev = json.loads(kv_get(db, key, "null") or "null")
            if not r["ok"]:
                if prev is None or prev.get("ok", True):
                    bad.append(f"• {name}: {r['detail']}")
                    kv_set(db, key, json.dumps({"ok": False, "since": now, "reminded": now}))
                elif now - prev.get("reminded", now) > REMIND_EVERY:
                    hours = (now - prev["since"]) / 3600
                    bad.append(f"• {name}: still failing after {hours:.1f} h ({r['detail']})")
                    prev["reminded"] = now
                    kv_set(db, key, json.dumps(prev))
            elif prev is not None and not prev.get("ok", True):
                fixed.append(f"• {name}: {r['detail']}")
                kv_set(db, key, json.dumps({"ok": True}))
        kv_set(db, "watchdog_last", json.dumps({"at": now, "checks": res}))
        if bad:
            notify(db, "⚠️ Yeam platform problem\n" + "\n".join(bad) + "\nDetection or alerts may be affected.")
        if fixed:
            notify(db, "✅ Yeam platform recovered\n" + "\n".join(fixed))
        print("watchdog:", ", ".join(f"{k}={'ok' if v['ok'] else 'FAIL'}" for k, v in res.items()), flush=True)


if __name__ == "__main__":
    main()

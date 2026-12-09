"""Nightly backup of everything needed to rebuild Yeam Ops.

    python backup.py              make a backup (systemd: yeam-backup.timer)
    python backup.py --verify     check the newest backup can be restored (integrity + row counts)

Contents: yeam.db (online, consistent copy), .env, the Wazuh manager config, every client
group's agent.conf. Archives are chmod 600 and kept for KEEP_DAYS.
"""
import datetime as dt
import json
import os
import pathlib
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time

BASE = pathlib.Path(__file__).resolve().parent
DEST = pathlib.Path(os.environ.get("BACKUP_DIR", str(pathlib.Path.home() / "yeam-backups")))
KEEP_DAYS = int(os.environ.get("BACKUP_KEEP_DAYS", "14"))
MANAGER_CONF = pathlib.Path.home() / "yeam/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf"


def _kv_set(key, value):
    with sqlite3.connect(BASE / "yeam.db") as c:
        c.execute("INSERT OR REPLACE INTO kv(key, value) VALUES (?, ?)", (key, value))


def _check_db(path):
    with sqlite3.connect(path) as c:
        ok = c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        counts = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                  for t in ("users", "cases", "case_events", "audit_log")}
    return ok, counts


def make_backup():
    DEST.mkdir(mode=0o700, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp) / f"yeam-{stamp}"
        work.mkdir()
        # 1. database: sqlite online backup API = consistent even while services write
        src = sqlite3.connect(BASE / "yeam.db")
        dst = sqlite3.connect(work / "yeam.db")
        with dst:
            src.backup(dst)
        src.close()
        dst.close()
        ok, counts = _check_db(work / "yeam.db")
        if not ok:
            raise RuntimeError("database copy failed its integrity check")
        # 2. config and secrets
        shutil.copy2(BASE / ".env", work / "env")
        if MANAGER_CONF.exists():
            shutil.copy2(MANAGER_CONF, work / "wazuh_manager.conf")
        # 3. Wazuh client-group configs (agent.conf), through the API
        groups = {}
        try:
            sys.path.insert(0, str(BASE))
            import insights
            for g in insights._groups():
                groups[g] = insights._group_conf(g)
        except Exception as e:
            groups["_error"] = type(e).__name__
        (work / "wazuh_groups.json").write_text(json.dumps(groups, indent=1))
        (work / "MANIFEST.json").write_text(json.dumps({"created": stamp, "counts": counts,
                                                        "host": os.uname().nodename}, indent=1))
        archive = DEST / f"yeam-{stamp}.tar.gz"
        with tarfile.open(archive, "w:gz") as t:
            t.add(work, arcname=work.name)
        os.chmod(archive, 0o600)
    # rotation
    cutoff = time.time() - KEEP_DAYS * 86400
    removed = 0
    for old in DEST.glob("yeam-*.tar.gz"):
        if old.stat().st_mtime < cutoff:
            old.unlink()
            removed += 1
    info = {"at": time.time(), "file": archive.name, "bytes": archive.stat().st_size, "counts": counts,
            "kept": len(list(DEST.glob("yeam-*.tar.gz"))), "removed": removed, "ok": True}
    _kv_set("backup_last", json.dumps(info))
    print("backup ok:", json.dumps(info), flush=True)
    return info


def verify_latest():
    files = sorted(DEST.glob("yeam-*.tar.gz"))
    if not files:
        print("no backups found")
        return False
    latest = files[-1]
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(latest) as t:
            t.extractall(tmp, filter="data")
        db = next(pathlib.Path(tmp).glob("*/yeam.db"))
        ok, counts = _check_db(db)
        has_env = any(pathlib.Path(tmp).glob("*/env"))
    print(f"{latest.name}: integrity {'ok' if ok else 'FAILED'}, env {'present' if has_env else 'MISSING'}, rows {counts}")
    return ok and has_env


if __name__ == "__main__":
    if "--verify" in sys.argv:
        sys.exit(0 if verify_latest() else 1)
    try:
        make_backup()
    except Exception as e:
        _kv_set("backup_last", json.dumps({"at": time.time(), "ok": False, "error": f"{type(e).__name__}: {e}"[:200]}))
        print("backup FAILED:", type(e).__name__, e, flush=True)
        sys.exit(1)

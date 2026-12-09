"""Scheduled and on-demand PDF reports delivered on Telegram.

Who gets what
* admin    -> an overview PDF of all clients + every client's full (staff) report
* analyst  -> overview of their clients (if more than one) + each of their clients' staff reports
* client   -> only their own organisation's report, client-safe version (same rules as the dashboard)

Schedule (KV report_schedule): weekly on Monday and monthly on the 1st, at DIGEST_HOUR local time.
"""
import datetime as dt
import json
import os
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

import audit
import auth
import report_pdf
import tgmsg
import wazuh_client as wazuh
from db import KV, TelegramLink, User, get_db

router = APIRouter()
PERIODS = {"weekly": (7, "Weekly"), "monthly": (30, "Monthly")}
DIGEST_HOUR = int(os.environ.get("DIGEST_HOUR", "8"))
TZ = float(os.environ.get("TZ_OFFSET_HOURS", "7"))
DEFAULT_SCHEDULE = {"weekly": True, "monthly": True}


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


def schedule(db):
    try:
        return {**DEFAULT_SCHEDULE, **json.loads(_kv(db, "report_schedule", "{}") or "{}")}
    except ValueError:
        return dict(DEFAULT_SCHEDULE)


def _local_now():
    return dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=TZ)


def clients_for(user):
    """Clients this user receives reports for (clients without machines are skipped)."""
    groups = [c["name"] for c in wazuh.list_clients() if c["name"] != "default" and c.get("agents", 0) > 0]
    if user.role == "admin":
        return groups
    mine = {c.client_name for c in user.clients}
    return [g for g in groups if g in mine]


def build(db, client, days, user):
    import reports
    return reports.client_report(name=client, days=days, user=user, db=db)


def pdfs_for(db, user, period, only_client=None, cache=None):
    """[(filename, pdf bytes, caption)] for one recipient."""
    days, label = PERIODS[period]
    cache = {} if cache is None else cache
    stamp = _local_now().strftime("%Y-%m-%d")
    staff = user.role in ("admin", "analyst")
    names = clients_for(user)
    if only_client:
        names = [n for n in names if n == only_client]
    out, rows = [], []
    for name in names:
        key = (name, "staff" if staff else f"client:{user.id}", period)
        if key not in cache:
            r = build(db, name, days, user)
            cache[key] = (r, report_pdf.to_pdf(report_pdf.render_client(r, label)))
        r, pdf = cache[key]
        rows.append(r)
        cap = tgmsg.report_caption(r["display"], label, r["summary"])
        out.append((f"Yeam-{name}-{period}-{stamp}.pdf", pdf, cap))
    if staff and len(rows) > 1 and not only_client:
        okey = ("overview", user.role, tuple(names), period)
        if okey not in cache:
            cache[okey] = report_pdf.to_pdf(report_pdf.render_overview(rows, days, label))
        out.insert(0, (f"Yeam-overview-{period}-{stamp}.pdf", cache[okey],
                       tgmsg.overview_caption(label, len(rows))))
    return out


def send_to(db, user, chat_id, period, only_client=None, cache=None):
    import notifier
    sent = 0
    for fname, pdf, cap in pdfs_for(db, user, period, only_client, cache):
        if notifier.tg_file(chat_id, fname, pdf, cap):
            sent += 1
        time.sleep(1)     # stay well inside Telegram's per-chat limits
    return sent


def send_all(db, period, only_user=None):
    cache, total = {}, 0
    for link in db.query(TelegramLink).all():
        u = db.get(User, link.user_id)
        if u is None or not u.active or (only_user and u.username != only_user):
            continue
        try:
            n = send_to(db, u, link.chat_id, period, cache=cache)
        except Exception as e:
            print(f"report for {u.username} failed: {type(e).__name__}", flush=True)
            continue
        total += n
        print(f"{period} report: {n} PDF(s) sent to {u.username}", flush=True)
    return total


def scheduled(db):
    """Called from the notifier loop: sends weekly/monthly reports once, at DIGEST_HOUR local time."""
    now = _local_now()
    if now.hour < DIGEST_HOUR:
        return
    sch = schedule(db)
    due = []
    if sch.get("weekly") and now.weekday() == 0:
        due.append(("weekly", "rep:weekly:" + now.strftime("%G-W%V")))
    if sch.get("monthly") and now.day == 1:
        due.append(("monthly", "rep:monthly:" + now.strftime("%Y-%m")))
    for period, key in due:
        if _kv(db, key):
            continue
        _kv_set(db, key, str(time.time()))      # mark first: never send the same report twice
        n = send_all(db, period)
        audit.record(db, "yeam-reports", "report.scheduled", period, f"{n} PDF(s) sent")


# ---------------- API ----------------
def _period_for_days(days):
    return "monthly" if days >= 28 else "weekly"


@router.get("/clients/{name}/report.pdf")
def report_pdf_download(name: str = Depends(auth.client_access), days: int = Query(7, ge=1, le=90),
                        user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    r = build(db, name, days, user)
    pdf = report_pdf.to_pdf(report_pdf.render_client(r, "Monthly" if days >= 28 else "Weekly" if days == 7 else f"{days}-day"))
    audit.record(db, user.username, "report.download", name, f"{days} days")
    fname = f"Yeam-{name}-{days}d-{_local_now().strftime('%Y-%m-%d')}.pdf"
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@router.post("/clients/{name}/report/telegram")
def report_to_my_telegram(name: str = Depends(auth.client_access), days: int = Query(7, ge=1, le=90),
                          user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    link = db.get(TelegramLink, user.id)
    if link is None:
        raise HTTPException(status_code=409, detail="Link Telegram first (My account → Telegram).")
    last = float(_kv(db, f"rep_manual:{user.id}", "0") or 0)
    if time.time() - last < 60:
        raise HTTPException(status_code=429, detail="Please wait a minute before sending another report.")
    _kv_set(db, f"rep_manual:{user.id}", str(time.time()))
    import notifier
    r = build(db, name, days, user)
    label = "Monthly" if days >= 28 else "Weekly" if days == 7 else f"{days}-day"
    pdf = report_pdf.to_pdf(report_pdf.render_client(r, label))
    ok = notifier.tg_file(link.chat_id, f"Yeam-{name}-{days}d-{_local_now().strftime('%Y-%m-%d')}.pdf", pdf,
                          tgmsg.report_caption(r["display"], label, r["summary"]))
    if not ok:
        raise HTTPException(status_code=502, detail="Telegram did not accept the file. Try again later.")
    audit.record(db, user.username, "report.telegram", name, f"{days} days")
    return {"ok": True}


class ScheduleBody(BaseModel):
    weekly: bool = True
    monthly: bool = True


@router.get("/automation/reports")
def get_schedule(user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    linked = []
    for link in db.query(TelegramLink).all():
        u = db.get(User, link.user_id)
        if u and u.active:
            linked.append({"user": u.username, "role": u.role})
    return {**schedule(db), "hour": DIGEST_HOUR, "recipients": linked,
            "last_weekly": _kv(db, "rep:weekly:" + _local_now().strftime("%G-W%V")),
            "last_monthly": _kv(db, "rep:monthly:" + _local_now().strftime("%Y-%m"))}


@router.put("/automation/reports")
def put_schedule(body: ScheduleBody, user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    _kv_set(db, "report_schedule", json.dumps({"weekly": body.weekly, "monthly": body.monthly}))
    audit.record(db, user.username, "report.schedule", "", f"weekly={body.weekly} monthly={body.monthly}")
    return get_schedule(user=user, db=db)


@router.post("/automation/reports/send-now")
def send_now(period: str = Query("weekly", pattern=r"^(weekly|monthly)$"),
             target: str = Query("me", pattern=r"^(me|all)$"),
             user: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if target == "me" and db.get(TelegramLink, user.id) is None:
        raise HTTPException(status_code=409, detail="Link Telegram first (My account → Telegram).")
    n = send_all(db, period, only_user=user.username if target == "me" else None)
    audit.record(db, user.username, "report.send_now", period, f"target={target} pdfs={n}")
    return {"sent": n}

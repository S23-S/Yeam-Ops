import datetime as dt
import hashlib
import os
import sys
import time
from collections import defaultdict, deque

import requests

import wazuh_client as wazuh
from db import KV, LinkCode, SessionLocal, TelegramLink, User, init_db

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
MIN_LEVEL = int(os.environ.get("NOTIFY_MIN_LEVEL", "10"))
POLL_SECONDS = 20
DIGEST_AFTER = 5      # more alerts than this in one check -> a single summary message
MAX_PER_MINUTE = 10   # hard cap per chat
API = f"https://api.telegram.org/bot{TOKEN}"
DIGEST_HOUR = int(os.environ.get("DIGEST_HOUR", "8"))        # local hour for the daily summary
TZ_OFFSET = float(os.environ.get("TZ_OFFSET_HOURS", "7"))    # Cambodia = UTC+7

bad_codes = defaultdict(deque)  # chat_id -> times of wrong link codes
sent = defaultdict(deque)       # chat_id -> times of messages sent


def tg(method, **params):
    try:
        r = requests.post(f"{API}/{method}", json=params, timeout=15)
        data = r.json()
    except Exception as e:  # never print e: its text can contain the URL (and the token)
        print(f"telegram {method} failed: {type(e).__name__}", flush=True)
        return None
    if not data.get("ok"):
        print(f"telegram {method} error code: {data.get('error_code')}", flush=True)
        return None
    return data["result"]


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


def handle_message(db, msg):
    chat = msg.get("chat", {})
    if chat.get("type") != "private":
        return
    chat_id = chat["id"]
    text = (msg.get("text") or "").strip()

    if text.startswith("/stop"):
        for link in db.query(TelegramLink).filter_by(chat_id=chat_id).all():
            db.delete(link)
        db.commit()
        tg("sendMessage", chat_id=chat_id, text="Alerts stopped. Send /start CODE to link again.")
        return

    if not text.startswith("/start"):
        return
    parts = text.split()
    if len(parts) != 2:
        tg("sendMessage", chat_id=chat_id, text="Send /start followed by your Yeam link code.")
        return

    now = time.time()
    q = bad_codes[chat_id]
    while q and now - q[0] > 900:
        q.popleft()
    if len(q) >= 5:
        return  # too many wrong codes from this chat: ignore silently

    row = db.get(LinkCode, hashlib.sha256(parts[1].encode()).hexdigest())
    if row is None or row.expires < now:
        q.append(now)
        tg("sendMessage", chat_id=chat_id, text="That code is invalid or expired.")
        return

    user = db.get(User, row.user_id)
    link = db.get(TelegramLink, row.user_id)
    if link:
        link.chat_id = chat_id
    else:
        db.add(TelegramLink(user_id=row.user_id, chat_id=chat_id))
    db.delete(row)
    db.commit()
    tg("sendMessage", chat_id=chat_id,
       text=f"Linked to Yeam account '{user.username}'. You will get level {MIN_LEVEL}+ alerts "
            f"for your clients. Send /stop to unlink.")


def recipients(db, groups):
    out = set()
    for link in db.query(TelegramLink).all():
        u = db.get(User, link.user_id)
        if u is None or not u.active:
            continue
        if u.role == "admin" or groups & {c.client_name for c in u.clients}:
            out.add(link.chat_id)
    return out


def allowed(chat_id):
    now = time.time()
    q = sent[chat_id]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= MAX_PER_MINUTE:
        return False
    q.append(now)
    return True


def fmt(alert, groups, n=1):
    icon = "🔴" if alert["level"] >= 12 else "🟠"
    client = ", ".join(sorted(groups)) or "unassigned"
    desc = (alert["description"] or "")[:200] + (f" (×{n})" if n > 1 else "")
    return f"{icon} Yeam alert\nClient: {client}\nLevel {alert['level']} · {alert['agent']}\n{desc}"


def send(chat_id, items):
    if len(items) > DIGEST_AFTER:
        worst = max(a["level"] for a, _ in items)
        if allowed(chat_id):
            tg("sendMessage", chat_id=chat_id,
               text=f"🔴 Yeam: {len(items)} alerts at level {MIN_LEVEL}+ (highest: {worst}). "
                    f"Open the dashboard for details.")
        return
    grouped = {}
    for alert, groups in items:
        key = (alert["agent"], alert["description"], alert["level"], tuple(sorted(groups)))
        if key in grouped:
            grouped[key][2] += 1
        else:
            grouped[key] = [alert, groups, 1]
    for alert, groups, n in grouped.values():
        if allowed(chat_id):
            tg("sendMessage", chat_id=chat_id, text=fmt(alert, groups, n))


def now_ts():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def cycle(db):
    db.query(LinkCode).filter(LinkCode.expires < time.time()).delete()
    db.commit()

    # 1) Telegram messages (link codes, /stop)
    offset = int(kv_get(db, "tg_offset", "0"))
    for upd in tg("getUpdates", offset=offset, timeout=0, allowed_updates=["message"]) or []:
        offset = upd["update_id"] + 1
        if "message" in upd:
            handle_message(db, upd["message"])
        kv_set(db, "tg_offset", str(offset))

    # 2) New alerts
    last = kv_get(db, "alert_ts")
    if last is None:  # first run: start from now, don't replay history
        kv_set(db, "alert_ts", now_ts())
        return
    alerts = wazuh.alerts_since(last, MIN_LEVEL)
    if not alerts:
        return
    kv_set(db, "alert_ts", alerts[-1]["ts"])

    groups_by_agent = wazuh.approved_groups()
    per_chat = defaultdict(list)
    for a in alerts:
        groups = groups_by_agent.get(a["agent_id"], set())
        for chat_id in recipients(db, groups):
            per_chat[chat_id].append((a, groups))
    for chat_id, items in per_chat.items():
        send(chat_id, items)


def cycle_with_digest(db):
    cycle(db)
    try:
        daily_digest(db)
    except Exception as e:
        print("digest failed:", type(e).__name__, flush=True)


# ---------- daily summary ----------
def _local_now():
    return dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=TZ_OFFSET)


def client_digest(db, client):
    """A few lines about one client for the last 24 hours."""
    import time as _t
    from db import Case, ClientProfile, IpBlock
    ids = [a["id"] for a in wazuh.client_agents(client)]
    if not ids:
        return None
    s = wazuh.alert_summary(ids, 24)
    hc = s["critical"] + s["high"]
    total = sum(s[k] for k in ("critical", "high", "medium", "low"))
    day_ago = _t.time() - 86400
    cases = db.query(Case).filter(Case.client == client).all()
    decision = sum(1 for c in cases if c.status == "new")
    contained = sum(1 for c in cases if c.status == "contained")
    new = sum(1 for c in cases if c.created >= day_ago)
    blocked = len({b.ip for b in db.query(IpBlock).filter(IpBlock.client == client, IpBlock.ts >= day_ago)})
    agents = wazuh.client_agents(client)
    online = sum(1 for a in agents if a.get("status") == "active")
    try:
        import insights
        crit = insights.vuln_summary(client)["by_severity"].get("Critical", 0)
    except Exception:
        crit = None
    prof = db.get(ClientProfile, client)
    icon = "🔴" if decision or s["critical"] else "🟠" if hc or contained else "🟢"
    lines = [f"{icon} {prof.display_name if prof else client}",
             f"• Alerts: {total}" + (f" ({hc} high/critical)" if hc else ""),
             f"• Cases: {decision} need decision, {contained} contained" + (f" · {new} new" if new else ""),
             f"• Machines: {online}/{len(agents)} online"]
    if blocked:
        lines.append(f"• Blocked IPs: {blocked}")
    if crit:
        lines.append(f"• Critical vulnerabilities: {crit}")
    return "\n".join(lines)


def digest_for(db, user):
    groups = [c["name"] for c in wazuh.list_clients() if c["name"] != "default"]
    mine = groups if user.role == "admin" else [g for g in groups if g in {c.client_name for c in user.clients}]
    parts = [p for p in (client_digest(db, g) for g in mine) if p]
    if not parts:
        return None
    return (f"☀️ Yeam daily summary · {_local_now().strftime('%a %d %b')} (last 24 h)\n\n" + "\n\n".join(parts) +
            "\n\nOpen the dashboard for details.")


def daily_digest(db, force_user=None):
    today = _local_now().strftime("%Y-%m-%d")
    if force_user is None:
        if _local_now().hour < DIGEST_HOUR or kv_get(db, "digest_date") == today:
            return
        kv_set(db, "digest_date", today)
    for link in db.query(TelegramLink).all():
        u = db.get(User, link.user_id)
        if u is None or not u.active or (force_user and u.username != force_user):
            continue
        try:
            text = digest_for(db, u)
        except Exception as e:
            print("digest failed:", type(e).__name__, flush=True)
            continue
        if text and allowed(link.chat_id):
            tg("sendMessage", chat_id=link.chat_id, text=text[:3900])
            print(f"digest sent to {u.username}", flush=True)


def send_test(username):
    init_db()
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=username).first()
        link = db.get(TelegramLink, u.id) if u else None
        if not link:
            sys.exit("That user has no linked Telegram chat")
        tg("sendMessage", chat_id=link.chat_id, text="✅ Yeam test message. Alerts will arrive here.")
        print("sent")


def main():
    if not TOKEN:
        sys.exit("TELEGRAM_BOT_TOKEN is not set")
    init_db()
    print(f"notifier started (level {MIN_LEVEL}+)", flush=True)
    while True:
        try:
            with SessionLocal() as db:
                cycle_with_digest(db)
        except Exception as e:
            print("cycle failed:", type(e).__name__, flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "test":
        send_test(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "digest":   # send the daily summary to one user now
        init_db()
        with SessionLocal() as db:
            daily_digest(db, force_user=sys.argv[2])
    else:
        main()

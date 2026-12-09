import datetime as dt
import hashlib
import os
import sys
import time
from collections import defaultdict, deque

import re
import requests

import tgmsg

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
        r = requests.post(f"{API}/{method}", json=params, timeout=15 + int(params.get("timeout") or 0))
        data = r.json()
    except Exception as e:  # never print e: its text can contain the URL (and the token)
        print(f"telegram {method} failed: {type(e).__name__}", flush=True)
        return None
    if not data.get("ok"):
        print(f"telegram {method} error code: {data.get('error_code')}", flush=True)
        return None
    return data["result"]


def _plain(html_text):
    import html as _h
    return _h.unescape(re.sub(r"<[^>]+>", "", html_text))


def say(chat_id, text, **extra):
    """Send an HTML-formatted message (layouts in tgmsg.py). Falls back to plain text if Telegram rejects the markup."""
    res = tg("sendMessage", chat_id=chat_id, text=text[:4000], parse_mode="HTML", disable_web_page_preview=True, **extra)
    if res is None:
        res = tg("sendMessage", chat_id=chat_id, text=_plain(text)[:4000], disable_web_page_preview=True, **extra)
    return res


def tg_file(chat_id, filename, data, caption=""):
    """Send a PDF as a Telegram document. Returns True on success."""
    try:
        r = requests.post(f"{API}/sendDocument", data={"chat_id": chat_id, "caption": caption[:1000], "parse_mode": "HTML"},
                          files={"document": (filename, data, "application/pdf")}, timeout=90)
        res = r.json()
    except Exception as e:  # never print e: its text can contain the URL (and the token)
        print(f"telegram sendDocument failed: {type(e).__name__}", flush=True)
        return False
    if not res.get("ok"):
        print(f"telegram sendDocument error code: {res.get('error_code')}", flush=True)
        return False
    return True


report_asked = {}   # user id -> time of the last /report


def handle_report(db, chat_id, text):
    """/report [client] [week|month]: send PDF reports the linked user is allowed to see."""
    link = db.query(TelegramLink).filter_by(chat_id=chat_id).first()
    user = db.get(User, link.user_id) if link else None
    if user is None or not user.active:
        say(chat_id, "🔒 <b>Link your Yeam account first</b>\nAsk your admin for a link code (Admin → Users), then send <code>/start CODE</code> here.")
        return
    if time.time() - report_asked.get(user.id, 0) < 60:
        say(chat_id, "⏱ Please wait a minute before asking for another report.")
        return
    report_asked[user.id] = time.time()
    import report_delivery
    args = [a.lower() for a in text.split()[1:3]]
    period = "monthly" if any(a.startswith(("month", "30")) for a in args) else "weekly"
    mine = report_delivery.clients_for(user)
    client = next((a for a in args if a in mine), None)
    if args and not client and not all(a.startswith(("month", "30", "week", "7")) for a in args):
        say(chat_id, "🏢 <b>Your clients:</b> " + (tgmsg.e(", ".join(mine)) or "none") + "\n\n" + tgmsg.HELP_COMMANDS)
        return
    if not mine:
        say(chat_id, "ℹ️ There are no clients with machines on your account yet.")
        return
    say(chat_id, f"⏳ <b>Preparing your {period} report</b>" + (f" for {tgmsg.e(client)}" if client else "") + "…\n<i>This takes about 15 seconds per client.</i>")
    n = report_delivery.send_to(db, user, chat_id, period, only_client=client)
    if not n:
        say(chat_id, "⚠️ Sorry, the report could not be sent. Try again later.")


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
        say(chat_id, "🔕 <b>Messages stopped.</b>\nSend <code>/start CODE</code> to link again.")
        return

    if text.startswith("/help"):
        say(chat_id, tgmsg.HELP_COMMANDS)
        return

    if text.startswith("/report"):
        handle_report(db, chat_id, text)
        return

    if not text.startswith("/start"):
        return
    parts = text.split()
    if len(parts) != 2:
        say(chat_id, "👋 <b>Yeam Ops bot</b>\nTo link your account, ask your admin for a link code (Admin → Users), then send <code>/start CODE</code>.")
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
        say(chat_id, "❌ That code is invalid or expired. Create a new one in the dashboard.")
        return

    user = db.get(User, row.user_id)
    link = db.get(TelegramLink, row.user_id)
    if link:
        link.chat_id = chat_id
    else:
        db.add(TelegramLink(user_id=row.user_id, chat_id=chat_id))
    db.delete(row)
    db.commit()
    say(chat_id, tgmsg.welcome(user.username, MIN_LEVEL))


def poll_updates(db, wait):
    """Handle pending Telegram updates; with wait > 0, long-poll so button presses are answered at once."""
    offset = int(kv_get(db, "tg_offset", "0"))
    for upd in tg("getUpdates", offset=offset, timeout=wait, allowed_updates=["message", "callback_query"]) or []:
        offset = upd["update_id"] + 1
        kv_set(db, "tg_offset", str(offset))   # first, so a crashing update is not replayed forever
        if "message" in upd:
            handle_message(db, upd["message"])
        elif "callback_query" in upd:
            import soar
            soar.handle_button(db, upd["callback_query"], tg)


def wait_for_next_cycle(seconds):
    """Sleep until the next alert check, answering Telegram as soon as something arrives."""
    end = time.time() + seconds
    while (left := end - time.time()) > 1:
        try:
            with SessionLocal() as db:
                poll_updates(db, int(min(left, 10)))
        except Exception as e:
            print("telegram poll failed:", type(e).__name__, flush=True)
            time.sleep(min(left, 5))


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
    return tgmsg.alert(alert, groups, n)


def send(chat_id, items):
    if len(items) > DIGEST_AFTER:
        if allowed(chat_id):
            say(chat_id, tgmsg.alert_burst(items, MIN_LEVEL))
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
            say(chat_id, fmt(alert, groups, n))


def now_ts():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def cycle(db):
    db.query(LinkCode).filter(LinkCode.expires < time.time()).delete()
    db.commit()

    # 1) Telegram messages (link codes, /stop) and decision buttons
    poll_updates(db, 0)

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
    try:
        import report_delivery
        report_delivery.scheduled(db)
    except Exception as e:
        print("scheduled reports failed:", type(e).__name__, flush=True)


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
    return tgmsg.digest_client(prof.display_name if prof else client, icon, total, hc, decision, contained, new,
                               online, len(agents), blocked, crit)


def digest_for(db, user):
    groups = [c["name"] for c in wazuh.list_clients() if c["name"] != "default"]
    mine = groups if user.role == "admin" else [g for g in groups if g in {c.client_name for c in user.clients}]
    parts = [p for p in (client_digest(db, g) for g in mine) if p]
    if not parts:
        return None
    return tgmsg.digest(_local_now().strftime("%a %d %b"), parts)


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
            say(link.chat_id, text)
            print(f"digest sent to {u.username}", flush=True)


def send_test(username):
    init_db()
    with SessionLocal() as db:
        u = db.query(User).filter_by(username=username).first()
        link = db.get(TelegramLink, u.id) if u else None
        if not link:
            sys.exit("That user has no linked Telegram chat")
        say(link.chat_id, "✅ <b>Yeam test message</b>\nAlerts will arrive here.")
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
        wait_for_next_cycle(POLL_SECONDS)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "test":
        send_test(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "digest":   # send the daily summary to one user now
        init_db()
        with SessionLocal() as db:
            daily_digest(db, force_user=sys.argv[2])
    elif len(sys.argv) in (3, 4) and sys.argv[1] == "reports":   # send reports now: weekly|monthly [username]
        init_db()
        import report_delivery
        with SessionLocal() as db:
            print("sent", report_delivery.send_all(db, sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else None))
    else:
        main()

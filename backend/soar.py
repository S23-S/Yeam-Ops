"""SOAR integration with Shuffle and Telegram.

* case_payload(): what a new case sends to the Shuffle case workflow (indicators included).
* POST /respond/case-update: Shuffle writes its enrichment back to a case (note, verdict,
  raise severity). Authenticated with the same X-Yeam-Secret as the reputation callback.
* Telegram decision buttons: a "recommended block" case is sent with [Block 1h] [Block 24h]
  [Not now]; notifier.py hands button presses to handle_button().
"""
import hmac
import ipaddress
import json
import os
import re
import time

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import audit
import soc
from db import Case, CaseAlert, CaseEvent, TelegramLink, User, get_db

router = APIRouter()

ACTOR = "shuffle"
MAX_NOTES_PER_CASE = 20
BUTTON_MAX_AGE = 86400          # buttons older than a day are refused
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


# ---------------- case -> Shuffle ----------------
def _public_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def indicators(db, case, limit=10):
    """Public IPs, domains, file hashes, users and machines seen in the case's alerts."""
    ips, domains, hashes, users, hosts = [], [], [], [], []

    def add(lst, v):
        if v and v not in lst and len(lst) < limit:
            lst.append(v)

    add(ips, _public_ip(case.source_ip) if case.source_ip else None)
    for row in db.query(CaseAlert).filter_by(case_id=case.id).limit(200):
        try:
            a = json.loads(row.snapshot)
        except ValueError:
            continue
        for k in ("src_ip", "dst_ip"):
            add(ips, _public_ip(a.get(k)) if a.get(k) else None)
        q = str(a.get("dns_query") or "").strip().lower().rstrip(".")
        add(domains, q if DOMAIN.match(q) else None)
        for h in re.findall(r"[A-Fa-f0-9]{32,64}", f"{a.get('hashes') or ''} {a.get('sha256') or ''}"):
            add(hashes, h.lower() if HASH.match(h.lower()) else None)
        for k in ("user", "src_user", "dst_user", "win_user"):
            v = str(a.get(k) or "").strip()
            add(users, v[:64] if v and v not in ("-", "SYSTEM") else None)
        add(hosts, a.get("agent"))
    return {"ips": ips, "domains": domains, "hashes": hashes, "users": users, "hosts": hosts}


def case_payload(db, case, assignee=None):
    return {
        "case_id": case.id, "ref": soc.case_ref(case.id), "client": case.client, "title": case.title,
        "severity": case.severity, "rule": case.rule_key, "source_ip": case.source_ip,
        "assignee": assignee or case.assignee, "reason": case.reason,
        "indicators": indicators(db, case),
    }


# ---------------- Shuffle -> case ----------------
class CaseUpdate(BaseModel):
    case_id: int = Field(ge=1)
    note: str = Field(min_length=1, max_length=1800)
    source: str = Field(default="Shuffle", pattern=r"^[A-Za-z0-9 _.-]{1,40}$")
    verdict: str | None = Field(default=None, pattern=r"^(malicious|suspicious|clean|unknown)$")
    severity: str | None = Field(default=None, pattern=r"^(low|medium|high|critical)$")


def _check_secret(value):
    expected = os.environ.get("SHUFFLE_CALLBACK_SECRET", "")
    if len(expected) < 32 or not hmac.compare_digest((value or "").encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")


@router.post("/respond/case-update")
def case_update(body: CaseUpdate, x_yeam_secret: str = Header(default=""), db: Session = Depends(get_db)):
    _check_secret(x_yeam_secret)
    case = db.get(Case, body.case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    if db.query(CaseEvent).filter_by(case_id=case.id, actor=ACTOR).count() >= MAX_NOTES_PER_CASE:
        raise HTTPException(status_code=429, detail="Too many automation notes on this case")
    tag = {"malicious": "🔴 Malicious", "suspicious": "🟠 Suspicious", "clean": "🟢 Clean",
           "unknown": "⚪ No verdict"}.get(body.verdict or "", "")
    text = f"🤖 {body.source} enrichment" + (f" · {tag}" if tag else "") + "\n" + body.note.strip()
    soc._event(db, case, ACTOR, "note", text[:1990])
    raised = False
    # Automation may only raise severity, never lower it, and only on open cases.
    if body.severity and case.status not in soc.CLOSED and \
            SEV_RANK[body.severity] > SEV_RANK.get(case.severity, 0):
        soc._event(db, case, ACTOR, "severity",
                   f"Severity {case.severity} → {body.severity} ({body.source}: {body.verdict or 'enrichment'})")
        case.severity = body.severity
        raised = True
    case.updated = time.time()
    db.commit()
    audit.record(db, ACTOR, "case.enrich", soc.case_ref(case.id),
                 f"{body.source} verdict={body.verdict or '-'}" + (f" severity→{body.severity}" if raised else ""))
    if raised:
        import detect
        import tgmsg
        detect.notify(db, case.client, tgmsg.enrichment_raised(db, case, body.source, body.note.strip()), case.assignee)
    return {"ok": True, "severity_raised": raised}


# ---------------- Telegram decision buttons ----------------
def decision_buttons(case):
    cid = case.id
    return {"inline_keyboard": [[
        {"text": "🛡 Block 1h", "callback_data": f"blk:{cid}:3600"},
        {"text": "🛡 Block 24h", "callback_data": f"blk:{cid}:86400"},
        {"text": "Not now", "callback_data": f"skip:{cid}"},
    ]]}


def _user_for_chat(db, chat_id):
    link = db.query(TelegramLink).filter_by(chat_id=chat_id).first()
    u = db.get(User, link.user_id) if link else None
    if u is None or not u.active or u.role not in ("admin", "analyst"):
        return None
    return u


def _may_work(user, client):
    import auth
    return user.role == "admin" or client in auth.allowed_clients(user)


def decide(db, user, data):
    """Apply a button press. Returns (ok, short message for the analyst)."""
    m = re.match(r"^(blk|skip):(\d{1,9})(?::(3600|86400))?$", data or "")
    if not m:
        return False, "Unknown action."
    kind, cid, duration = m.group(1), int(m.group(2)), int(m.group(3) or 0)
    case = db.get(Case, cid)
    if case is None or not _may_work(user, case.client):
        return False, "Case not found."
    ref = soc.case_ref(cid)
    if case.status in soc.CLOSED:
        return False, f"{ref} is already closed."
    if time.time() - case.created > BUTTON_MAX_AGE:
        return False, f"{ref}: this button has expired. Open the case in the dashboard."
    if case.action_state == "done" and kind == "blk":
        return False, f"{ref} is already contained: {case.action_detail or ''}"
    now = time.time()
    if kind == "skip":
        if case.action_state != "recommended":
            return False, f"{ref} has no pending decision."
        case.action_state = None
        case.action_detail = f"Block declined by {user.username} (Telegram)"
        soc._event(db, case, user.username, "action", "Decided not to block for now (Telegram). Case stays open.")
        if case.status == "new":
            soc._event(db, case, user.username, "status", "Status new → investigating")
            case.status = "investigating"
        if case.acked is None:
            case.acked = now
        if not case.assignee:
            case.assignee = user.username
            soc._event(db, case, user.username, "assign", f"Assigned to {user.username}")
        case.updated = now
        db.commit()
        audit.record(db, user.username, "case.decision", ref, "telegram: not now")
        return True, f"OK: {ref} will not be blocked now. It is still open for investigation."

    import respond
    soc._event(db, case, user.username, "note", f"Block approved from Telegram ({duration // 3600} h).")
    db.commit()
    ok, msg = respond.block(db, case, user.username, duration)
    if not ok:
        return False, f"{ref}: {msg}"
    if case.status == "new":
        soc._event(db, case, user.username, "status", "Status new → contained")
        case.status = "contained"
    if case.acked is None:
        case.acked = now
    if not case.assignee:
        case.assignee = user.username
        soc._event(db, case, user.username, "assign", f"Assigned to {user.username}")
    case.updated = now
    db.commit()
    return True, f"🛡 {ref}: {msg}"


def handle_button(db, cq, tg):
    """Telegram callback_query from notifier.py. tg is notifier.tg."""
    msg = cq.get("message") or {}
    chat = msg.get("chat") or {}
    if chat.get("type") != "private":
        tg("answerCallbackQuery", callback_query_id=cq.get("id"))
        return
    user = _user_for_chat(db, chat.get("id"))
    if user is None:
        tg("answerCallbackQuery", callback_query_id=cq.get("id"), text="This Telegram chat is not linked to an analyst.",
           show_alert=True)
        return
    try:
        ok, text = decide(db, user, cq.get("data"))
    except Exception as e:   # never leave the button spinning
        print("telegram decision failed:", type(e).__name__, flush=True)
        ok, text = False, "Something went wrong. Please use the dashboard."
    tg("answerCallbackQuery", callback_query_id=cq.get("id"), text=text[:190], show_alert=not ok)
    if ok and msg.get("message_id"):
        import notifier
        import tgmsg
        # keep the formatted alert as it is: remove its buttons and reply with the outcome
        tg("editMessageReplyMarkup", chat_id=chat["id"], message_id=msg["message_id"], reply_markup={"inline_keyboard": []})
        notifier.say(chat["id"], tgmsg.decision_result(ok, text, user.username), reply_to_message_id=msg["message_id"])

"""Telegram message layouts (HTML parse mode). One place, one look.

Every value that can come from logs, users or other systems goes through e() (escape + shorten)
before it is placed in a template, so a hostile file name or account cannot inject formatting.
"""
import html
import os

SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
LINE = "━━━━━━━━━━━━━━━━━━"


def e(value, limit=200):
    s = "" if value is None else str(value)
    s = s if len(s) <= limit else s[: limit - 1] + "…"
    return html.escape(s, quote=False)


def link(path="", label="Open in Yeam"):
    base = (os.environ.get("YEAM_DASHBOARD_URL") or "").rstrip("/")
    if not base.startswith("https://"):
        return ""
    return f'🔗 <a href="{html.escape(base + "/" + path.lstrip("/"), quote=True)}">{e(label)}</a>'


def _rows(rows):
    return "\n".join(f"{icon} <b>{label}:</b> {value}" for icon, label, value in rows if value not in (None, ""))


def _join(*blocks):
    return "\n".join(b for b in blocks if b)


def _client_name(db, client):
    try:
        from db import ClientProfile
        p = db.get(ClientProfile, client)
        return p.display_name if p and p.display_name else client
    except Exception:
        return client


def _hosts(db, case):
    try:
        import soar
        return ", ".join(soar.indicators(db, case)["hosts"][:3])
    except Exception:
        return ""


def _reason(case):
    r = (case.reason or "").strip()
    if r.startswith("[") and "]" in r:      # "[Brute force] 12 failed logins" -> "12 failed logins"
        r = r.split("]", 1)[1].strip()
    return r


# ---------------- cases ----------------
def new_case(db, case, who):
    sev = case.severity or "medium"
    if case.action_state == "done":
        nxt = f"🛡 <b>Auto-contained:</b> {e(case.action_detail, 160)}\n👉 Review and confirm, or release."
    elif case.action_state == "recommended":
        nxt = f"⚖️ <b>Your decision:</b> block <code>{e(case.source_ip)}</code>?\n👉 Tap a button below, or open the case."
    else:
        nxt = "👉 <b>Next:</b> investigate and decide" + (f" ({e(case.action_detail, 120)})" if case.action_detail else "") + "."
    return _join(
        f"{SEV_ICON.get(sev, '⚪')} <b>{e(sev.upper())}</b> · New incident",
        f"<b>{e(case.title, 160)}</b>",
        LINE,
        _rows([
            ("🏢", "Client", e(_client_name(db, case.client))),
            ("🗂", "Case", f"<code>{e(_ref(case))}</code>"),
            ("🖥", "Machine", e(_hosts(db, case))),
            ("🌐", "Source", f"<code>{e(case.source_ip)}</code>" if case.source_ip else None),
            ("📋", "Why", f"<i>{e(_reason(case), 300)}</i>" if _reason(case) else None),
            ("👤", "Owner", e(who) if who else "<i>unassigned – please pick it up</i>"),
        ]),
        LINE,
        nxt,
        link("#cases"),
    )


def escalated(db, case, old, by, why):
    return _join(
        f"⬆️ <b>ESCALATED</b> · {e(old.upper())} → {SEV_ICON.get(case.severity, '')} <b>{e(case.severity.upper())}</b>",
        f"<b>{e(case.title, 160)}</b>",
        LINE,
        _rows([
            ("🏢", "Client", e(_client_name(db, case.client))),
            ("🗂", "Case", f"<code>{e(_ref(case))}</code>"),
            ("🔎", "New evidence", f"<i>{e(by)}: {e(why, 250)}</i>"),
            ("👤", "Owner", e(case.assignee) if case.assignee else "<i>unassigned</i>"),
        ]),
        link("#cases"),
    )


def sla(db, case, breached, stage, detail):
    what = "acknowledge" if stage == "ack" else "resolve"
    head = (f"⏰ <b>SLA BREACHED</b> · {what}" if breached else f"⏳ <b>SLA AT RISK</b> · {what}")
    todo = ("👉 Acknowledge it now (assign or change status)." if stage == "ack"
            else "👉 Contain and close it, or record why it is still open.")
    return _join(
        head,
        f"{SEV_ICON.get(case.severity, '⚪')} <b>{e(case.title, 160)}</b>",
        LINE,
        _rows([
            ("🏢", "Client", e(_client_name(db, case.client))),
            ("🗂", "Case", f"<code>{e(_ref(case))}</code> · {e(case.severity.upper())}"),
            ("⌛", "Target", e(detail)),
            ("👤", "Owner", e(case.assignee) if case.assignee else "<i>nobody assigned</i>"),
        ]),
        todo,
        link("#cases"),
    )


def enrichment_raised(db, case, source, note):
    return _join(
        f"🤖 <b>{e(source.upper())} ENRICHMENT</b> → {SEV_ICON.get(case.severity, '')} <b>{e(case.severity.upper())}</b>",
        f"<b>{e(case.title, 160)}</b>",
        LINE,
        _rows([("🏢", "Client", e(_client_name(db, case.client))), ("🗂", "Case", f"<code>{e(_ref(case))}</code>")]),
        f"<blockquote>{e(note, 700)}</blockquote>",
        "👉 Threat intelligence says this is malicious. Please review now.",
        link("#cases"),
    )


def decision_result(ok, text, who):
    return (f"✅ <b>Done</b> · {e(text, 300)}\n<i>by {e(who)}</i>" if ok else f"⚠️ <b>Not done</b> · {e(text, 300)}")


# ---------------- raw alerts ----------------
def alert(a, clients, n=1):
    lvl = int(a.get("level") or 0)
    icon = "🔴" if lvl >= 12 else "🟠"
    return _join(
        f"{icon} <b>Level {lvl} alert</b> · {e(', '.join(sorted(clients)) or 'unassigned')}",
        f"<b>{e(a.get('description'), 220)}</b>" + (f"  <i>×{n}</i>" if n > 1 else ""),
        _rows([("🖥", "Machine", e(a.get("agent"))),
               ("📜", "Rule", f"<code>{e(a.get('rule_id'))}</code>" if a.get("rule_id") else None),
               ("🌐", "Source", f"<code>{e(a.get('src_ip'))}</code>" if a.get("src_ip") else None)]),
    )


def alert_burst(items, min_level):
    worst = max(a["level"] for a, _ in items)
    machines = {}
    for a, _ in items:
        machines[a.get("agent") or "?"] = machines.get(a.get("agent") or "?", 0) + 1
    top = sorted(machines.items(), key=lambda x: -x[1])[:3]
    return _join(
        f"🚨 <b>{len(items)} alerts</b> at level {min_level}+",
        _rows([("📈", "Highest level", str(worst)),
               ("🖥", "Machines", ", ".join(f"{e(m)} ({c})" for m, c in top))]),
        "👉 Too many to list here. Open the Alerts page.",
        link("#alerts", "Open alerts"),
    )


# ---------------- daily summary ----------------
def digest(date_label, blocks):
    return _join(f"☀️ <b>Yeam daily summary</b> · {e(date_label)}", "<i>Last 24 hours</i>", "", "\n\n".join(blocks),
                 "", link("#overview", "Open dashboard"))


def digest_client(name, icon, total, hc, decision, contained, new, online, machines, blocked, crit):
    lines = [f"{icon} <b>{e(name)}</b>",
             f"   📊 Alerts <b>{total:,}</b>" + (f" · {hc} high/critical" if hc else ""),
             f"   🗂 Cases: <b>{decision}</b> need decision · {contained} contained" + (f" · {new} new" if new else ""),
             f"   🖥 Machines {online}/{machines} online" + (f" · 🛡 {blocked} IPs blocked" if blocked else "")]
    if crit:
        lines.append(f"   🩹 Critical vulnerabilities: <b>{crit}</b>")
    return "\n".join(lines)


# ---------------- platform health ----------------
def platform(problems, fixed):
    out = []
    if problems:
        out.append(_join("⚠️ <b>Platform problem</b>", LINE,
                         "\n".join(f"❌ <b>{e(n)}</b>: {e(d, 200)}" for n, d in problems),
                         "<i>Detection or alerts may be affected.</i>", link("#admin", "Open platform health")))
    if fixed:
        out.append(_join("✅ <b>Platform recovered</b>", LINE,
                         "\n".join(f"✔️ <b>{e(n)}</b>: {e(d, 200)}" for n, d in fixed)))
    return out


# ---------------- bot conversation ----------------
def welcome(username, min_level):
    return _join(
        f"👋 <b>Welcome to Yeam Ops, {e(username)}</b>",
        "Your Telegram is now linked. You will receive:",
        "🚨 new incidents for your clients (with decision buttons)",
        f"🔔 alerts at level {min_level}+",
        "⏰ SLA warnings · ☀️ daily summary · 📊 weekly/monthly PDF reports",
        "",
        HELP_COMMANDS,
    )


HELP_COMMANDS = _join(
    "<b>Commands</b>",
    "/report – this week's PDF report",
    "/report month – last 30 days",
    "/report <i>client</i> – one client only",
    "/help – this list",
    "/stop – stop all messages",
)


def report_caption(display, label, s):
    status = "🔴" if s["by_severity"].get("critical") else "🟠" if s["high_critical"] or s["cases_open_now"] else "🟢"
    return _join(
        f"📊 <b>{e(display)}</b> · {e(label.lower())} security report {status}",
        f"Events <b>{s['alerts']:,}</b> · high/critical <b>{s['high_critical']}</b>",
        f"Incidents <b>{s['cases_opened']}</b> ({s['cases_open_now']} open) · machines {s['online']}/{s['machines']} online",
    )


def overview_caption(label, n):
    return f"🗂 <b>Yeam {e(label.lower())} overview</b> · {n} clients\n<i>Each client's full report follows.</i>"


def _ref(case):
    import soc
    return soc.case_ref(case.id)

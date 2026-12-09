"""Server-side PDF security reports (WeasyPrint).

render_client(report)    -> HTML for one client report (the JSON from reports.client_report)
render_overview(rows)    -> HTML for the staff overview of several clients
to_pdf(html)             -> PDF bytes
Every value that can come from logs is escaped with E().
"""
import datetime as dt
import html
import os
import pathlib

FONTS = (pathlib.Path(__file__).resolve().parent / "static" / "fonts").as_uri()
TZ = float(os.environ.get("TZ_OFFSET_HOURS", "7"))
SEV = ("critical", "high", "medium", "low")
SHIELD = ('<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#fff" stroke-width="2" '
          'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.8l7.5 3v5.6c0 4.8-3.1 8.4-7.5 9.8'
          '-4.4-1.4-7.5-5-7.5-9.8V5.8z"/><path d="M8.8 12l2.2 2.2 4.3-4.4"/></svg>')


def E(v):
    return html.escape("" if v is None else str(v), quote=True)


def _local(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc) + dt.timedelta(hours=TZ)


def _date(ts, fmt="%d %b %Y"):
    return _local(ts).strftime(fmt) if ts else "-"


def _dur(sec):
    if sec is None:
        return "-"
    sec = int(sec)
    if sec < 3600:
        return f"{max(1, sec // 60)} min"
    if sec < 86400:
        return f"{sec / 3600:.1f} h"
    return f"{sec / 86400:.1f} d"


def _pill(level, text=None):
    return f'<span class="pill p-{E(level)}">{E(text or level.title())}</span>'


CSS = """
@font-face{font-family:Inter;src:url(__FONTS__/inter-latin-wght-normal.woff2);font-weight:100 900}
@font-face{font-family:Khmer;src:url(__FONTS__/kantumruy-pro-khmer-wght-normal.woff2);font-weight:100 700}
@page{size:A4;margin:16mm 15mm 16mm 15mm;
  @bottom-left{content:"Yeam Ops · __LABEL__";font:500 7.5pt Inter;color:#8a93a8}
  @bottom-right{content:counter(page) " / " counter(pages);font:500 7.5pt Inter;color:#8a93a8}}
@page:first{margin-top:0}
*{box-sizing:border-box}
body{margin:0;font:9pt/1.5 Inter,Khmer,sans-serif;color:#273248}
.hero{margin:0 -15mm 7mm;padding:11mm 15mm 9mm;color:#fff;
  background:linear-gradient(120deg,#070b1c 0%,#131c45 60%,#2a1f5c 100%)}
.brand{display:flex;align-items:center;gap:2.5mm;font:700 10pt Inter;letter-spacing:.02em}
.brand .lg{width:7mm;height:7mm;border-radius:2mm;background:linear-gradient(140deg,#4f6bff,#7c5cff);
  display:flex;align-items:center;justify-content:center}
.brand b{color:#a8b5ff}
.kick{margin-top:7mm;font:600 7pt Inter;letter-spacing:.24em;text-transform:uppercase;color:#9aa8ff}
h1{margin:1.5mm 0 0;font:750 21pt/1.15 Inter,Khmer;letter-spacing:-.01em}
.meta{margin-top:2.5mm;color:#c3cbe6;font-size:8.6pt}
.status{display:inline-block;margin-top:4mm;padding:1.2mm 3.5mm;border-radius:6mm;font:650 8pt Inter}
.st-ok{background:rgba(34,197,94,.18);color:#86efac}.st-warn{background:rgba(245,158,11,.2);color:#fcd34d}
.st-bad{background:rgba(239,68,68,.22);color:#fca5a5}
h2{font:700 11.5pt Inter;color:#0f172a;margin:6.5mm 0 2.5mm;page-break-after:avoid}
h2 .n{color:#4f6bff;margin-right:2mm}
p{margin:0 0 2.5mm}
.lead{font-size:9.6pt;color:#3a4660}
.tiles{display:flex;flex-wrap:wrap;gap:2.5mm;margin-bottom:2mm}
.tile{width:41mm;border:1px solid #e3e8f1;border-radius:2.5mm;padding:2.6mm 3mm 2.2mm;border-bottom:.8mm solid #6d78ff}
.tile b{display:block;font:750 14pt/1.1 Inter;color:#0f172a}
.tile span{font-size:7.4pt;color:#64748b}
.tile.bad{border-bottom-color:#ef4444}.tile.warn{border-bottom-color:#f59e0b}.tile.ok{border-bottom-color:#22c55e}
table{width:100%;border-collapse:collapse;font-size:8.2pt;margin-bottom:2mm;table-layout:fixed}
th{font:650 6.8pt Inter;letter-spacing:.08em;text-transform:uppercase;color:#4b5875;text-align:left;
  background:#f5f7fc;padding:1.8mm 2.2mm;border-bottom:1px solid #e3e8f1}
td{padding:1.6mm 2.2mm;border-bottom:1px solid #edf0f6;vertical-align:top;overflow-wrap:anywhere;word-break:break-word}
.nw{white-space:nowrap}
tr{page-break-inside:avoid}
.mono{font-family:"DejaVu Sans Mono",monospace;font-size:7.6pt}
.pill{display:inline-block;font:650 6.6pt/1 Inter;padding:1mm 2mm;border-radius:5mm;white-space:nowrap;vertical-align:middle}
.p-critical{background:#fde8e8;color:#b91c1c}.p-high{background:#ffedd5;color:#c2410c}
.p-medium{background:#fef3c7;color:#a16207}.p-low{background:#e8edf6;color:#475569}
.p-ok{background:#dcfce7;color:#15803d}.p-info{background:#e8ecff;color:#3242b8}
.rec{display:flex;gap:2.5mm;padding:2mm 0;border-bottom:1px solid #edf0f6;page-break-inside:avoid}
td .pill{min-width:13mm;text-align:center;box-sizing:border-box}
.rec .pill{flex:none;align-self:flex-start;width:16mm;text-align:center;margin-top:.3mm}
.chart{border:1px solid #e3e8f1;border-radius:2.5mm;padding:3mm 3mm 1mm;margin-bottom:2mm}
.muted{color:#8a93a8}.small{font-size:7.6pt}
.two{display:flex;gap:4mm}.two>div{flex:1}
.note{margin-top:6mm;padding:3mm 3.5mm;border-radius:2.5mm;background:#f5f7fc;color:#4b5875;font-size:7.6pt}
"""


def _head(kick, title, meta, status, label):
    st_cls, st_txt = status
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{CSS.replace('__FONTS__', FONTS).replace('__LABEL__', E(label).replace(chr(34), ''))}</style>"
            f"</head><body><div class='hero'><div class='brand'><span class='lg'>{SHIELD}</span>"
            f"<span>Yeam <b>Ops</b></span></div><div class='kick'>{E(kick)}</div><h1>{E(title)}</h1>"
            f"<div class='meta'>{meta}</div><span class='status {st_cls}'>{E(st_txt)}</span></div>")


def _cols(*widths):
    return "<colgroup>" + "".join(f"<col style='width:{w}'>" for w in widths) + "</colgroup>"


def _alert_count(v):
    if isinstance(v, dict):
        parts = [f"{v.get(k, 0)} {k}" for k in ("critical", "high") if v.get(k)]
        total = sum(x for x in v.values() if isinstance(x, (int, float)))
        return f"{total:,}" + (f" ({', '.join(parts)})" if parts else "")
    return "-" if v is None else str(v)


def _tile(value, label, cls=""):
    return f"<div class='tile {cls}'><b>{E(value)}</b><span>{E(label)}</span></div>"


def _chart(daily):
    """Alerts per day as an inline SVG bar chart (high/critical stacked on top)."""
    if not daily:
        return "<p class='muted'>No alert activity in this period.</p>"
    W, H, pad = 640, 120, 18
    top = max(d.get("total", 0) for d in daily) or 1
    bw = (W - 10) / len(daily)
    bars, labels = [], []
    every = max(1, len(daily) // 10)
    for i, d in enumerate(daily):
        x = 5 + i * bw
        h_all = (d.get("total", 0) / top) * (H - pad)
        h_hi = (d.get("high", 0) / top) * (H - pad)
        w = max(2, bw * .62)
        bars.append(f"<rect x='{x + (bw - w) / 2:.1f}' y='{H - pad - h_all:.1f}' width='{w:.1f}' height='{h_all:.1f}' rx='1.5' fill='#c7d0ff'/>")
        if h_hi:
            bars.append(f"<rect x='{x + (bw - w) / 2:.1f}' y='{H - pad - h_hi:.1f}' width='{w:.1f}' height='{h_hi:.1f}' rx='1.5' fill='#ef6a6a'/>")
        if i % every == 0:
            day = _date(d.get("t", 0) / 1000, "%d %b")
            labels.append(f"<text x='{x + bw / 2:.1f}' y='{H - 4}' font-size='8' fill='#8a93a8' text-anchor='middle'>{E(day)}</text>")
    legend = ("<text x='5' y='9' font-size='8' fill='#64748b'>"
              f"Peak {top} alerts/day</text><rect x='120' y='2' width='8' height='8' rx='2' fill='#ef6a6a'/>"
              "<text x='132' y='9' font-size='8' fill='#64748b'>High / critical</text>"
              "<rect x='205' y='2' width='8' height='8' rx='2' fill='#c7d0ff'/>"
              "<text x='217' y='9' font-size='8' fill='#64748b'>Other</text>")
    return (f"<div class='chart'><svg viewBox='0 0 {W} {H}' width='100%' font-family='Inter'>{legend}"
            f"<line x1='5' x2='{W - 5}' y1='{H - pad}' y2='{H - pad}' stroke='#e3e8f1'/>{''.join(bars)}{''.join(labels)}</svg></div>")


def _status(s):
    """Traffic light for a client: critical alerts or many open cases = act now."""
    crit_v = (s.get("vulns") or {}).get("Critical", 0)
    if s["by_severity"].get("critical") or s.get("cases_open_now", 0) > 3:
        return "st-bad", "Action needed"
    if s.get("high_critical") or crit_v or s.get("cases_open_now"):
        return "st-warn", "Attention"
    return "st-ok", "Good"


def _summary_text(r):
    s = r["summary"]
    parts = [f"In the last {r['days']} days Yeam Ops analysed {s['alerts']:,} security events for "
             f"{E(r['display'])} across {s['machines']} machine(s)."]
    if s["cases_opened"]:
        parts.append(f"{s['cases_opened']} incident(s) were opened and {s['cases_closed']} closed"
                     + (f"; {s['cases_open_now']} remain open." if s["cases_open_now"] else ", none remain open."))
    else:
        parts.append("No incidents needed handling.")
    if s["blocked_ips"]:
        parts.append(f"{s['blocked_ips']} attacking IP address(es) were blocked.")
    crit_v = (s.get("vulns") or {}).get("Critical", 0)
    if crit_v:
        parts.append(f"{crit_v} critical vulnerabilit{'y' if crit_v == 1 else 'ies'} need patching.")
    return " ".join(parts)


def render_client(r, period_label="Weekly"):
    s = r["summary"]
    staff = r.get("audience") != "client"
    title = r["display"]
    meta = (f"{E(period_label)} report · {_date(r['period']['from'])} – {_date(r['period']['to'])} · "
            f"generated {_date(r['generated'], '%d %b %Y %H:%M')}" + (" · SOC internal copy" if staff else ""))
    out = [_head("Security report", title, meta, _status(s), f"{title} · {period_label} security report")]

    out.append("<h2><span class='n'>1</span>Summary</h2>")
    out.append(f"<p class='lead'>{_summary_text(r)}</p>")
    crit_v = (s.get("vulns") or {}).get("Critical", 0)
    tiles = [
        _tile(f"{s['alerts']:,}", "security events"),
        _tile(s["high_critical"], "high / critical", "bad" if s["high_critical"] else "ok"),
        _tile(s["cases_opened"], "incidents opened"),
        _tile(s["cases_open_now"], "incidents open now", "warn" if s["cases_open_now"] else "ok"),
        _tile(_dur(s.get("mtta_seconds")), "median time to respond"),
        _tile(_dur(s.get("mttr_seconds")), "median time to resolve"),
        _tile(s["blocked_ips"], "attackers blocked"),
        _tile(f"{s['online']}/{s['machines']}", "machines online", "ok" if s["online"] == s["machines"] else "warn"),
        _tile(f"{s['posture']}%" if s.get("posture") is not None else "-", "configuration score"),
        _tile(crit_v, "critical vulnerabilities", "bad" if crit_v else "ok"),
        _tile(f"{s.get('failed_logins', 0):,}", "failed logins"),
        _tile(sum((s.get("fim_changes") or {}).values()) if s.get("fim_changes") else 0, "monitored file changes"),
    ]
    out.append("<div class='tiles'>" + "".join(tiles) + "</div>")

    out.append("<h2><span class='n'>2</span>Recommended actions</h2>")
    for rec in r.get("recommendations", []):
        out.append(f"<div class='rec'>{_pill(rec['level'])}<div>{E(rec['text'])}</div></div>")

    out.append("<h2><span class='n'>3</span>Activity</h2>")
    out.append(_chart(r.get("daily") or []))

    out.append("<h2><span class='n'>4</span>Incidents</h2>")
    inc = r.get("incidents") or []
    if inc:
        rows = "".join(
            f"<tr><td class='mono nw'>{E(i['ref'])}</td><td>{E(i['title'])}</td><td>{_pill(i['severity'])}</td>"
            f"<td>{E(i['status'].replace('_', ' '))}</td><td class='nw'>{_date(i['created'], '%d %b %H:%M')}</td>"
            f"<td class='small'>{E(i.get('action') or '')}</td></tr>" for i in inc)
        out.append("<table>" + _cols("20mm", "auto", "22mm", "19mm", "21mm", "32mm") +
                   "<tr><th>Case</th><th>Title</th><th>Severity</th><th>Status</th><th>Opened</th>"
                   f"<th>Response</th></tr>{rows}</table>")
    else:
        out.append("<p class='muted'>No incidents in this period.</p>")

    att, acc = r.get("attackers") or [], r.get("accounts") or []
    if att or acc:
        out.append("<h2><span class='n'>5</span>Attackers and targeted accounts</h2><div class='two'>")
        if att:
            rows = "".join(
                f"<tr><td class='mono'>{E(a['ip'])}</td><td>{E(a.get('country') or '-')}</td>"
                f"<td>{E((a.get('rep') or {}).get('score', '-'))}</td><td>{E(a.get('alerts', 0))}</td>"
                f"<td>{E(a.get('failed', 0))}</td></tr>" for a in att)
            out.append("<div><table>" + _cols("30mm", "auto", "auto", "auto", "auto") + "<tr><th>Source IP</th><th>Country</th><th>Abuse score</th><th>Alerts</th>"
                       f"<th>Failed logins</th></tr>{rows}</table></div>")
        if acc:
            rows = "".join(f"<tr><td>{E(a['user'])}</td><td>{E(a.get('failed', 0))}</td><td>{E(a.get('success', 0))}</td></tr>"
                           for a in acc)
            out.append(f"<div><table><tr><th>Account</th><th>Failed</th><th>Successful</th></tr>{rows}</table></div>")
        out.append("</div>")

    mitre = r.get("mitre") or []
    if mitre:
        out.append("<h2><span class='n'>6</span>Attack techniques observed (MITRE ATT&amp;CK)</h2>")
        rows = "".join(f"<tr><td><b>{E(m['name'])}</b></td><td>" +
                       ", ".join(f"{E(t['id'])} {E(t['name'])} ({E(t['count'])})" for t in m["techniques"]) +
                       "</td></tr>" for m in mitre)
        out.append("<table>" + _cols("38mm", "auto") + f"<tr><th>Tactic</th><th>Techniques (alerts)</th></tr>{rows}</table>")

    vul = r.get("top_vulns") or []
    out.append("<h2><span class='n'>7</span>Patch first</h2>")
    if vul:
        rows = "".join(
            f"<tr><td><b>{E(p.get('package'))}</b></td><td>{E(p.get('agent'))}</td><td>{E(p.get('critical', 0))}</td>"
            f"<td>{E(p.get('high', 0))}</td><td>{E(p.get('fix') or '-')}</td></tr>" for p in vul)
        out.append("<table>" + _cols("auto", "32mm", "17mm", "15mm", "45mm") + "<tr><th>Software</th><th>Machine</th><th>Critical</th><th>High</th>"
                   f"<th>Fixed in</th></tr>{rows}</table>")
    else:
        out.append("<p class='muted'>No known vulnerabilities.</p>")

    ms = r.get("machines") or []
    if ms:
        out.append("<h2><span class='n'>8</span>Machines</h2>")
        rows = "".join(
            f"<tr><td><b>{E(m['name'])}</b></td><td>{E(m.get('os') or '-')}</td>"
            f"<td>{_pill('ok', 'Online') if m.get('status') == 'active' else _pill('high', 'Offline')}</td>"
            f"<td>{E(str(m['posture']) + '%' if m.get('posture') is not None else '-')}</td>"
            f"<td>{E(_alert_count(m.get('alerts')))}</td></tr>" for m in ms)
        out.append("<table>" + _cols("36mm", "auto", "20mm", "22mm", "40mm") + "<tr><th>Machine</th><th>System</th><th>Status</th><th>Config score</th>"
                   f"<th>Alerts</th></tr>{rows}</table>")

    fim = r.get("fim_recent") or []
    if fim:
        out.append("<h2><span class='n'>9</span>Recent changes to monitored files</h2>")
        rows = "".join(f"<tr><td class='nw'>{_date(_ts(c['time']), '%d %b %H:%M')}</td><td>{E(c['agent'])}</td>"
                       f"<td class='mono'>{E(c['path'])}</td><td>{E(c['event'])}</td></tr>" for c in fim)
        out.append("<table>" + _cols("22mm", "28mm", "auto", "18mm") + f"<tr><th>Time</th><th>Machine</th><th>File</th><th>Change</th></tr>{rows}</table>")

    out.append("<div class='note'>This report was produced automatically by Yeam Ops from Wazuh telemetry. "
               + ("It is the SOC internal copy and may include internal response details. " if staff else
                  "It covers only your organisation's machines. ")
               + "Questions: reply to your SOC contact.</div></body></html>")
    return "".join(out)


def _ts(v):
    try:
        return dt.datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def render_overview(rows, days, period_label="Weekly", generated=None):
    """rows: list of (client report JSON) for every client in the overview."""
    import time
    gen = generated or time.time()
    worst = "st-ok", "All clients good"
    if any(_status(r["summary"])[0] == "st-bad" for r in rows):
        worst = "st-bad", "Action needed at some clients"
    elif any(_status(r["summary"])[0] == "st-warn" for r in rows):
        worst = "st-warn", "Some clients need attention"
    since = gen - days * 86400
    meta = (f"{E(period_label)} overview · {_date(since)} – {_date(gen)} · {len(rows)} client(s) · SOC internal")
    out = [_head("Clients overview", "All clients", meta, worst, f"{period_label} clients overview")]
    tot = lambda k: sum(r["summary"].get(k) or 0 for r in rows)   # noqa: E731
    out.append("<h2><span class='n'>1</span>Totals</h2><div class='tiles'>" + "".join([
        _tile(len(rows), "clients"), _tile(f"{tot('alerts'):,}", "security events"),
        _tile(tot("high_critical"), "high / critical", "bad" if tot("high_critical") else "ok"),
        _tile(tot("cases_opened"), "incidents opened"), _tile(tot("cases_closed"), "incidents closed"),
        _tile(tot("cases_open_now"), "incidents open now", "warn" if tot("cases_open_now") else "ok"),
        _tile(tot("blocked_ips"), "attackers blocked"),
        _tile(f"{tot('online')}/{tot('machines')}", "machines online"),
    ]) + "</div>")
    out.append("<h2><span class='n'>2</span>Clients</h2>")
    body = []
    for r in sorted(rows, key=lambda r: ({"st-bad": 0, "st-warn": 1, "st-ok": 2}[_status(r["summary"])[0]], r["display"])):
        s = r["summary"]
        cls, txt = _status(s)
        lvl = {"st-bad": "critical", "st-warn": "medium", "st-ok": "ok"}[cls]
        top = (r.get("recommendations") or [{"text": ""}])[0]["text"]
        body.append(
            f"<tr><td><b>{E(r['display'])}</b><div class='small muted'>{E(r['client'])}</div></td><td>{_pill(lvl, txt)}</td>"
            f"<td>{s['alerts']:,}</td><td>{s['high_critical']}</td><td>{s['cases_opened']} / {s['cases_open_now']}</td>"
            f"<td>{_dur(s.get('mtta_seconds'))}</td><td>{s['online']}/{s['machines']}</td>"
            f"<td>{E(str(s['posture']) + '%' if s.get('posture') is not None else '-')}</td>"
            f"<td>{(s.get('vulns') or {}).get('Critical', 0)}</td></tr>"
            f"<tr><td></td><td colspan='8' class='small muted'>Next action: {E(top)}</td></tr>")
    out.append("<table>" + _cols("30mm", "27mm", "auto", "auto", "auto", "auto", "auto", "auto", "auto") + "<tr><th>Client</th><th>Status</th><th>Events</th><th>High/crit</th><th>Cases new/open</th>"
               "<th>Respond</th><th>Online</th><th>Config</th><th>Crit. vulns</th></tr>" + "".join(body) + "</table>")
    out.append("<div class='note'>Each client's full report is sent as a separate PDF. SOC internal: do not forward "
               "this overview to clients.</div></body></html>")
    return "".join(out)


def to_pdf(doc_html):
    import logging
    import weasyprint
    logging.getLogger("weasyprint").setLevel(logging.ERROR)
    logging.getLogger("fontTools").setLevel(logging.ERROR)
    return weasyprint.HTML(string=doc_html).write_pdf()

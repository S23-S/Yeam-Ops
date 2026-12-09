// SOC performance page: SLA compliance, MTTD/MTTA/MTTR, trends, rule quality, analyst workload.
(() => {
  "use strict";
  Object.assign(T.en, {
    nav_perf: "Performance", pf_sub: "How well the SOC is doing: response times against SLA, noisy rules, and workload.",
    pf_opened: "Cases opened", pf_closed: "Cases closed", pf_ack: "Acknowledged on time", pf_res: "Resolved on time",
    pf_mttd: "Median time to detect", pf_mtta: "Median time to acknowledge", pf_mttr: "Median time to resolve", pf_fp: "False-positive rate",
    pf_sev: "SLA by severity", pf_target: "Target", pf_met: "On time", pf_median: "Median", pf_open: "Open",
    pf_trend: "Cases opened vs closed", s_open: "Opened", s_close: "Closed",
    pf_risk: "At risk or breached now", pf_risk_none: "Every open case is within its SLA.",
    pf_rules: "Detection rule quality", pf_rules_sub: "Rules whose cases end as false positives cost analyst time: tune them first.",
    pf_cases: "Cases", pf_fps: "False positives", pf_close_t: "Median close", pf_tip: "Advice",
    pf_people: "Analyst workload", pf_handle: "Median handling", pf_breach: "SLA misses",
    pf_sla: "SLA targets", pf_sla_sub: "Time to acknowledge and to resolve, per severity. Cases count down from these and Telegram warns at 80 % and on breach.",
    pf_ack_t: "Acknowledge within", pf_res_t: "Resolve within", min: "min", hours: "h", left: "left", over: "over",
    sla_ok: "on track", sla_at_risk: "at risk", sla_breached: "breached", sla_met: "met", sla_missed: "missed",
  });
  Object.assign(T.km, {
    nav_perf: "ប្រសិទ្ធភាព", pf_sub: "ប្រសិទ្ធភាព SOC៖ ពេលឆ្លើយតបធៀបនឹង SLA ច្បាប់ដែលរំខាន និងបន្ទុកការងារ។",
    pf_opened: "ករណីបានបើក", pf_closed: "ករណីបានបិទ", pf_ack: "ទទួលស្គាល់ទាន់ពេល", pf_res: "ដោះស្រាយទាន់ពេល",
    pf_mttd: "ពេលរកឃើញមធ្យម", pf_mtta: "ពេលទទួលស្គាល់មធ្យម", pf_mttr: "ពេលដោះស្រាយមធ្យម", pf_fp: "អត្រាការជូនដំណឹងខុស",
    pf_sev: "SLA តាមកម្រិត", pf_target: "គោលដៅ", pf_met: "ទាន់ពេល", pf_median: "មធ្យម", pf_open: "បើក",
    pf_trend: "ករណីបើក ធៀបនឹងបិទ", s_open: "បានបើក", s_close: "បានបិទ",
    pf_risk: "មានហានិភ័យ ឬលើស SLA", pf_risk_none: "ករណីបើកទាំងអស់នៅក្នុង SLA។",
    pf_rules: "គុណភាពច្បាប់រកឃើញ", pf_rules_sub: "ច្បាប់ដែលបង្កើតការជូនដំណឹងខុសច្រើន គួរកែតម្រូវមុន។",
    pf_cases: "ករណី", pf_fps: "ការជូនដំណឹងខុស", pf_close_t: "ពេលបិទមធ្យម", pf_tip: "ដំបូន្មាន",
    pf_people: "បន្ទុកការងារអ្នកវិភាគ", pf_handle: "ពេលដោះស្រាយមធ្យម", pf_breach: "លើស SLA",
    pf_sla: "គោលដៅ SLA", pf_sla_sub: "ពេលទទួលស្គាល់ និងដោះស្រាយ តាមកម្រិត។",
    pf_ack_t: "ទទួលស្គាល់ក្នុង", pf_res_t: "ដោះស្រាយក្នុង", min: "នាទី", hours: "ម៉ោង", left: "នៅសល់", over: "លើស",
    sla_ok: "ទាន់ពេល", sla_at_risk: "មានហានិភ័យ", sla_breached: "លើស", sla_met: "បានសម្រេច", sla_missed: "ខកខាន",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;
  const dur = (s) => (s == null ? "—" : s < 3600 ? Math.max(1, Math.round(s / 60)) + "m" : s < 86400 ? (s / 3600).toFixed(1) + "h" : (s / 86400).toFixed(1) + "d");
  const mins = (m) => (m < 60 ? m + "m" : m < 1440 ? +(m / 60).toFixed(1) + "h" : +(m / 1440).toFixed(1) + "d");
  const pct = (v) => (v == null ? "—" : v + "%");
  const sevCls = { critical: "crit", high: "high", medium: "med", low: "low" };

  async function get(path) {
    try { const r = await api(path); const d = await r.json(); return r.ok ? d : { error: d.detail }; } catch (e) { return { error: "" }; }
  }

  // SLA chip used on the Cases list and in case details
  window.YOsla = (sla) => {
    if (!sla) return el("span", "muted", "—");
    const st = sla.state;
    const now = Date.now() / 1000;
    let text = tx("sla_" + st);
    if (st === "ok" || st === "at_risk") text = dur(sla.due - now) + " " + tx("left");
    if (st === "breached") text = tx("sla_breached") + " · " + dur(now - sla.due);
    const c = el("span", "chip sla-" + st, (st === "breached" ? "⏰ " : st === "at_risk" ? "⏳ " : "") + text);
    c.title = (sla.stage === "ack" ? "Acknowledge" : "Resolve") + " SLA";
    return c;
  };

  function table(head, rows) {
    const wrap = el("div", "scroll flat");
    const t = el("table");
    const tr = el("tr"); head.forEach((h) => tr.appendChild(el("th", "", h)));
    t.appendChild(el("thead")).appendChild(tr);
    const tb = el("tbody");
    rows.forEach((r) => { const row = el("tr"); r.forEach((c) => { const td = el("td"); if (c instanceof Node) td.appendChild(c); else td.textContent = c == null ? "—" : c; row.appendChild(td); }); tb.appendChild(row); });
    t.appendChild(tb); wrap.appendChild(t);
    return wrap;
  }
  const bar = (v, cls) => { const w = el("span", "pf-bar"); const m = el("span", "meter " + (cls || "")); const i = el("i"); i.style.width = Math.max(0, Math.min(100, v || 0)) + "%"; m.appendChild(i); w.append(m, el("b", "", pct(v))); return w; };
  const okCls = (v) => (v == null ? "" : v >= 90 ? "good" : v >= 70 ? "mid" : "bad");

  async function load() {
    if (!token || document.body.classList.contains("is-client")) return;
    const box = $("pf-body");
    const q = new URLSearchParams({ days: $("pf-days").value });
    if ($("pf-client").value) q.set("client", $("pf-client").value);
    const d = await get("/soc/metrics?" + q);
    if (!d || d.error) { box.replaceChildren(el("p", "err", (d && d.error) || "")); return; }
    box.replaceChildren();
    const s = d.summary;
    const k = el("div", "kpis pf-kpis");
    [[tx("pf_opened"), s.opened, "k-acc"], [tx("pf_closed"), s.closed, "k-ok"], [tx("pf_ack"), pct(s.ack_met_pct), s.ack_met_pct >= 90 ? "k-ok" : "k-crit"],
     [tx("pf_res"), pct(s.resolve_met_pct), s.resolve_met_pct >= 90 ? "k-ok" : "k-high"], [tx("pf_mttd"), dur(s.mttd), "k-low"],
     [tx("pf_mtta"), dur(s.mtta), "k-low"], [tx("pf_mttr"), dur(s.mttr), "k-low"], [tx("pf_fp"), pct(s.fp_pct), s.fp_pct >= 50 ? "k-high" : "k-low"]]
      .forEach(([l, v, c]) => { const t = el("div", "card kpi " + c); t.append(el("div", "kpi-top", l), el("b", "", String(v))); k.appendChild(t); });
    box.appendChild(k);

    const row = el("div", "row2 pf-row");
    const sevCard = el("div", "card");
    sevCard.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("pf_sev")));
    sevCard.appendChild(table(["", tx("pf_cases"), tx("pf_target"), tx("pf_ack"), tx("pf_median"), tx("pf_target"), tx("pf_res"), tx("pf_median"), tx("pf_open")],
      d.by_severity.map((r) => [el("span", "pill mini " + sevCls[r.severity], T[lang]["sev_" + r.severity] || r.severity), r.cases,
        mins(r.ack_target_min), bar(r.ack_met_pct, okCls(r.ack_met_pct)), dur(r.mtta), mins(r.resolve_target_min),
        bar(r.resolve_met_pct, okCls(r.resolve_met_pct)), dur(r.mttr), r.open])));
    const trendCard = el("div", "card");
    const th = el("div", "card-head"); th.appendChild(el("h3", "", tx("pf_trend")));
    const lg = el("div", "legend-inline"); th.appendChild(lg); trendCard.appendChild(th);
    const ch = el("div", "chart"); trendCard.appendChild(ch);
    row.append(sevCard, trendCard);
    box.appendChild(row);
    if (window.YOcharts) {
      const S = [["opened", "hc", tx("s_open")], ["closed", "ml", tx("s_close")]];
      YOcharts.legend(lg, S.map(([, c, l]) => [c, l]));
      requestAnimationFrame(() => YOcharts.dailyChart(ch, d.trend, S));
    }

    const risk = el("div", "card an-block");
    risk.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("pf_risk") + (d.at_risk.length ? " (" + d.at_risk.length + ")" : "")));
    if (!d.at_risk.length) risk.appendChild(el("p", "muted small", "✓ " + tx("pf_risk_none")));
    else risk.appendChild(table([T[lang].case || "Case", T[lang].c_title || "Title", T[lang].severity || "Severity", T[lang].assignee || "Assignee", "SLA"],
      d.at_risk.map((c) => { const a = el("button", "chip chip-esc", c.ref); a.type = "button"; a.addEventListener("click", () => window.YO && YO.openCase(c.id));
        return [a, c.title, el("span", "pill mini " + sevCls[c.severity], c.severity), c.assignee || (T[lang].unassigned || "Unassigned"), YOsla(c.sla)]; })));
    box.appendChild(risk);

    const rules = el("div", "card an-block");
    const rh = el("div", "card-head"); rh.append(el("h3", "", tx("pf_rules")), el("span", "muted small", tx("pf_rules_sub"))); rules.appendChild(rh);
    rules.appendChild(table([T[lang].rule || "Rule", tx("pf_cases"), tx("pf_fps"), tx("pf_fp"), tx("pf_close_t"), tx("pf_tip")],
      d.rules.map((r) => [r.label, r.cases, r.false_positive + " / " + r.closed, bar(r.fp_pct, r.fp_pct >= 60 ? "bad" : r.fp_pct >= 30 ? "mid" : "good"),
        dur(r.median_close), r.tip ? el("span", "pf-tip", r.tip) : el("span", "muted", "—")])));
    box.appendChild(rules);

    const ppl = el("div", "card an-block");
    ppl.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("pf_people")));
    ppl.appendChild(table([T[lang].user || "Analyst", tx("pf_open"), tx("pf_closed"), tx("pf_handle"), tx("pf_breach")],
      d.workload.map((w) => [w.analyst, w.open, w.closed, dur(w.median_handle), w.breaches ? el("span", "pill mini crit", w.breaches) : "0"])));
    box.appendChild(ppl);

    if (document.body.classList.contains("is-admin")) box.appendChild(slaCard(d.sla));
  }

  function slaCard(sla) {
    const card = el("div", "card an-block");
    const h = el("div", "card-head"); h.appendChild(el("h3", "", tx("pf_sla"))); card.appendChild(h);
    card.appendChild(el("p", "muted small", tx("pf_sla_sub")));
    const grid = el("div", "sla-grid");
    const inputs = {};
    ["critical", "high", "medium", "low"].forEach((s) => {
      const r = el("div", "sla-row");
      r.appendChild(el("span", "pill mini " + sevCls[s], T[lang]["sev_" + s] || s));
      const field = (label, val, unit) => {
        const f = el("label", "field"); f.appendChild(el("span", "", label));
        const w = el("span", "unit-in"); const i = el("input"); i.type = "number"; i.min = 1; i.value = val;
        w.append(i, el("span", "muted small", unit)); f.appendChild(w); r.appendChild(f); return i;
      };
      inputs[s] = { ack: field(tx("pf_ack_t"), sla[s].ack, tx("min")), resolve: field(tx("pf_res_t"), +(sla[s].resolve / 60).toFixed(2), tx("hours")) };
      grid.appendChild(r);
    });
    card.appendChild(grid);
    const row = el("div", "ctl"); const msg = el("span", "small");
    const save = el("button", "primary btn-sm", T[lang].au_save || "Save"); save.type = "button";
    save.addEventListener("click", async () => {
      const body = {};
      Object.entries(inputs).forEach(([s, i]) => { body[s] = { ack: Math.round(+i.ack.value), resolve: Math.round(+i.resolve.value * 60) }; });
      save.disabled = true;
      try {
        const r = await api("/soc/sla", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
        const d = await r.json();
        msg.className = r.ok ? "small ok-txt" : "small err"; msg.textContent = r.ok ? "✓ " + (T[lang].au_saved || "Saved") : (d.detail || "Failed");
        if (r.ok) load();
      } catch (e) { /* expired */ }
      save.disabled = false;
    });
    row.append(save, msg); card.appendChild(row);
    return card;
  }

  function fillClients() {
    const sel = $("pf-client"), keep = sel.value;
    sel.replaceChildren();
    const all = el("option", "", T[lang].all_clients || "All clients"); all.value = ""; sel.appendChild(all);
    [...$("client").options].forEach((o) => { const x = el("option", "", o.textContent); x.value = o.value; sel.appendChild(x); });
    sel.value = [...sel.options].some((o) => o.value === keep) ? keep : "";
  }

  window.addEventListener("yo:page", (ev) => {
    if (ev.detail !== "perf") return;
    if (document.body.classList.contains("is-client")) { location.hash = "#overview"; return; }
    if (!$("pf-client").options.length) fillClients();
    load();
  });
  $("pf-days").addEventListener("change", load);
  $("pf-client").addEventListener("change", load);
  $("pf-refresh").addEventListener("click", load);
  $("lang").addEventListener("click", () => { if (location.hash === "#perf" && token) load(); });
  applyLang();
})();

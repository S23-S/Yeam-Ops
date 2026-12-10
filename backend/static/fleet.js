// All clients: one card per client (worst first) and totals across clients. Staff only.
(() => {
  "use strict";
  Object.assign(T.en, {
    nav_fleet: "All clients",
    fl_sub: "Every client you look after, the ones that need you first. Click a client to open its overview.",
    fl_need: "Need action", fl_alerts: "Critical + high alerts", fl_cases: "Open cases", fl_breach: "SLA breached",
    fl_mach: "Machines online", fl_hourly: "Alerts across all clients", fl_rules: "Top alert rules",
    fl_noisy: "Machines with the most alerts", fl_rule: "Rule", fl_count: "Alerts", fl_machine: "Machine",
    fl_client: "Client", fl_hc: "Critical + high", fl_lvl: "Level",
    fl_c: "Critical", fl_h: "High", fl_m: "Medium", fl_l: "Low",
    fl_st_action: "Needs action", fl_st_watch: "Watch", fl_st_ok: "Healthy",
    fl_open: "Open overview", fl_go_cases: "Cases", fl_new: "awaiting decision", fl_risk: "at risk",
    fl_offline: "Offline", fl_nomach: "No machines yet", fl_none: "No clients to show.", fl_quiet: "No alerts in this period.",
    fl_err: "Some data could not be loaded: ", fl_h24: "Last 24 hours", fl_h168: "Last 7 days",
  });
  Object.assign(T.km, {
    nav_fleet: "អតិថិជនទាំងអស់",
    fl_sub: "អតិថិជនទាំងអស់ដែលអ្នកមើលថែ អ្នកដែលត្រូវការអ្នកមុនគេនៅខាងលើ។ ចុចលើអតិថិជនដើម្បីបើកទិដ្ឋភាពទូទៅ។",
    fl_need: "ត្រូវការសកម្មភាព", fl_alerts: "ការជូនដំណឹងធ្ងន់ធ្ងរ + ខ្ពស់", fl_cases: "ករណីបើក", fl_breach: "លើស SLA",
    fl_mach: "ម៉ាស៊ីនកំពុងដំណើរការ", fl_hourly: "ការជូនដំណឹងពីអតិថិជនទាំងអស់", fl_rules: "ច្បាប់ជូនដំណឹងច្រើនបំផុត",
    fl_noisy: "ម៉ាស៊ីនដែលមានការជូនដំណឹងច្រើនបំផុត", fl_rule: "ច្បាប់", fl_count: "ការជូនដំណឹង", fl_machine: "ម៉ាស៊ីន",
    fl_client: "អតិថិជន", fl_hc: "ធ្ងន់ធ្ងរ + ខ្ពស់", fl_lvl: "កម្រិត",
    fl_c: "ធ្ងន់ធ្ងរ", fl_h: "ខ្ពស់", fl_m: "មធ្យម", fl_l: "ទាប",
    fl_st_action: "ត្រូវការសកម្មភាព", fl_st_watch: "តាមដាន", fl_st_ok: "ល្អ",
    fl_open: "បើកទិដ្ឋភាពទូទៅ", fl_go_cases: "ករណី", fl_new: "រង់ចាំការសម្រេច", fl_risk: "មានហានិភ័យ",
    fl_offline: "ក្រៅបណ្ដាញ", fl_nomach: "មិនទាន់មានម៉ាស៊ីន", fl_none: "គ្មានអតិថិជនត្រូវបង្ហាញ។", fl_quiet: "គ្មានការជូនដំណឹងក្នុងរយៈពេលនេះ។",
    fl_err: "ទិន្នន័យខ្លះមិនអាចផ្ទុកបាន៖ ", fl_h24: "២៤ ម៉ោងចុងក្រោយ", fl_h168: "៧ ថ្ងៃចុងក្រោយ",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;
  const SEV = [["critical", "crit", "fl_c"], ["high", "high", "fl_h"], ["medium", "med", "fl_m"], ["low", "low", "fl_l"]];
  let busy = false;

  function goClient(name, page) {
    const sel = $("client");
    if (![...sel.options].some((o) => o.value === name)) return;
    if (sel.value !== name) {
      sel.value = name;
      sel.dispatchEvent(new Event("change"));
    }
    location.hash = "#" + page;
  }

  function kpi(label, value, cls, sub) {
    const t = el("div", "card kpi " + cls);
    t.appendChild(el("div", "kpi-top", label));
    t.appendChild(el("b", "", String(value)));
    if (sub) t.appendChild(el("span", "muted small fl-kpi-sub", sub));
    return t;
  }

  function bars(box, list, hours) {
    box.replaceChildren();
    if (!list.length) return;
    const g = svg("svg", { viewBox: "0 0 240 90", preserveAspectRatio: "none" }, box);
    const max = Math.max(1, ...list.map((x) => x.n));
    const w = 240 / list.length;
    list.forEach((x, i) => {
      const h = Math.max(x.n ? 3 : 1.5, (x.n / max) * 80);
      const cls = !x.n ? "bar bar-zero" : i === list.length - 1 ? "bar bar-now" : "bar";
      const bar = svg("rect", { x: i * w + 1, y: 88 - h, width: Math.max(1, w - 2), height: h, rx: 1.5, class: cls }, g);
      const d = new Date(x.t);
      svg("title", {}, bar).textContent = (hours > 48 ? d.toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })
        : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })) + " · " + x.n;
    });
  }

  function card(c) {
    const box = el("div", "card fl-card fl-" + c.status);
    box.tabIndex = 0;
    box.setAttribute("role", "button");
    box.setAttribute("aria-label", (c.display || c.name) + ": " + tx("fl_open"));

    const head = el("div", "fl-head");
    const nm = el("div", "fl-name");
    nm.appendChild(el("b", "", c.display || c.name));
    nm.appendChild(el("span", "muted small", c.name));
    head.appendChild(nm);
    head.appendChild(el("span", "fl-badge fl-b-" + c.status, tx("fl_st_" + c.status)));
    box.appendChild(head);

    const sev = el("div", "fl-sev");
    SEV.forEach(([k, cls, lbl]) => {
      const s = el("span", "fl-sv " + (c.alerts[k] ? "fl-s-" + cls : "fl-zero"));
      s.appendChild(el("b", "", String(c.alerts[k])));
      s.appendChild(el("small", "", tx(lbl)));
      sev.appendChild(s);
    });
    box.appendChild(sev);

    const facts = el("ul", "fl-facts");
    const fact = (txt, cls) => facts.appendChild(el("li", cls || "", txt));
    let cs = tx("fl_cases") + ": " + c.open_cases;
    if (c.new_cases) cs += " · " + c.new_cases + " " + tx("fl_new");
    fact(cs, c.open_cases ? "" : "muted");
    if (c.sla_breached || c.sla_at_risk) {
      fact(tx("fl_breach") + ": " + c.sla_breached + (c.sla_at_risk ? " · " + c.sla_at_risk + " " + tx("fl_risk") : ""), c.sla_breached ? "danger" : "");
    }
    if (c.machines.total) {
      fact(tx("fl_mach") + ": " + c.machines.online + "/" + c.machines.total, c.machines.offline ? "warn-txt" : "muted");
      c.offline.forEach((m) => fact("● " + m.name + " · " + (T[lang]["st_" + m.status] || m.status)
        + (m.last_seen ? " · " + fixTime(m.last_seen) : ""), "muted small"));
    } else {
      fact(tx("fl_nomach"), "muted");
    }
    box.appendChild(facts);

    const acts = el("div", "fl-acts");
    const b1 = el("button", "btn-sec", tx("fl_open"));
    b1.type = "button";
    b1.addEventListener("click", (ev) => { ev.stopPropagation(); goClient(c.name, "overview"); });
    const b2 = el("button", "ghost", tx("fl_go_cases") + (c.open_cases ? " (" + c.open_cases + ")" : ""));
    b2.type = "button";
    b2.addEventListener("click", (ev) => { ev.stopPropagation(); goClient(c.name, "cases"); });
    acts.append(b1, b2);
    box.appendChild(acts);

    box.addEventListener("click", () => goClient(c.name, "overview"));
    box.addEventListener("keydown", (ev) => { if (ev.key === "Enter") goClient(c.name, "overview"); });
    return box;
  }

  function table(heads, rows) {
    const wrap = el("div", "scroll flat");
    const t = el("table");
    const hr = el("tr");
    heads.forEach((h) => hr.appendChild(el("th", "", h)));
    t.appendChild(el("thead")).appendChild(hr);
    const tb = el("tbody");
    rows.forEach((r) => {
      const tr = el("tr");
      r.forEach((cell) => { if (cell instanceof Node) { const td = el("td"); td.appendChild(cell); tr.appendChild(td); } else tr.appendChild(el("td", "", String(cell))); });
      tb.appendChild(tr);
    });
    t.appendChild(tb);
    wrap.appendChild(t);
    return wrap;
  }

  function renderAll(d) {
    const body = $("fl-body");
    body.replaceChildren();
    if (d.errors && d.errors.length) body.appendChild(el("p", "note-warn small", tx("fl_err") + d.errors.join(", ")));
    const t = d.totals;
    const k = el("div", "kpis kpis-5");
    k.append(
      kpi(tx("fl_need"), t.needs_action + "/" + t.clients, t.needs_action ? "k-crit" : "k-ok"),
      kpi(tx("fl_alerts"), t.alerts.critical + t.alerts.high, t.alerts.critical ? "k-crit" : t.alerts.high ? "k-high" : "k-ok",
        t.alerts.critical + " " + tx("fl_c").toLowerCase() + " · " + t.alerts.high + " " + tx("fl_h").toLowerCase()),
      kpi(tx("fl_cases"), t.open_cases, t.open_cases ? "k-med" : "k-ok", t.new_cases ? t.new_cases + " " + tx("fl_new") : ""),
      kpi(tx("fl_breach"), t.sla_breached, t.sla_breached ? "k-crit" : "k-ok", t.sla_at_risk ? t.sla_at_risk + " " + tx("fl_risk") : ""),
      kpi(tx("fl_mach"), t.online + "/" + t.machines, t.online < t.machines ? "k-high" : "k-ok"),
    );
    body.appendChild(k);

    if (!d.clients.length) { body.appendChild(el("p", "empty", tx("fl_none"))); return; }
    const grid = el("div", "fl-grid");
    d.clients.forEach((c) => grid.appendChild(card(c)));
    body.appendChild(grid);

    const row = el("div", "fl-row");
    const tl = el("div", "card");
    tl.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("fl_hourly")));
    const bx = el("div", "fl-bars");
    tl.appendChild(bx);
    const ax = el("div", "axis");
    ax.append(el("span", "", d.hours > 48 ? "7d" : d.hours + "h"), el("span", "", tx("now")));
    tl.appendChild(ax);
    bars(bx, d.timeline, d.hours);
    row.appendChild(tl);

    const rc = el("div", "card");
    rc.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("fl_rules")));
    if (d.top_rules.length) {
      rc.appendChild(table([tx("fl_lvl"), tx("fl_rule"), tx("fl_count")], d.top_rules.map((r) => [
        el("span", "pill mini " + levelClass(r.level), String(r.level)), r.description || r.id, r.count])));
    } else rc.appendChild(el("p", "muted small", tx("fl_quiet")));
    row.appendChild(rc);
    body.appendChild(row);

    if (d.noisy_machines.length) {
      const nc = el("div", "card fl-noisy");
      nc.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("fl_noisy")));
      nc.appendChild(table([tx("fl_machine"), tx("fl_client"), tx("fl_hc"), tx("fl_count")],
        d.noisy_machines.map((m) => [m.name, m.clients.join(", "), m.high, m.alerts])));
      body.appendChild(nc);
    }
  }

  async function load() {
    if (busy) return;
    busy = true;
    try {
      const r = await api("/fleet?hours=" + $("fl-hours").value);
      if (r.ok) {
        renderAll(await r.json());
        $("fl-status").textContent = tx("updated") + ": " + new Date().toLocaleTimeString();
      } else {
        $("fl-body").replaceChildren(el("p", "err", r.status === 404 || r.status === 405
          ? "The server has not loaded this page yet. Restart the dashboard service (yeam-api), then reload."
          : "Could not load the overview (" + r.status + ")."));
      }
    } catch (e) { /* session expired: logout() already ran */ }
    busy = false;
  }

  const mark = () => document.body.classList.toggle("on-fleet", location.hash === "#fleet");
  window.addEventListener("hashchange", mark);
  mark();
  window.addEventListener("yo:page", (ev) => { if (ev.detail === "fleet") load(); });
  $("fl-hours").addEventListener("change", load);
  $("fl-refresh").addEventListener("click", load);
  setInterval(() => { if (location.hash === "#fleet" && !document.hidden && !$("app-view").classList.contains("hide")) load(); }, 60000);
  applyLang();
})();

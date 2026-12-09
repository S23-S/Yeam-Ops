// Entity investigation: click any IP, user or machine (elements with data-ent-kind / data-ent-value)
// to see everything about it in the drawer: activity, related entities, cases, reputation, intel, blocks.
(() => {
  "use strict";
  Object.assign(T.en, {
    en_ip: "IP address", en_user: "User account", en_host: "Machine", en_investigate: "Investigate",
    en_alerts: "Alerts", en_maxlvl: "Highest level", en_first: "First seen", en_last: "Last seen", en_open: "Open cases",
    en_activity: "Activity", en_rel_hosts: "Machines involved", en_rel_users: "Accounts involved", en_rel_ips: "Source IPs",
    en_rules: "What it triggered", en_cases: "Cases", en_recent: "Recent alerts", en_none: "Nothing in this period.",
    en_intel: "On a threat-intel feed", en_blocks: "Blocks", en_own: "This is one of your machines",
    en_logins: "Logins", en_failed: "failed", en_ok: "successful", en_case_ip: "Open case for this IP",
    en_risk_low: "Low risk", en_risk_medium: "Some activity", en_risk_high: "Needs attention", en_risk_critical: "High risk",
    en_os: "System", en_status: "Status", en_agent: "Agent version", en_maint: "Maintenance until", en_days: "days",
    en_active: "active", en_expired: "expired", en_hunt: "Search in Hunt",
    investigate_ent: "Investigate:", proc: "Process", cmdline: "Command line", parent: "Parent process", dst: "Destination",
    dns: "DNS query", hashes: "Hashes", pb_title: "Playbook", pb_unfinished_t: "Playbook not finished",
    pb_unfinished: "playbook step(s) are not ticked. Resolve the case anyway?",
  });
  Object.assign(T.km, {
    en_ip: "អាសយដ្ឋាន IP", en_user: "គណនីអ្នកប្រើ", en_host: "ម៉ាស៊ីន", en_investigate: "ស៊ើបអង្កេត",
    en_alerts: "ការជូនដំណឹង", en_maxlvl: "កម្រិតខ្ពស់បំផុត", en_first: "ឃើញដំបូង", en_last: "ឃើញចុងក្រោយ", en_open: "ករណីបើក",
    en_activity: "សកម្មភាព", en_rel_hosts: "ម៉ាស៊ីនពាក់ព័ន្ធ", en_rel_users: "គណនីពាក់ព័ន្ធ", en_rel_ips: "IP ប្រភព",
    en_rules: "អ្វីដែលបានកើតឡើង", en_cases: "ករណី", en_recent: "ការជូនដំណឹងថ្មីៗ", en_none: "គ្មានក្នុងរយៈពេលនេះ។",
    en_intel: "មាននៅលើបញ្ជីគំរាមកំហែង", en_blocks: "ការបិទ", en_own: "នេះជាម៉ាស៊ីនរបស់អ្នក",
    en_logins: "ការចូល", en_failed: "បរាជ័យ", en_ok: "ជោគជ័យ", en_case_ip: "បើកករណីសម្រាប់ IP នេះ",
    en_risk_low: "ហានិភ័យទាប", en_risk_medium: "មានសកម្មភាព", en_risk_high: "ត្រូវយកចិត្តទុកដាក់", en_risk_critical: "ហានិភ័យខ្ពស់",
    en_os: "ប្រព័ន្ធ", en_status: "ស្ថានភាព", en_agent: "កំណែភ្នាក់ងារ", en_maint: "ថែទាំរហូតដល់", en_days: "ថ្ងៃ",
    en_active: "សកម្ម", en_expired: "ផុតកំណត់", en_hunt: "ស្វែងរកក្នុង Hunt",
    investigate_ent: "ស៊ើបអង្កេត៖", proc: "ដំណើរការ", cmdline: "បន្ទាត់ពាក្យបញ្ជា", parent: "ដំណើរការមេ", dst: "គោលដៅ",
    dns: "សំណួរ DNS", hashes: "Hash", pb_title: "សៀវភៅណែនាំ", pb_unfinished_t: "សៀវភៅណែនាំមិនទាន់ចប់",
    pb_unfinished: "ជំហានមិនទាន់គូស។ ដោះស្រាយករណីនេះទោះយ៉ាងណា?",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;
  const RISK = { low: "low", medium: "med", high: "high", critical: "crit" };
  const SEVC = { low: "low", medium: "med", high: "high", critical: "crit" };
  const ICON = { ip: "i-globe", user: "i-user", host: "i-monitor" };
  const short = (iso) => (iso ? new Date(iso).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—");

  // A clickable entity chip/link. Used by soc.js, hunt.js and here.
  window.YOent = (kind, value, text, cls, clientName) => {
    const b = el("button", "ent " + (cls || ""), text == null ? value : text);
    b.type = "button";
    b.dataset.entKind = kind;
    b.dataset.entValue = value;
    if (clientName) b.dataset.entClient = clientName;
    b.title = tx("en_investigate") + ": " + value;
    return b;
  };

  // Capture phase: an entity inside a clickable table row opens the entity, not the row.
  document.addEventListener("click", (ev) => {
    const e = ev.target.closest && ev.target.closest("[data-ent-kind]");
    if (!e || !token) return;
    ev.preventDefault();
    ev.stopPropagation();
    const inDrawer = !!e.closest("#drawer");
    const prev = inDrawer && window.YOdrawerBack ? window.YOdrawerBack() : null;
    open(e.dataset.entKind, e.dataset.entValue, e.dataset.entClient || null, prev);
  }, true);

  async function open(kind, value, clientName, back, days) {
    days = days || 7;
    const Y = window.YO;
    const cl = clientName || $("client").value || "";
    const q = new URLSearchParams({ kind, value, days: String(days) });
    if (cl) q.set("client", cl);
    const d = await Y.call("GET", "/soc/entity?" + q);
    if (!d || d.error) { Y.toast((d && d.error) || "Error", true); return; }
    const body = Y.openDrawerShell(value, tx("en_risk_" + d.risk), RISK[d.risk], true);
    const self = { label: value, fn: () => open(kind, value, clientName, back, days) };
    window.YOdrawerBack = () => self;
    if (back) body.appendChild(Y.btn("← " + back.label, "ghost btn-sm back-btn", null, back.fn));

    const head = el("div", "ent-head");
    const ic = el("span", "ent-ico"); ic.appendChild(Y.icon(ICON[kind])); head.appendChild(ic);
    head.appendChild(el("span", "muted", tx("en_" + kind) + (cl ? " · " + cl : "")));
    const sel = el("select", "ent-days");
    sel.setAttribute("aria-label", "Period");
    [1, 7, 30, 90].forEach((n) => { const o = el("option", "", n + " " + tx("en_days")); o.value = n; sel.appendChild(o); });
    sel.value = String(days);
    sel.addEventListener("change", () => open(kind, value, clientName, back, Number(sel.value)));
    head.appendChild(sel);
    body.appendChild(head);

    if (d.intel) {
      const w = el("div", "ent-intel");
      w.append(el("b", "", "☣ " + tx("en_intel")), el("div", "", d.intel.source + " · " + (d.intel.label || d.intel.kind)));
      body.appendChild(w);
    }
    if (d.own_machine) body.appendChild(el("div", "state-line", "🖥 " + tx("en_own") + ": " + d.own_machine));

    const k = el("div", "ent-kpis");
    const openCases = d.cases.filter((c) => c.status !== "resolved" && c.status !== "false_positive").length;
    [[tx("en_alerts"), (d.total || 0).toLocaleString()], [tx("en_maxlvl"), d.max_level == null ? "—" : String(d.max_level)],
     [tx("en_first"), short(d.first_seen)], [tx("en_last"), short(d.last_seen)],
     [tx("en_open"), String(openCases)]].forEach(([l, v]) => { const c = el("div", "ent-kpi"); c.append(el("span", "muted small", l), el("b", "", v)); k.appendChild(c); });
    body.appendChild(k);

    // kind-specific context
    if (kind === "ip") {
      if (d.reputation || d.scope === "public") body.appendChild(Y.repBlock(value, d.scope, d.reputation));
      if (d.logins) body.appendChild(Y.facts([[tx("en_logins"), d.logins.failed + " " + tx("en_failed") + " · " + d.logins.success + " " + tx("en_ok")]]));
      if (d.blocks && d.blocks.length) {
        Y.section(body, tx("en_blocks"));
        const ul = el("ul", "mini-list");
        d.blocks.forEach((b) => ul.appendChild(el("li", "", "🛡 " + b.agent + " · " + b.by + " · " + new Date(b.ts * 1000).toLocaleString() +
          " · " + (b.active ? tx("en_active") : tx("en_expired")) + (b.case ? " · " + b.case : ""))));
        body.appendChild(ul);
      }
      if (cl && d.total) {
        const b = Y.btn(tx("en_case_ip"), "btn-sec btn-sm", "i-folder", async () => {
          b.disabled = true;
          const r = await Y.call("POST", "/clients/" + encodeURIComponent(cl) + "/ip-case", { ip: value });
          b.disabled = false;
          if (!r || r.error) { Y.toast((r && r.error) || "Error", true); return; }
          Y.openCase(r.id);
        });
        body.appendChild(b);
      }
    } else if (kind === "host" && d.machine) {
      const m = d.machine;
      body.appendChild(Y.facts([[tx("en_os"), m.os], ["IP", m.ip ? YOent("ip", m.ip, m.ip, "", clientName) : null],
        [tx("en_status"), m.status], [tx("en_agent"), m.version], [tx("en_last"), m.last_seen ? fixTime(m.last_seen) : null],
        [tx("en_maint"), m.maintenance && m.maintenance.until ? new Date(m.maintenance.until * 1000).toLocaleString() : null]]));
    } else if (kind === "user" && d.logins) {
      body.appendChild(Y.facts([[tx("en_logins"), d.logins.failed + " " + tx("en_failed") + " · " + d.logins.success + " " + tx("en_ok")]]));
    }

    // activity chart
    if (d.trend && d.trend.length && window.YOcharts) {
      Y.section(body, tx("en_activity"));
      const ch = el("div", "chart ent-chart");
      body.appendChild(ch);
      requestAnimationFrame(() => YOcharts.dailyChart(ch, d.trend.map((r) => ({ t: r.t, n: r.n })), [["n", "ml", tx("en_alerts")]]));
    }

    // related entities
    const rel = (label, items, k2) => {
      if (!items || !items.length) return;
      Y.section(body, label);
      const box = el("div", "ent-chips");
      items.forEach((x) => { const b = YOent(k2, x.key, x.key, "chip-ent", clientName); b.appendChild(el("span", "n", String(x.n))); box.appendChild(b); });
      body.appendChild(box);
    };
    rel(tx("en_rel_hosts"), d.agents, "host");
    rel(tx("en_rel_users"), d.users, "user");
    rel(tx("en_rel_ips"), d.ips, "ip");

    if (d.rules && d.rules.length) {
      Y.section(body, tx("en_rules"));
      const ul = el("ul", "ent-rules");
      const max = Math.max(...d.rules.map((r) => r.n));
      d.rules.forEach((r) => {
        const li = el("li");
        const bar = el("span", "ent-bar"); const i = el("i"); i.style.width = Math.max(4, (r.n / max) * 100) + "%"; bar.appendChild(i);
        li.append(el("span", "", r.key), bar, el("b", "", String(r.n)));
        ul.appendChild(li);
      });
      body.appendChild(ul);
    }

    Y.section(body, tx("en_cases") + " (" + d.cases.length + ")");
    if (!d.cases.length) body.appendChild(el("p", "muted small", tx("en_none")));
    else {
      const ul = el("ul", "linked");
      d.cases.forEach((c) => {
        const li = el("li", "click"); li.tabIndex = 0;
        li.appendChild(el("span", "pill mini " + SEVC[c.severity], c.severity));
        const t = el("div"); t.append(el("div", "", c.ref + " · " + c.title), el("small", "muted", new Date(c.created * 1000).toLocaleString() + " · " + c.status));
        li.appendChild(t);
        const go = () => Y.openCase(c.id);
        li.addEventListener("click", go);
        li.addEventListener("keydown", (ev) => { if (ev.key === "Enter") go(); });
        ul.appendChild(li);
      });
      body.appendChild(ul);
    }

    Y.section(body, tx("en_recent") + (d.alerts.length ? " (" + d.alerts.length + (d.total > d.alerts.length ? " / " + d.total : "") + ")" : ""));
    if (!d.alerts.length) body.appendChild(el("p", "muted small", tx("en_none")));
    else {
      const ul = el("ul", "linked");
      d.alerts.forEach((a) => {
        const li = el("li", "click"); li.tabIndex = 0;
        li.appendChild(el("span", "pill mini " + levelClass(a.level), a.level));
        const t = el("div");
        t.append(el("div", "", a.description || a.id),
          el("small", "muted", [a.time ? fixTime(a.time) : "", a.agent, a.src_ip, a.process && a.process.split("\\").pop()].filter(Boolean).join(" · ")));
        li.appendChild(t);
        const go = () => Y.openAlert(a, null, self);
        li.addEventListener("click", go);
        li.addEventListener("keydown", (ev) => { if (ev.key === "Enter") go(); });
        ul.appendChild(li);
      });
      body.appendChild(ul);
    }
  }
  window.YOentity = open;
})();

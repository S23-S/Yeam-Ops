// Tier 2 pages: Threat analytics, Vulnerabilities, File integrity monitoring.
(() => {
  "use strict";
  Object.assign(T.en, {
    nav_analytics: "Analytics", nav_vulns: "Vulnerabilities", nav_fim: "File integrity",
    an_sub: "Who is attacking, what they target, and which techniques they use.",
    d1: "Last 24 hours", d7: "Last 7 days", d30: "Last 30 days", d90: "Last 90 days",
    an_total: "Alerts", an_high: "High & critical", an_fail: "Failed logins", an_succ: "Successful logins", an_srcs: "Source IPs",
    an_daily: "Alerts per day", an_auth: "Logins per day", s_hc: "High & critical", s_ml: "Medium & low",
    s_failed: "Failed", s_success: "Successful",
    an_ips: "Top source IPs", an_ips_sub: "Ranked by failed logins, then alerts", an_rep: "Reputation", an_failed: "Failed logins",
    an_last: "Last seen", an_none: "No source IPs in this period.", own_machine: "Own machine", internal: "Internal",
    public_ip: "Public", investigate_ip: "Investigate", an_mitre: "MITRE ATT&CK coverage",
    an_mitre_sub: "Techniques seen in your alerts, by tactic. Darker = more alerts.", an_accounts: "Targeted accounts",
    an_rules: "Top rules", an_agents: "Noisiest machines", none_yet: "Nothing in this period.",
    vu_sub: "Known security flaws (CVEs) in installed software, from the Wazuh vulnerability detector.",
    vu_first: "Patch these first", vu_first_sub: "Ranked by critical, then high CVEs", vu_machines: "By machine",
    vu_untriaged: "Not scored", all_sev: "All severities", vu_pkg: "Package", vu_ver: "Version", vu_fix: "Fix",
    vu_pub: "Published", vu_none: "No vulnerabilities match.", vu_affected: "Machines affected", vu_view: "View CVEs",
    vu_case: "Remediation case", vu_showing: "Showing", vu_of: "of", vu_ref: "Advisory", vu_desc: "Description",
    vu_detected: "Detected", vu_os: "Operating system", clear_filter: "Clear",
    fi_sub: "Changes to monitored files: who changed what, and when.", fi_changes: "Recent file changes",
    fi_path: "File", fi_event: "Change", fi_what: "What changed", fi_user: "Owner", fi_none: "No file changes in this period.",
    fi_machines: "Monitored machines", fi_files: "Files monitored", fi_scan: "Last scan", fi_lookup: "Look up a file",
    fi_monitored: "Files monitored", fi_added: "Added", fi_modified: "Modified", fi_deleted: "Deleted",
    fi_policy_on: "Real-time monitoring of critical files is ON", fi_policy_off: "Real-time monitoring of critical files is OFF",
    fi_policy_desc: "Without it, files are only checked every 12 hours. Real-time covers /etc, SSH, sudoers, cron and root's SSH keys on Linux, and the hosts file and Startup folder on Windows. Agents restart once to load it.",
    fi_base_on: "Critical-file baseline is active on this client's machines",
    fi_base_pending: "Baseline is ON and being applied to this client (within 10 minutes)",
    fi_base_off: "Critical-file baseline is OFF for all clients",
    fi_base_desc: "One policy for every machine: these locations are watched in real time, and a change to them opens a “Critical file changed” case.",
    fi_manage: "Manage", fi_base_title: "Critical-file baseline", fi_on: "Active", fi_off: "Off", fi_applying: "Applying", fi_enable: "Enable real-time", fi_disable: "Turn off", fi_diff: "Content change", fi_before: "Before", fi_after: "After",
    fi_size: "Size", fi_perm: "Permissions", fi_mtime: "Modified", ev_added: "Added", ev_modified: "Modified", ev_deleted: "Deleted",
  });
  Object.assign(T.km, {
    nav_analytics: "វិភាគ", nav_vulns: "ភាពងាយរងគ្រោះ", nav_fim: "ភាពត្រឹមត្រូវឯកសារ",
    an_sub: "អ្នកណាកំពុងវាយប្រហារ គោលដៅអ្វី និងប្រើបច្ចេកទេសអ្វី។",
    d1: "២៤ ម៉ោងចុងក្រោយ", d7: "៧ ថ្ងៃចុងក្រោយ", d30: "៣០ ថ្ងៃចុងក្រោយ", d90: "៩០ ថ្ងៃចុងក្រោយ",
    an_total: "ការជូនដំណឹង", an_high: "ខ្ពស់ និងធ្ងន់ធ្ងរ", an_fail: "ការចូលបរាជ័យ", an_succ: "ការចូលជោគជ័យ", an_srcs: "IP ប្រភព",
    an_daily: "ការជូនដំណឹងក្នុងមួយថ្ងៃ", an_auth: "ការចូលក្នុងមួយថ្ងៃ", s_hc: "ខ្ពស់ និងធ្ងន់ធ្ងរ", s_ml: "មធ្យម និងទាប",
    s_failed: "បរាជ័យ", s_success: "ជោគជ័យ",
    an_ips: "IP ប្រភពកំពូល", an_ips_sub: "តម្រៀបតាមការចូលបរាជ័យ", an_rep: "កេរ្តិ៍ឈ្មោះ", an_failed: "ការចូលបរាជ័យ",
    an_last: "ឃើញចុងក្រោយ", an_none: "គ្មាន IP ប្រភពទេ។", own_machine: "ម៉ាស៊ីនខ្លួនឯង", internal: "ផ្ទៃក្នុង",
    public_ip: "សាធារណៈ", investigate_ip: "ស៊ើបអង្កេត", an_mitre: "MITRE ATT&CK",
    an_mitre_sub: "បច្ចេកទេសដែលឃើញក្នុងការជូនដំណឹង តាមយុទ្ធសាស្ត្រ។", an_accounts: "គណនីដែលជាគោលដៅ",
    an_rules: "ច្បាប់កំពូល", an_agents: "ម៉ាស៊ីនដែលមានការជូនដំណឹងច្រើន", none_yet: "គ្មានទិន្នន័យទេ។",
    vu_sub: "ចំណុចខ្សោយសុវត្ថិភាព (CVE) នៅក្នុងកម្មវិធីដែលបានដំឡើង។",
    vu_first: "ធ្វើបច្ចុប្បន្នភាពទាំងនេះមុន", vu_first_sub: "តម្រៀបតាម CVE ធ្ងន់ធ្ងរ", vu_machines: "តាមម៉ាស៊ីន",
    vu_untriaged: "មិនទាន់វាយតម្លៃ", all_sev: "គ្រប់កម្រិត", vu_pkg: "កញ្ចប់កម្មវិធី", vu_ver: "កំណែ", vu_fix: "ដំណោះស្រាយ",
    vu_pub: "ចេញផ្សាយ", vu_none: "គ្មានទេ។", vu_affected: "ម៉ាស៊ីនរងផលប៉ះពាល់", vu_view: "មើល CVE",
    vu_case: "ករណីជួសជុល", vu_showing: "បង្ហាញ", vu_of: "ក្នុងចំណោម", vu_ref: "ព័ត៌មានបន្ថែម", vu_desc: "ពិពណ៌នា",
    vu_detected: "រកឃើញ", vu_os: "ប្រព័ន្ធប្រតិបត្តិការ", clear_filter: "សម្អាត",
    fi_sub: "ការផ្លាស់ប្តូរឯកសារ៖ អ្នកណាផ្លាស់ប្តូរអ្វី និងពេលណា។", fi_changes: "ការផ្លាស់ប្តូរឯកសារថ្មីៗ",
    fi_path: "ឯកសារ", fi_event: "ការផ្លាស់ប្តូរ", fi_what: "អ្វីដែលបានផ្លាស់ប្តូរ", fi_user: "ម្ចាស់", fi_none: "គ្មានការផ្លាស់ប្តូរទេ។",
    fi_machines: "ម៉ាស៊ីនដែលបានតាមដាន", fi_files: "ឯកសារដែលតាមដាន", fi_scan: "ស្កេនចុងក្រោយ", fi_lookup: "ស្វែងរកឯកសារ",
    fi_monitored: "ឯកសារដែលតាមដាន", fi_added: "បានបន្ថែម", fi_modified: "បានកែប្រែ", fi_deleted: "បានលុប",
    fi_policy_on: "ការតាមដានភ្លាមៗ បើក", fi_policy_off: "ការតាមដានភ្លាមៗ បិទ",
    fi_policy_desc: "បើគ្មានវា ឯកសារត្រូវបានពិនិត្យរៀងរាល់ ១២ ម៉ោង។",
    fi_base_on: "គោលការណ៍តាមដានឯកសារសំខាន់កំពុងដំណើរការ", fi_base_pending: "កំពុងអនុវត្តលើអតិថិជននេះ (ក្នុង ១០ នាទី)",
    fi_base_off: "គោលការណ៍តាមដានឯកសារសំខាន់ បិទ", fi_base_desc: "គោលការណ៍តែមួយសម្រាប់ម៉ាស៊ីនទាំងអស់។",
    fi_manage: "គ្រប់គ្រង", fi_base_title: "គោលការណ៍ឯកសារសំខាន់", fi_on: "ដំណើរការ", fi_off: "បិទ", fi_applying: "កំពុងអនុវត្ត", fi_enable: "បើកការតាមដានភ្លាមៗ", fi_disable: "បិទ", fi_diff: "ការផ្លាស់ប្តូរខ្លឹមសារ", fi_before: "មុន", fi_after: "ក្រោយ",
    fi_size: "ទំហំ", fi_perm: "សិទ្ធិ", fi_mtime: "កែប្រែ", ev_added: "បានបន្ថែម", ev_modified: "បានកែប្រែ", ev_deleted: "បានលុប",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;
  const client = () => $("client").value;
  const staff = () => !document.body.classList.contains("is-client");
  const NS = "http://www.w3.org/2000/svg";
  const fmt = (n) => (n == null ? "—" : Number(n).toLocaleString());

  async function get(path) {
    try {
      const r = await api(path);
      const d = await r.json().catch(() => null);
      return r.ok ? d : { error: (d && d.detail) || "Request failed" };
    } catch (e) { return { error: "" }; }
  }
  async function post(path, body) {
    try {
      const r = await api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const d = await r.json().catch(() => null);
      return r.ok ? d : { error: (d && d.detail) || "Request failed" };
    } catch (e) { return { error: "" }; }
  }
  function s(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function ago(iso) {
    if (!iso) return "—";
    const ts = typeof iso === "number" ? iso : Date.parse(String(iso).replace(/([+-]\d{2})(\d{2})$/, "$1:$2"));
    const d = Math.max(0, (Date.now() - ts) / 1000);
    const v = d < 60 ? "<1m" : d < 3600 ? Math.round(d / 60) + "m" : d < 86400 ? Math.round(d / 3600) + "h" : Math.round(d / 86400) + "d";
    return v + " " + (T[lang].t_ago || "ago");
  }
  function kpis(box, items) {
    box.replaceChildren();
    items.forEach(([label, value, cls, icon]) => {
      const c = el("div", "card kpi " + (cls || "k-acc"));
      const top = el("div", "kpi-top");
      const ic = el("span", "kpi-ico");
      const sv = s("svg", { class: "ic" }); s("use", { href: "#" + icon }, sv); ic.appendChild(sv);
      top.append(ic, el("span", "", label));
      c.append(top, el("b", "", fmt(value)));
      box.appendChild(c);
    });
  }

  // ---------- shared hover tooltip ----------
  const tip = el("div", "tip hide");
  tip.setAttribute("role", "tooltip");
  document.body.appendChild(tip);
  function bindTip(node, html) {
    const show = (ev) => {
      tip.replaceChildren(...html());
      tip.classList.remove("hide");
      const x = Math.min(window.innerWidth - tip.offsetWidth - 8, ev.clientX + 14);
      const y = ev.clientY - tip.offsetHeight - 12 < 8 ? ev.clientY + 16 : ev.clientY - tip.offsetHeight - 12;
      tip.style.left = Math.max(8, x) + "px";
      tip.style.top = y + "px";
    };
    node.addEventListener("pointermove", show);
    node.addEventListener("pointerenter", show);
    node.addEventListener("pointerleave", () => tip.classList.add("hide"));
  }
  const tipRow = (label, value, cls) => {
    const r = el("div", "tip-row");
    if (cls) r.appendChild(el("i", "sw " + cls));
    r.append(el("span", "", label), el("b", "", fmt(value)));
    return r;
  };

  // ---------- stacked daily bars (2 series, validated palette) ----------
  function legend(box, series) {
    box.replaceChildren();
    series.forEach(([cls, label]) => { const i = el("span", "lg"); i.append(el("i", "sw " + cls), el("span", "", label)); box.appendChild(i); });
  }
  const drawn = new Map();   // box -> args, redrawn on resize
  let rsz = null;
  window.addEventListener("resize", () => { clearTimeout(rsz); rsz = setTimeout(() => drawn.forEach((a, b) => dailyChart(b, ...a)), 150); });
  function dailyChart(box, rows, series) {
    drawn.set(box, [rows, series]);
    box.replaceChildren();
    const W = Math.max(300, Math.round(box.clientWidth || 640)), H = 210, P = { l: 38, r: 8, t: 10, b: 26 };
    const max = Math.max(1, ...rows.map((r) => series.reduce((a, [k]) => a + r[k], 0)));
    const nice = (m) => { const p = Math.pow(10, Math.floor(Math.log10(m))); return Math.ceil(m / p) * p; };
    const top = nice(max);
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart-svg", role: "img" }, box);
    const iw = W - P.l - P.r, ih = H - P.t - P.b;
    [0, 0.5, 1].forEach((f) => {
      const y = P.t + ih - f * ih;
      s("line", { x1: P.l, x2: W - P.r, y1: y, y2: y, class: "grid" }, svg);
      s("text", { x: P.l - 6, y: y + 4, class: "axis-t", "text-anchor": "end" }, svg).textContent = fmt(Math.round(top * f));
    });
    const bw = iw / rows.length;
    const step = Math.ceil(rows.length / 8);
    rows.forEach((r, i) => {
      const x = P.l + i * bw;
      let y = P.t + ih;
      const g = s("g", { class: "bar-g" }, svg);
      series.forEach(([k, cls]) => {
        const v = r[k];
        if (!v) return;
        const h = Math.max(2, (v / top) * ih);
        y -= h;
        s("rect", { x: x + Math.max(1, bw * 0.15), y: y, width: Math.max(2, bw * 0.7), height: Math.max(1, h - 2), rx: 2, class: "fill-" + cls }, g);
      });
      s("rect", { x: x, y: P.t, width: bw, height: ih, class: "hit" }, g);
      if ((rows.length - 1 - i) % step === 0)
        s("text", { x: x + bw / 2, y: H - 6, class: "axis-t", "text-anchor": "middle" }, svg).textContent =
          new Date(r.t).toLocaleDateString([], { month: "short", day: "numeric" });
      bindTip(g, () => [el("b", "tip-h", new Date(r.t).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })),
        ...series.map(([k, cls, label]) => tipRow(label, r[k], cls))]);
    });
  }

  // ---------- horizontal bar list (single series) ----------
  function barList(box, items, valueKey, labelFn, extraFn) {
    box.replaceChildren();
    if (!items.length) { box.appendChild(el("p", "muted small", tx("none_yet"))); return; }
    const max = Math.max(1, ...items.map((x) => x[valueKey]));
    items.forEach((x) => {
      const row = el("div", "bl-row");
      const lab = el("div", "bl-label"); lab.appendChild(labelFn(x)); row.appendChild(lab);
      const bar = el("div", "bl-bar"); const fill = el("i"); fill.style.width = Math.max(2, (x[valueKey] / max) * 100) + "%"; bar.appendChild(fill);
      row.appendChild(bar);
      row.appendChild(el("b", "bl-val", fmt(x[valueKey])));
      if (extraFn) { const e = extraFn(x); if (e) row.appendChild(e); }
      box.appendChild(row);
    });
  }

  // =========================== ANALYTICS ===========================
  async function loadAnalytics() {
    if (!token || !client() || !staff()) return;
    const d = await get("/clients/" + encodeURIComponent(client()) + "/analytics?days=" + $("an-days").value);
    if (!d || d.error) { $("an-kpis").replaceChildren(el("p", "err", (d && d.error) || "")); return; }
    if (!d.daily) { kpis($("an-kpis"), []); return; }
    kpis($("an-kpis"), [
      [tx("an_total"), d.total, "k-acc", "i-bell"], [tx("an_high"), d.high, "k-crit", "i-flame"],
      [tx("an_fail"), d.failed_logins, "k-high", "i-lock"], [tx("an_succ"), d.success_logins, "k-ok", "i-check"],
      [tx("an_srcs"), d.top_ips.length, "k-low", "i-globe"],
    ]);
    const S1 = [["high", "hc", tx("s_hc")], ["other", "ml", tx("s_ml")]];
    legend($("an-daily-legend"), S1.map(([, c, l]) => [c, l]));
    dailyChart($("an-daily"), d.daily, S1);
    const S2 = [["failed", "hc", tx("s_failed")], ["success", "ml", tx("s_success")]];
    legend($("an-auth-legend"), S2.map(([, c, l]) => [c, l]));
    dailyChart($("an-auth"), d.auth_daily, S2);
    renderIps(d.top_ips);
    renderMitre(d.mitre || []);
    barList($("an-accounts"), d.accounts, "failed", (x) => el("code", "ip", x.user),
      (x) => el("span", "muted small bl-extra", x.success ? "✓ " + fmt(x.success) : ""));
    barList($("an-rules"), d.rules, "count", (x) => {
      const w = el("span"); w.append(el("span", "pill mini " + levelClass(x.level), x.level), document.createTextNode(" " + x.description));
      return w;
    });
    barList($("an-agents"), d.agents, "count", (x) => el("span", "", x.agent),
      (x) => x.high ? el("span", "pill mini crit bl-extra", x.high) : null);
  }

  function ipStatus(x) {
    if (x.blocked_until && x.blocked_until * 1000 > Date.now())
      return el("span", "chip resp-blocked", "🛡 " + (T[lang].blocked_until || "Blocked until") + " " +
        new Date(x.blocked_until * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
    if (x.protected && x.protected.startsWith("one of your own")) return el("span", "chip rep-int", tx("own_machine"));
    return el("span", "chip " + (x.scope === "public" ? "chip-new" : "rep-int"), x.scope === "public" ? tx("public_ip") : tx("internal"));
  }

  function renderIps(list) {
    const body = $("an-ips");
    body.replaceChildren();
    $("an-ips-empty").classList.toggle("hide", list.length > 0);
    list.forEach((x) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", "")).appendChild(el("code", "ip", x.ip));
      tr.appendChild(el("td", "", x.country ? countryName(x.country) : "—"));
      const rep = el("td");
      if (x.rep) rep.appendChild(el("span", "rep rep-" + x.rep.verdict, (T[lang]["rep_" + x.rep.verdict] || x.rep.verdict) + " · " + x.rep.score));
      else rep.appendChild(el("span", "muted", x.scope === "public" ? "…" : "—"));
      tr.appendChild(rep);
      tr.appendChild(el("td", "", fmt(x.alerts)));
      tr.appendChild(el("td", x.failed ? "strong" : "muted", fmt(x.failed)));
      tr.appendChild(el("td", "t", ago(x.last)));
      tr.appendChild(el("td")).appendChild(ipStatus(x));
      const act = el("td");
      const b = el("button", "btn-sec btn-sm", tx("investigate_ip"));
      b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true;
        const r = await post("/clients/" + encodeURIComponent(client()) + "/ip-case", { ip: x.ip });
        b.disabled = false;
        if (r && r.id && window.YO) YO.openCase(r.id);
      });
      act.appendChild(b);
      tr.appendChild(act);
      body.appendChild(tr);
    });
  }

  function renderMitre(cols) {
    const box = $("an-mitre");
    box.replaceChildren();
    const max = Math.max(1, ...cols.flatMap((c) => c.techniques.map((t) => t.count)));
    cols.forEach((c) => {
      const col = el("div", "heat-col" + (c.techniques.length ? "" : " nodata"));
      const head = el("div", "heat-head");
      head.append(el("b", "", c.name), el("small", "", c.techniques.length ? fmt(c.count) : "—"));
      col.appendChild(head);
      c.techniques.forEach((t) => {
        const cell = el("a", "heat-cell");
        const f = Math.sqrt(t.count / max);
        cell.style.setProperty("--f", (0.12 + f * 0.88).toFixed(3));
        if (f > 0.55) cell.classList.add("dark");
        cell.href = "https://attack.mitre.org/techniques/" + t.id.replace(".", "/") + "/";
        cell.target = "_blank"; cell.rel = "noopener noreferrer";
        cell.append(el("span", "hc-name", t.name), el("span", "hc-meta", t.id + " · " + fmt(t.count)));
        bindTip(cell, () => [el("b", "tip-h", t.id + " " + t.name), el("div", "", c.name), tipRow(tx("an_total"), t.count)]);
        col.appendChild(cell);
      });
      box.appendChild(col);
    });
  }

  // =========================== VULNERABILITIES ===========================
  let vuFilter = null;   // {package, agent}
  async function loadVulns() {
    if (!token || !client()) return;
    const c = encodeURIComponent(client());
    const sm = await get("/clients/" + c + "/vulns/summary");
    if (!sm || sm.error) { $("vu-kpis").replaceChildren(el("p", "err", (sm && sm.error) || "")); return; }
    const b = sm.by_severity;
    kpis($("vu-kpis"), [
      [T[lang].sev_critical || "Critical", b.Critical, "k-crit", "i-flame"], [T[lang].sev_high || "High", b.High, "k-high", "i-alert"],
      [T[lang].sev_medium || "Medium", b.Medium, "k-med", "i-eye-dot"], [T[lang].sev_low || "Low", b.Low, "k-low", "i-info"],
      [tx("vu_affected"), sm.machines.filter((m) => m.total).length, "k-acc", "i-monitor"],
    ]);
    const ol = $("vu-top");
    ol.replaceChildren();
    sm.top_packages.slice(0, 8).forEach((p) => {
      const li = el("li", "patch");
      const main = el("div", "patch-main");
      const t = el("div", "patch-title");
      t.append(el("b", "", p.package), el("span", "muted", " · " + p.agent));
      main.appendChild(t);
      const meta = el("div", "patch-meta");
      if (p.critical) meta.appendChild(el("span", "pill mini crit", p.critical + " " + (T[lang].sev_critical || "critical")));
      if (p.high) meta.appendChild(el("span", "pill mini high", p.high + " " + (T[lang].sev_high || "high")));
      meta.appendChild(el("span", "muted small", p.cves + " CVEs · CVSS " + (p.max_score ? p.max_score.toFixed(1) : "—") + " · " + (p.version || "")));
      main.appendChild(meta);
      if (p.fix) main.appendChild(el("div", "patch-fix", "→ " + p.fix));
      li.appendChild(main);
      const acts = el("div", "patch-acts");
      const v = el("button", "btn-sec btn-sm", tx("vu_view")); v.type = "button";
      v.addEventListener("click", () => { vuFilter = { package: p.package, agent: p.agent }; loadVulnList(); $("vu-rows").scrollIntoView({ behavior: "smooth", block: "start" }); });
      acts.appendChild(v);
      if (staff()) {
        const cb = el("button", "ghost btn-sm", tx("vu_case")); cb.type = "button";
        cb.addEventListener("click", () => remediationCase(p));
        acts.appendChild(cb);
      }
      li.appendChild(acts);
      ol.appendChild(li);
    });
    if (!sm.top_packages.length) ol.appendChild(el("p", "muted small", tx("vu_none")));
    barList($("vu-machines"), sm.machines, "total", (m) => el("span", "", m.agent),
      (m) => m.critical ? el("span", "pill mini crit bl-extra", m.critical) : null);
    const sel = $("vu-agent"), keep = sel.value;
    sel.replaceChildren(el("option", "", T[lang].all || "All"));
    sel.options[0].value = "";
    sm.machines.forEach((m) => { const o = el("option", "", m.agent); o.value = m.agent; sel.appendChild(o); });
    sel.value = keep;
    loadVulnList();
  }

  let vuTimer = null;
  async function loadVulnList() {
    const q = new URLSearchParams({ limit: "200" });
    if ($("vu-sev").value) q.set("severity", $("vu-sev").value);
    if ($("vu-agent").value) q.set("agent", $("vu-agent").value);
    if ($("vu-q").value.trim()) q.set("q", $("vu-q").value.trim());
    const chip = $("vu-filter");
    if (vuFilter) {
      q.set("package", vuFilter.package); q.set("agent", vuFilter.agent);
      chip.replaceChildren(el("span", "", vuFilter.package + " · " + vuFilter.agent + "  "));
      const x = el("button", "chip-x", "✕"); x.type = "button"; x.setAttribute("aria-label", tx("clear_filter"));
      x.addEventListener("click", () => { vuFilter = null; loadVulnList(); });
      chip.appendChild(x);
    }
    chip.classList.toggle("hide", !vuFilter);
    const d = await get("/clients/" + encodeURIComponent(client()) + "/vulns?" + q);
    const body = $("vu-rows");
    body.replaceChildren();
    const items = (d && d.items) || [];
    $("vu-empty").classList.toggle("hide", items.length > 0);
    $("vu-count").textContent = d && d.total ? tx("vu_showing") + " " + items.length + " " + tx("vu_of") + " " + fmt(d.total) : "";
    items.forEach((v) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      tr.appendChild(el("td", "nowrap mono", v.cve));
      const sv = el("td");
      const sc = { Critical: "crit", High: "high", Medium: "med", Low: "low" }[v.severity] || "low";
      sv.appendChild(el("span", "pill mini " + sc, T[lang]["sev_" + String(v.severity).toLowerCase()] || (v.severity === "-" ? tx("vu_untriaged") : v.severity)));
      tr.appendChild(sv);
      tr.appendChild(el("td", "mono", v.score != null ? Number(v.score).toFixed(1) : "—"));
      tr.appendChild(el("td", "desc", v.package));
      tr.appendChild(el("td", "mono small", v.version || ""));
      tr.appendChild(el("td", "nowrap", v.agent));
      tr.appendChild(el("td", "small", v.fix || "—"));
      tr.appendChild(el("td", "t", v.published ? new Date(v.published).toLocaleDateString() : ""));
      const open = () => openVuln(v);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") open(); });
      body.appendChild(tr);
    });
  }

  function openVuln(v) {
    $("d-title").textContent = v.cve + " · " + v.package;
    const sc = { Critical: "crit", High: "high", Medium: "med", Low: "low" }[v.severity] || "low";
    $("d-pill").className = "pill " + sc;
    $("d-pill").textContent = (v.severity === "-" ? tx("vu_untriaged") : v.severity) + (v.score != null ? " · " + Number(v.score).toFixed(1) : "");
    $("drawer").classList.remove("wide");
    const body = $("d-body");
    body.replaceChildren();
    const h = el("div", "hint");
    h.append(el("b", "", tx("vu_desc")), el("div", "", v.description || "—"));
    body.appendChild(h);
    const dl = el("dl", "facts");
    [[tx("vu_pkg"), v.package], [tx("vu_ver"), v.version], [tx("vu_fix"), v.fix || "—"], [T[lang].agent || "Agent", v.agent],
     [tx("vu_os"), v.os], [tx("vu_pub"), v.published ? new Date(v.published).toLocaleDateString() : null],
     [tx("vu_detected"), v.detected ? new Date(v.detected).toLocaleString() : null]].forEach(([k, val]) => {
      if (!val) return; dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", val));
    });
    body.appendChild(dl);
    const links = el("div", "action-bar");
    const a1 = el("a", "btn-sec link-btn", "NVD ↗"); a1.href = "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(v.cve);
    a1.target = "_blank"; a1.rel = "noopener noreferrer"; links.appendChild(a1);
    if (v.reference && /^https:\/\//.test(v.reference)) {
      const a2 = el("a", "btn-sec link-btn", tx("vu_ref") + " ↗"); a2.href = v.reference; a2.target = "_blank"; a2.rel = "noopener noreferrer"; links.appendChild(a2);
    }
    if (staff()) {
      const b = el("button", "primary", tx("vu_case")); b.type = "button";
      b.addEventListener("click", () => remediationCase({ package: v.package, agent: v.agent, version: v.version, fix: v.fix,
        critical: v.severity === "Critical" ? 1 : 0, high: v.severity === "High" ? 1 : 0, cves: 1, max_score: v.score, cve: v.cve }));
      links.appendChild(b);
    }
    body.appendChild(links);
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  async function remediationCase(p) {
    const sev = p.critical ? "critical" : p.high ? "high" : "medium";
    const note = `Patch ${p.package} on ${p.agent} (installed ${p.version || "?"}). ` +
      (p.cve ? p.cve + ". " : `${p.cves} CVEs (${p.critical || 0} critical, ${p.high || 0} high), max CVSS ${p.max_score || "?"}. `) +
      (p.fix ? p.fix + "." : "Apply the vendor update, then confirm the next vulnerability scan no longer lists it.");
    const r = await post("/cases", { client: client(), title: `Patch ${p.package} on ${p.agent}`.slice(0, 160), severity: sev, alert_ids: [], note });
    if (r && r.id && window.YO) YO.openCase(r.id);
  }

  // =========================== FILE INTEGRITY ===========================
  async function loadFim() {
    if (!token || !client()) return;
    const d = await get("/clients/" + encodeURIComponent(client()) + "/fim?days=" + $("fi-days").value);
    if (!d || d.error) { $("fi-kpis").replaceChildren(el("p", "err", (d && d.error) || "")); return; }
    const files = d.agents.reduce((a, x) => a + (x.files || 0), 0);
    kpis($("fi-kpis"), [
      [tx("fi_monitored"), files, "k-acc", "i-file"], [tx("fi_added"), d.counts.added || 0, "k-ok", "i-plus"],
      [tx("fi_modified"), d.counts.modified || 0, "k-med", "i-layers"], [tx("fi_deleted"), d.counts.deleted || 0, "k-crit", "i-x"],
    ]);
    // baseline status (managed globally in Admin > Automation)
    const pol = $("fi-policy");
    pol.replaceChildren();
    pol.classList.remove("hide");
    const on = d.baseline && d.realtime;
    pol.classList.toggle("on", !!on);
    const head = el("div", "pol-head");
    const title = el("div", "pol-title");
    title.append(el("h3", "", tx("fi_base_title")),
      el("span", "chip " + (on ? "resp-blocked" : d.baseline ? "resp-rec" : "rep-int"), on ? "✓ " + tx("fi_on") : d.baseline ? tx("fi_applying") : tx("fi_off")));
    head.appendChild(title);
    if (document.body.classList.contains("is-admin")) {
      const b = el("button", "btn-sec btn-sm nowrap", tx("fi_manage"));
      b.type = "button";
      b.addEventListener("click", () => {
        location.hash = "#admin";
        setTimeout(() => { const t = document.querySelector('.tabs2 [data-atab="automation"]'); if (t) t.click(); }, 300);
      });
      head.appendChild(b);
    }
    pol.appendChild(head);
    pol.appendChild(el("p", "muted small", on ? tx("fi_base_desc") : d.baseline ? tx("fi_base_pending") : tx("fi_base_off")));
    if (d.paths) {
      const groups = el("div", "pol-paths");
      [["Linux", d.paths.linux], ["Windows", d.paths.windows]].forEach(([os, list]) => {
        const g = el("div", "pol-os");
        g.appendChild(el("b", "small", os));
        const ul = el("ul");
        list.forEach((p) => ul.appendChild(el("li", "", p)));
        g.appendChild(ul);
        groups.appendChild(g);
      });
      pol.appendChild(groups);
    }

    const ab = $("fi-agents");
    ab.replaceChildren();
    d.agents.forEach((a) => {
      const tr = el("tr");
      const n = el("td"); n.append(el("span", "dot " + (a.status === "active" ? "up" : "down")), document.createTextNode(a.agent));
      tr.appendChild(n);
      tr.appendChild(el("td", "", fmt(a.files)));
      tr.appendChild(el("td", "t", a.last_scan ? ago(a.last_scan) : "—"));
      ab.appendChild(tr);
    });
    const fs = $("fi-agent"), keep = fs.value;
    fs.replaceChildren();
    d.agents.forEach((a) => { const o = el("option", "", a.agent); o.value = a.agent_id; fs.appendChild(o); });
    if (keep) fs.value = keep;

    const body = $("fi-rows");
    body.replaceChildren();
    $("fi-empty").classList.toggle("hide", d.changes.length > 0);
    d.changes.forEach((c) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      tr.appendChild(el("td", "t", fixTime(c.time)));
      tr.appendChild(el("td", "nowrap", c.agent));
      tr.appendChild(el("td", "mono path", c.path));
      tr.appendChild(el("td")).appendChild(el("span", "chip ev-" + c.event, tx("ev_" + c.event)));
      tr.appendChild(el("td", "small", (c.changed || []).join(", ") || "—"));
      tr.appendChild(el("td", "", c.user || "—"));
      const open = () => openChange(c);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") open(); });
      body.appendChild(tr);
    });
  }

  function openChange(c) {
    $("d-title").textContent = c.path;
    $("d-pill").className = "pill " + (c.event === "deleted" ? "crit" : c.event === "added" ? "low" : "med");
    $("d-pill").textContent = tx("ev_" + c.event);
    $("drawer").classList.remove("wide");
    const body = $("d-body");
    body.replaceChildren();
    const dl = el("dl", "facts");
    [[T[lang].time || "Time", fixTime(c.time)], [T[lang].agent || "Agent", c.agent], [tx("fi_what"), (c.changed || []).join(", ")],
     [tx("fi_user"), c.user], ["Process", c.process], [tx("fi_size"), c.size_before != null || c.size_after != null ? (c.size_before ?? "—") + " → " + (c.size_after ?? "—") : null],
     ["MD5 " + tx("fi_before"), c.md5_before], ["MD5 " + tx("fi_after"), c.md5_after], ["Mode", c.mode]].forEach(([k, v]) => {
      if (v == null || v === "") return; dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "mono-wrap", String(v)));
    });
    body.appendChild(dl);
    if (c.diff) { body.appendChild(el("b", "", tx("fi_diff"))); body.appendChild(el("pre", "msgbox diff", c.diff)); }
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  let fiTimer = null;
  async function lookupFiles() {
    const box = $("fi-files");
    const aid = $("fi-agent").value;
    if (!aid) return;
    const q = $("fi-q").value.trim();
    const d = await get("/clients/" + encodeURIComponent(client()) + "/fim/files?agent_id=" + encodeURIComponent(aid) + (q ? "&q=" + encodeURIComponent(q) : ""));
    box.replaceChildren();
    if (!d || d.error) { box.appendChild(el("p", "err", (d && d.error) || "")); return; }
    box.appendChild(el("p", "muted small", fmt(d.total) + " " + tx("fi_files").toLowerCase()));
    d.items.forEach((f) => {
      const row = el("div", "file-row");
      row.appendChild(el("code", "path", f.file));
      row.appendChild(el("span", "muted small", [f.uname, f.perm, f.size != null ? fmt(f.size) + " B" : null,
        f.mtime ? tx("fi_mtime") + " " + new Date(f.mtime).toLocaleDateString() : null].filter(Boolean).join(" · ")));
      if (f.sha256) row.appendChild(el("span", "hash", "sha256 " + f.sha256.slice(0, 16) + "…"));
      box.appendChild(row);
    });
  }

  window.YOcharts = { dailyChart, legend };   // reused by the security report

  // ---------- wiring ----------
  window.addEventListener("yo:page", (ev) => {
    if (ev.detail === "analytics") { if (!staff()) { location.hash = "#overview"; return; } loadAnalytics(); }
    if (ev.detail === "vulns") loadVulns();
    if (ev.detail === "fim") loadFim();
  });
  $("an-days").addEventListener("change", loadAnalytics);
  $("an-refresh").addEventListener("click", loadAnalytics);
  $("vu-refresh").addEventListener("click", loadVulns);
  $("vu-sev").addEventListener("change", loadVulnList);
  $("vu-agent").addEventListener("change", () => { vuFilter = null; loadVulnList(); });
  $("vu-q").addEventListener("input", () => { clearTimeout(vuTimer); vuTimer = setTimeout(loadVulnList, 350); });
  $("fi-days").addEventListener("change", loadFim);
  $("fi-refresh").addEventListener("click", loadFim);
  $("fi-agent").addEventListener("change", lookupFiles);
  $("fi-q").addEventListener("input", () => { clearTimeout(fiTimer); fiTimer = setTimeout(lookupFiles, 400); });
  const ph = () => { $("vu-q").placeholder = "CVE-2024-…, openssl, kernel"; };
  ph();
  $("lang").addEventListener("click", () => {
    const h = location.hash.slice(1);
    if (!token) return;
    if (h === "analytics") loadAnalytics(); else if (h === "vulns") loadVulns(); else if (h === "fim") loadFim();
  });
  applyLang();
})();

(() => {
  "use strict";
  Object.assign(T.en, {
    nav_overview: "Overview", nav_alerts: "Alerts", nav_machines: "Machines",
    pg_alerts: "Alerts", pg_machines: "Machines", search: "Search alerts...",
    status: "Status", os: "System", d_rule: "Rule", d_check: "Check", d_result: "Result",
    d_event: "Windows event", d_ip: "Source IP", d_logon: "Logon type",
    d_mean: "What this means", d_msg: "Details",
    hint_low: "Informational. No action needed unless it keeps repeating.",
    hint_med: "Worth a look when you have time. Check whether the activity was expected.",
    hint_high: "Review soon. Confirm with the machine's owner whether this was expected.",
    hint_crit: "Act now: treat this as a possible incident and escalate.",
  });
  Object.assign(T.km, {
    nav_overview: "ទិដ្ឋភាពទូទៅ", nav_alerts: "ការជូនដំណឹង", nav_machines: "ម៉ាស៊ីន",
    pg_alerts: "ការជូនដំណឹង", pg_machines: "ម៉ាស៊ីន", search: "ស្វែងរកការជូនដំណឹង...",
    status: "ស្ថានភាព", os: "ប្រព័ន្ធ", d_rule: "ច្បាប់", d_check: "ការត្រួតពិនិត្យ",
    d_result: "លទ្ធផល", d_event: "ព្រឹត្តិការណ៍ Windows", d_ip: "IP ប្រភព",
    d_logon: "ប្រភេទចូលប្រើ", d_mean: "អត្ថន័យ", d_msg: "ព័ត៌មានលម្អិត",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;

  const PAGES = ["fleet", "overview", "alerts", "cases", "analytics", "hunt", "vulns", "fim", "machines", "report", "perf", "admin"];
  let current = "overview";

  function route() {
    const h = location.hash.slice(1);
    current = PAGES.includes(h) ? h : "overview";
    PAGES.forEach((p) => $("page-" + p).classList.toggle("on", p === current));
    document.querySelectorAll(".side-nav a").forEach((a) => a.classList.toggle("on", a.dataset.page === current));
    load();
  }

  function load() {
    if (!token || !$("client").value) return;
    window.dispatchEvent(new CustomEvent("yo:page", { detail: current }));
    if (current === "machines") loadMachinesPage();
  }

  Object.assign(T.en, {
    m_alerts: "Alerts (24h)", m_posture: "Posture", m_added: "Added", m_ip: "IP address",
    m_agent: "Agent version", m_pass: "Passed", m_fail: "Failed", m_scan: "Last scan",
    m_policy: "Policy", m_sev: "Alerts in the last 24 hours",
  });
  Object.assign(T.km, {
    m_alerts: "ការជូនដំណឹង (២៤ ម៉ោង)", m_posture: "សុវត្ថិភាព", m_added: "បានបន្ថែម",
    m_ip: "អាសយដ្ឋាន IP", m_agent: "កំណែភ្នាក់ងារ", m_pass: "ជាប់", m_fail: "ធ្លាក់",
    m_scan: "ការស្កេនចុងក្រោយ", m_policy: "គោលការណ៍", m_sev: "ការជូនដំណឹងក្នុង ២៤ ម៉ោងចុងក្រោយ",
  });
  let mlist = [];

  async function loadMachinesPage() {
    const e = encodeURIComponent($("client").value);
    try {
      const r = await api("/clients/" + e + "/machines");
      if (!r.ok) return;
      mlist = await r.json();
      renderMachines();
    } catch (x) { /* session expired */ }
  }

  function postureBar(p) {
    if (!p || p.score == null) return el("span", "muted", "—");
    const wrap = el("div", "pbar");
    const m = el("div", "meter " + (p.score < 30 ? "bad" : p.score < 70 ? "mid" : "good"));
    const i = el("i");
    i.style.width = Math.max(0, Math.min(100, p.score)) + "%";
    m.appendChild(i);
    wrap.appendChild(m);
    wrap.appendChild(el("span", "", p.score + "%"));
    return wrap;
  }

  function renderMachines() {
    const body = $("m-rows");
    body.replaceChildren();
    $("m-empty").classList.toggle("hide", mlist.length > 0);
    mlist.forEach((m) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      const nm = el("td");
      nm.appendChild(el("span", "dot " + (m.status === "active" ? "up" : "down")));
      nm.appendChild(document.createTextNode(m.name));
      if (m.maintenance) nm.appendChild(el("span", "chip maint-chip", "🛠 " + tx("mt_on")));
      tr.appendChild(nm);
      const stc = el("td", "", T[lang]["st_" + m.status] || m.status);
      if (m.status !== "active" && m.last_seen) {
        const ms = Date.now() - Date.parse(String(m.last_seen).replace(/([+-]\d{2})(\d{2})$/, "$1:$2"));
        if (ms > 0) {
          const h = ms / 3600000;
          stc.appendChild(el("small", "sub off-for", (T[lang].off_for || "for") + " " + (h < 1 ? Math.round(ms / 60000) + "m" : h < 48 ? h.toFixed(1) + "h" : Math.round(h / 24) + "d")));
        }
      }
      tr.appendChild(stc);
      tr.appendChild(el("td", "", m.os || ""));
      const al = el("td");
      const c = m.alerts || {};
      [["critical", "crit"], ["high", "high"], ["medium", "med"], ["low", "low"]].forEach((pair) => {
        if (c[pair[0]]) al.appendChild(el("span", "pill " + pair[1] + " mini", c[pair[0]]));
      });
      if (!al.children.length) al.textContent = "—";
      tr.appendChild(al);
      const po = el("td");
      po.appendChild(postureBar(m.posture));
      tr.appendChild(po);
      tr.appendChild(el("td", "t", m.last_seen ? fixTime(m.last_seen) : ""));
      tr.addEventListener("click", () => openMachine(m));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openMachine(m); });
      body.appendChild(tr);
    });
  }

  Object.assign(T.en, {
    mt_on: "maintenance", mt_title: "Planned maintenance", mt_until: "In maintenance until", mt_by: "by",
    mt_about: "Patching or installing software? Pause file-change, privilege-change and security-tool rules for this machine. Attacks from IPs are still detected.",
    mt_reason: "What are you doing? (e.g. installing updates)", mt_end: "End now", m30: "30 min", m60: "1 hour", m120: "2 hours",
  });
  Object.assign(T.km, {
    mt_on: "ថែទាំ", mt_title: "ការថែទាំដែលបានគ្រោងទុក", mt_until: "កំពុងថែទាំរហូតដល់", mt_by: "ដោយ",
    mt_about: "កំពុងដំឡើងកម្មវិធី? ផ្អាកច្បាប់ផ្លាស់ប្តូរឯកសារ និងសិទ្ធិសម្រាប់ម៉ាស៊ីននេះ។",
    mt_reason: "អ្នកកំពុងធ្វើអ្វី?", mt_end: "បញ្ចប់ឥឡូវ", m30: "៣០ នាទី", m60: "១ ម៉ោង", m120: "២ ម៉ោង",
  });

  function maintBox(m) {
    const box = el("div", "decide " + (m.maintenance ? "decide-investigating" : ""));
    box.appendChild(el("b", "decide-title", "🛠 " + tx("mt_title")));
    if (m.maintenance) {
      box.appendChild(el("div", "decide-detail", tx("mt_until") + " " + new Date(m.maintenance.until * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) +
        " " + tx("mt_by") + " " + m.maintenance.by + (m.maintenance.reason ? " · " + m.maintenance.reason : "")));
    } else box.appendChild(el("p", "muted small", tx("mt_about")));
    const reason = el("input"); reason.maxLength = 150; reason.placeholder = tx("mt_reason");
    const row = el("div", "action-bar");
    const go = async (minutes) => {
      const r = await api("/automation/machines/" + encodeURIComponent($("client").value) + "/" + encodeURIComponent(m.id) + "/maintenance",
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ minutes, reason: reason.value }) });
      if (r.ok) { closeDrawer(); loadMachinesPage(); }
    };
    if (!m.maintenance) box.appendChild(reason);
    [[30, "m30"], [60, "m60"], [120, "m120"]].forEach(([mins, k]) => {
      const b = el("button", "btn-sec btn-sm", (m.maintenance ? "+" : "") + tx(k)); b.type = "button";
      b.addEventListener("click", () => go(mins)); row.appendChild(b);
    });
    if (m.maintenance) { const e = el("button", "ghost btn-sm", tx("mt_end")); e.type = "button"; e.addEventListener("click", () => go(0)); row.appendChild(e); }
    box.appendChild(row);
    return box;
  }

  function openMachine(m) {
    $("d-title").textContent = m.name || "";
    const pill = $("d-pill");
    pill.className = "pill " + (m.status === "active" ? "low" : "crit");
    pill.textContent = T[lang]["st_" + m.status] || m.status;
    const body = $("d-body");
    body.replaceChildren();

    const facts = el("dl", "facts");
    const add = (box, k, v) => {
      if (v == null || v === "") return;
      box.appendChild(el("dt", "", tx(k)));
      box.appendChild(el("dd", "", v));
    };
    add(facts, "os", [m.os, m.os_version].filter(Boolean).join(" "));
    add(facts, "m_ip", m.ip);
    add(facts, "m_agent", m.agent_version);
    add(facts, "m_added", m.date_added ? fixTime(m.date_added) : null);
    add(facts, "seen", m.last_seen ? fixTime(m.last_seen) : null);
    body.appendChild(facts);
    if (!document.body.classList.contains("is-client")) body.appendChild(maintBox(m));

    body.appendChild(el("b", "", tx("m_sev")));
    const chips = el("div", "tags");
    ["critical", "high", "medium", "low"].forEach((k) => {
      chips.appendChild(el("span", "tag", t(k) + ": " + ((m.alerts || {})[k] || 0)));
    });
    body.appendChild(chips);

    if (m.posture && m.posture.score != null) {
      body.appendChild(el("b", "", tx("m_posture")));
      body.appendChild(postureBar(m.posture));
      const pf = el("dl", "facts");
      add(pf, "m_policy", m.posture.policy);
      add(pf, "m_pass", m.posture.passed);
      add(pf, "m_fail", m.posture.failed);
      add(pf, "m_scan", m.posture.last_scan ? fixTime(m.posture.last_scan) : null);
      body.appendChild(pf);
    }
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  function closeDrawer() {
    $("scrim").classList.add("hide");
    $("drawer").classList.add("hide");
    $("drawer").classList.remove("wide");
  }

  function setPlaceholder() { $("a-q").placeholder = t("search"); }

  window.closeDrawer = closeDrawer;
  window.addEventListener("hashchange", route);
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeDrawer(); });
  $("d-close").addEventListener("click", closeDrawer);
  $("scrim").addEventListener("click", closeDrawer);
  $("nav-toggle").addEventListener("click", () => document.body.classList.toggle("nav-collapsed"));
  $("client").addEventListener("change", load);
  $("lang").addEventListener("click", () => {
    setPlaceholder();
    if (token && current === "machines") loadMachinesPage();
  });
  new MutationObserver(() => {
    if ($("app-view").classList.contains("hide")) closeDrawer(); else route();
  }).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });

  applyLang();
  setPlaceholder();
})();

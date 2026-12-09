// SOC workflow UI: alerts triage, IP reputation, suppression rules, cases.
(() => {
  "use strict";
  Object.assign(T.en, {
    nav_cases: "Cases", cases_sub: "Investigations: track, assign and resolve incidents.", new_case: "New case",
    m_open: "Open cases", m_unassigned: "Unassigned", m_critical: "Critical open",
    m_mtta: "Avg. time to acknowledge", m_mttr: "Avg. time to resolve",
    cf_open: "Open", cf_mine: "Assigned to me", cf_closed: "Closed",
    case: "Case", c_title: "Title", severity: "Severity", assignee: "Assignee", no_cases: "No cases here. Nice.",
    sup_rules: "Suppression rules", st_open: "Open (needs triage)", st_ack: "Acknowledged", st_fp: "False positive",
    st_esc: "In a case", all_levels: "All levels", group_similar: "Group similar", show_supp: "Show suppressed",
    act_ack: "Acknowledge", act_fp: "False positive", act_case: "Create case", act_link: "Add to case",
    act_suppress: "Suppress similar", clear: "Clear", src: "Source", selected: "selected", groups: "groups",
    rep_internal: "Internal", rep_bad: "Bad", rep_suspicious: "Suspicious", rep_clean: "Clean", rep_pending: "Checking…",
    s_new: "New", s_investigating: "Investigating", s_contained: "Contained", s_resolved: "Resolved", s_false_positive: "False positive",
    sev_low: "Low", sev_medium: "Medium", sev_high: "High", sev_critical: "Critical",
    unassigned: "Unassigned", take: "Take case", resolve: "Resolve", reopen: "Reopen",
    ip_rep: "Source IP reputation", not_checked: "Not checked yet. New public IPs are checked automatically within about a minute.",
    internal_ip: "Private address, so it is not checked against AbuseIPDB.", check_now: "Check now",
    similar: "Similar alerts in this group", linked: "Linked alerts", timeline: "Timeline", add_note: "Add note",
    note_ph: "Findings, actions taken, next steps…", cc_create: "Create case", cancel: "Cancel", note: "Note",
    c_client: "Client", opened_by: "Opened by", opened: "Opened", tta: "Time to acknowledge", ttr: "Time to resolve",
    sup_scope_agent: "Only on this machine", sup_scope_ip: "Only from this source IP", reason: "Reason",
    reason_ph: "Why is this safe to hide? e.g. known noisy Docker log", duration: "Duration",
    d7: "7 days", d30: "30 days", d90: "90 days", forever: "Forever", sup_go: "Suppress",
    sup_none: "No suppression rules yet.", remove: "Remove", confirm_remove: "Click again to remove",
    expires: "Expires", never: "Never", rule: "Rule", t_ago: "ago", by: "by",
    acked_by: "Acknowledged by", fp_by: "Marked false positive by", in_case: "Escalated to", open_case: "Open case",
    back: "Back", checked: "Checked", suppressed: "Suppressed",
    sup_hint: "Matching alerts are hidden from the dashboard and the alert queue. They are still stored in Wazuh, and you can show them any time with “Show suppressed”.",
    err_generic: "Something went wrong. Please try again.", sel_alerts: "Selected alerts",
    in_group: "in this group",
    q_decision: "Needs decision", q_contained: "Auto-contained", q_investigating: "Investigating", response: "Response",
    all_clients: "All clients", dp_decide: "⚖️ Needs your decision", dp_contained: "🛡 Contained by the playbook: please review",
    dp_inv: "🔍 Investigation in progress", dp_closed: "✅ Closed", dp_new_hint: "Review the evidence below, then decide what to do.",
    block_ip: "Block", investigate: "Investigate", dismiss: "Dismiss (false positive)", confirm_close: "Confirm & close",
    keep_inv: "Keep investigating", cant_block: "Can't block", blocked_until: "Blocked until", block_expired: "Block expired",
    recommended: "Block recommended", block_failed: "Block failed", blocks: "Firewall blocks",
    expires_note: "Blocks expire on their own. Wazuh cannot lift them early.", m10: "10 min", h1: "1 hour", h24: "24 hours",
    why: "Why this case exists", why_auto: "Opened automatically", fp_tip: "Closed as false positive. Hide this pattern so it stops creating alerts?", search_cases: "Search cases, IPs, people…",
  });
  Object.assign(T.km, {
    nav_cases: "ករណី", cases_sub: "ការស៊ើបអង្កេត៖ តាមដាន ចាត់តាំង និងដោះស្រាយឧប្បត្តិហេតុ។", new_case: "ករណីថ្មី",
    m_open: "ករណីបើក", m_unassigned: "មិនទាន់ចាត់តាំង", m_critical: "ធ្ងន់ធ្ងរខ្លាំង (បើក)",
    m_mtta: "ពេលមធ្យមដើម្បីទទួលស្គាល់", m_mttr: "ពេលមធ្យមដើម្បីដោះស្រាយ",
    cf_open: "បើក", cf_mine: "ចាត់តាំងឱ្យខ្ញុំ", cf_closed: "បិទ",
    case: "ករណី", c_title: "ចំណងជើង", severity: "កម្រិតធ្ងន់ធ្ងរ", assignee: "អ្នកទទួលខុសត្រូវ", no_cases: "គ្មានករណីទេ។",
    sup_rules: "ច្បាប់លាក់ការជូនដំណឹង", st_open: "បើក (ត្រូវពិនិត្យ)", st_ack: "បានទទួលស្គាល់", st_fp: "ការជូនដំណឹងខុស",
    st_esc: "ក្នុងករណី", all_levels: "គ្រប់កម្រិត", group_similar: "ដាក់ជាក្រុម", show_supp: "បង្ហាញដែលបានលាក់",
    act_ack: "ទទួលស្គាល់", act_fp: "ការជូនដំណឹងខុស", act_case: "បង្កើតករណី", act_link: "បន្ថែមទៅករណី",
    act_suppress: "លាក់ប្រភេទនេះ", clear: "សម្អាត", src: "ប្រភព", selected: "បានជ្រើស", groups: "ក្រុម",
    rep_internal: "ផ្ទៃក្នុង", rep_bad: "គ្រោះថ្នាក់", rep_suspicious: "គួរឱ្យសង្ស័យ", rep_clean: "ស្អាត", rep_pending: "កំពុងពិនិត្យ…",
    s_new: "ថ្មី", s_investigating: "កំពុងស៊ើបអង្កេត", s_contained: "បានទប់ស្កាត់", s_resolved: "បានដោះស្រាយ", s_false_positive: "ការជូនដំណឹងខុស",
    sev_low: "ទាប", sev_medium: "មធ្យម", sev_high: "ខ្ពស់", sev_critical: "ធ្ងន់ធ្ងរខ្លាំង",
    unassigned: "មិនទាន់ចាត់តាំង", take: "ទទួលយកករណី", resolve: "ដោះស្រាយរួច", reopen: "បើកឡើងវិញ",
    ip_rep: "កេរ្តិ៍ឈ្មោះ IP ប្រភព", not_checked: "មិនទាន់ពិនិត្យ។ IP សាធារណៈថ្មីៗត្រូវបានពិនិត្យដោយស្វ័យប្រវត្តិក្នុងរយៈពេលប្រហែលមួយនាទី។",
    internal_ip: "អាសយដ្ឋានឯកជន ដូច្នេះមិនត្រូវបានពិនិត្យជាមួយ AbuseIPDB ទេ។", check_now: "ពិនិត្យឥឡូវ",
    similar: "ការជូនដំណឹងស្រដៀងគ្នាក្នុងក្រុមនេះ", linked: "ការជូនដំណឹងដែលភ្ជាប់", timeline: "ប្រវត្តិ", add_note: "បន្ថែមកំណត់ចំណាំ",
    note_ph: "អ្វីដែលបានរកឃើញ សកម្មភាពដែលបានធ្វើ ជំហានបន្ទាប់…", cc_create: "បង្កើតករណី", cancel: "បោះបង់", note: "កំណត់ចំណាំ",
    c_client: "អតិថិជន", opened_by: "បើកដោយ", opened: "បានបើក", tta: "ពេលទទួលស្គាល់", ttr: "ពេលដោះស្រាយ",
    sup_scope_agent: "តែលើម៉ាស៊ីននេះ", sup_scope_ip: "តែពី IP ប្រភពនេះ", reason: "មូលហេតុ",
    reason_ph: "ហេតុអ្វីបានជាលាក់វាមានសុវត្ថិភាព?", duration: "រយៈពេល",
    d7: "៧ ថ្ងៃ", d30: "៣០ ថ្ងៃ", d90: "៩០ ថ្ងៃ", forever: "ជារៀងរហូត", sup_go: "លាក់",
    sup_none: "មិនទាន់មានច្បាប់លាក់ទេ។", remove: "លុប", confirm_remove: "ចុចម្តងទៀតដើម្បីលុប",
    expires: "ផុតកំណត់", never: "មិនដែល", rule: "ច្បាប់", t_ago: "មុន", by: "ដោយ",
    acked_by: "ទទួលស្គាល់ដោយ", fp_by: "សម្គាល់ថាខុសដោយ", in_case: "បានបញ្ជូនទៅ", open_case: "បើកករណី",
    back: "ត្រឡប់", checked: "បានពិនិត្យ", suppressed: "បានលាក់",
    sup_hint: "ការជូនដំណឹងដែលត្រូវគ្នានឹងត្រូវលាក់ពីផ្ទាំងគ្រប់គ្រង។ វានៅតែរក្សាទុកក្នុង Wazuh ហើយអ្នកអាចបង្ហាញវាវិញបាន។",
    err_generic: "មានបញ្ហា។ សូមព្យាយាមម្តងទៀត។", sel_alerts: "ការជូនដំណឹងដែលបានជ្រើស",
    in_group: "ក្នុងក្រុមនេះ",
    q_decision: "ត្រូវការសម្រេចចិត្ត", q_contained: "បានទប់ស្កាត់ស្វ័យប្រវត្តិ", q_investigating: "កំពុងស៊ើបអង្កេត", response: "ការឆ្លើយតប",
    all_clients: "អតិថិជនទាំងអស់", dp_decide: "⚖️ ត្រូវការការសម្រេចចិត្តរបស់អ្នក", dp_contained: "🛡 បានទប់ស្កាត់ដោយ playbook៖ សូមពិនិត្យ",
    dp_inv: "🔍 កំពុងស៊ើបអង្កេត", dp_closed: "✅ បានបិទ", dp_new_hint: "ពិនិត្យភស្តុតាងខាងក្រោម រួចសម្រេចចិត្ត។",
    block_ip: "បិទ", investigate: "ស៊ើបអង្កេត", dismiss: "ច្រានចោល (ខុស)", confirm_close: "បញ្ជាក់ និងបិទ",
    keep_inv: "បន្តស៊ើបអង្កេត", cant_block: "មិនអាចបិទ", blocked_until: "បានបិទរហូតដល់", block_expired: "ការបិទផុតកំណត់",
    recommended: "ណែនាំឱ្យបិទ", block_failed: "បិទបរាជ័យ", blocks: "ការបិទ Firewall",
    expires_note: "ការបិទផុតកំណត់ដោយខ្លួនឯង។ Wazuh មិនអាចដកវាមុនពេលបានទេ។", m10: "១០ នាទី", h1: "១ ម៉ោង", h24: "២៤ ម៉ោង",
    why: "ហេតុអ្វីមានករណីនេះ", why_auto: "បើកដោយស្វ័យប្រវត្តិ", fp_tip: "បានបិទជាការជូនដំណឹងខុស។ លាក់លំនាំនេះ?", search_cases: "ស្វែងរកករណី IP មនុស្ស…",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;

  const MEANING = {
    T1098: "Account manipulation: an account's permissions or attributes were changed.",
    T1484: "Policy modification: privileges or group policy settings were changed.",
    "T1562.001": "Defense evasion: a security tool was disabled or changed.",
    T1110: "Brute force: repeated attempts to guess a password.",
    T1021: "Remote services: someone logged in remotely (SSH, RDP).",
    T1078: "Valid accounts: a real account was used to log in.",
  };
  const HINTS = {
    crit: "Act now: treat this as a possible incident and escalate.",
    high: "Review soon. Confirm with the machine's owner whether this was expected.",
    med: "Worth a look when you have time. Check whether the activity was expected.",
    low: "Informational. No action needed unless it keeps repeating.",
  };

  const SEV = ["low", "medium", "high", "critical"];
  const STATUS = ["new", "investigating", "contained", "resolved", "false_positive"];
  const sevCls = { low: "low", medium: "med", high: "high", critical: "crit" };
  const band = (n) => (n >= 12 ? "critical" : n >= 9 ? "high" : n >= 7 ? "medium" : "low");
  const client = () => $("client").value;
  const staff = () => !document.body.classList.contains("is-client");
  // clickable entity (IP / user / machine) for staff; plain text for clients
  const E = (k, v, txt, cl) => (staff() && window.YOent && v ? YOent(k, v, txt == null ? v : txt, "", cl) : el("span", "", txt == null ? (v || "") : txt));
  let me = null;

  // ---------- small helpers ----------
  function icon(id) {
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("class", "ic");
    const u = document.createElementNS("http://www.w3.org/2000/svg", "use");
    u.setAttribute("href", "#" + id);
    s.appendChild(u);
    return s;
  }
  function btn(label, cls, ic, fn) {
    const b = el("button", cls || "btn-sec");
    b.type = "button";
    if (ic) b.appendChild(icon(ic));
    b.appendChild(el("span", "", label));
    if (fn) b.addEventListener("click", fn);
    return b;
  }
  function ago(sec) {
    const d = Math.max(0, Date.now() / 1000 - sec);
    const v = d < 60 ? "<1m" : d < 3600 ? Math.round(d / 60) + "m" : d < 86400 ? Math.round(d / 3600) + "h" : Math.round(d / 86400) + "d";
    return v + " " + tx("t_ago");
  }
  function dur(sec) {
    if (sec == null) return "—";
    if (sec < 3600) return Math.max(1, Math.round(sec / 60)) + "m";
    if (sec < 86400) return (sec / 3600).toFixed(1) + "h";
    return (sec / 86400).toFixed(1) + "d";
  }
  async function call(method, path, body) {
    try {
      const r = await api(path, {
        method,
        headers: body ? { "Content-Type": "application/json" } : {},
        body: body ? JSON.stringify(body) : undefined,
      });
      let d = null;
      try { d = await r.json(); } catch (e) { /* empty */ }
      if (!r.ok) return { error: (d && typeof d.detail === "string") ? d.detail : tx("err_generic") };
      return d;
    } catch (e) { return { error: e.message === "expired" ? "" : tx("err_generic") }; }
  }
  function toast(text, bad) {
    let box = $("toasts");
    if (!box) { box = el("div", "toasts"); box.id = "toasts"; box.setAttribute("aria-live", "polite"); document.body.appendChild(box); }
    const n = el("div", "toast" + (bad ? " bad" : ""), text);
    box.appendChild(n);
    setTimeout(() => n.classList.add("out"), 2800);
    setTimeout(() => n.remove(), 3300);
  }
  function openDrawerShell(title, pillText, pillCls, wide) {
    $("d-title").textContent = title;
    const pill = $("d-pill");
    pill.className = "pill " + (pillCls || "low");
    pill.textContent = pillText || "";
    pill.classList.toggle("hide", !pillText);
    $("drawer").classList.toggle("wide", !!wide);
    const body = $("d-body");
    body.replaceChildren();
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
    return body;
  }
  function section(body, label) { body.appendChild(el("b", "", label)); }
  function facts(rows) {
    const dl = el("dl", "facts");
    rows.forEach(([k, v]) => {
      if (v == null || v === "") return;
      dl.appendChild(el("dt", "", k));
      const dd = el("dd");
      if (v instanceof Node) dd.appendChild(v); else dd.textContent = v;
      dl.appendChild(dd);
    });
    return dl;
  }

  // ---------- reputation + state chips ----------
  function repChip(a) {
    if (!a.src_ip) return null;
    if (a.ip_scope === "internal") return el("span", "rep rep-int", tx("rep_internal"));
    if (a.rep) return el("span", "rep rep-" + a.rep.verdict, tx("rep_" + a.rep.verdict) + " · " + a.rep.score);
    if (a.ip_scope === "public") return el("span", "rep rep-pend", tx("rep_pending"));
    return null;
  }
  function srcCell(a) {
    const td = el("td", "col-who src");
    if (!a.src_ip) { td.appendChild(el("span", "muted", "—")); return td; }
    const ipEl = E("ip", a.src_ip); ipEl.classList.add("ip"); td.appendChild(ipEl);
    const c = repChip(a);
    if (c) td.appendChild(c);
    return td;
  }
  function stateChip(a) {
    if (a.suppressed) return el("span", "chip chip-sup", tx("suppressed"));
    const s = a.state;
    if (!s) return el("span", "chip chip-new", tx("s_new"));
    if (s.status === "ack") return el("span", "chip chip-ack", tx("st_ack"));
    if (s.status === "fp") return el("span", "chip chip-fp", tx("st_fp"));
    if (s.status === "escalated") {
      const c = el("button", "chip chip-esc", "CASE-" + String(s.case_id).padStart(4, "0"));
      c.type = "button";
      c.addEventListener("click", (ev) => { ev.stopPropagation(); openCase(s.case_id); });
      return c;
    }
    return null;
  }
  // used by the overview queue (app.js)
  function decorateCell(td, a) {
    const r = a.rep && a.rep.verdict !== "clean" ? repChip(a) : null;
    if (r) { td.appendChild(document.createTextNode(" ")); td.appendChild(r); }
    if (a.state) { const s = stateChip(a); if (s) { td.appendChild(document.createTextNode(" ")); td.appendChild(s); } }
  }

  // "Investigate" row: one chip per distinct entity on an alert / case
  function entityRow(list, cl) {
    const seen = new Set();
    const row = el("div", "ent-row");
    row.appendChild(el("span", "muted small", tx("investigate_ent")));
    list.forEach(([k, v]) => {
      if (!v || v === "-" || /\$$/.test(v) || seen.has(k + v) || (k === "ip" && /^(127\.|::1$)/.test(v))) return;
      seen.add(k + v);
      const b = YOent(k, v, v, "chip-ent ent-" + k, cl);
      b.prepend(icon(k === "ip" ? "i-globe" : k === "user" ? "i-user" : "i-monitor"));
      row.appendChild(b);
    });
    return seen.size ? row : el("span");
  }

  // ---------- reputation block (drawer) ----------
  function repBlock(ip, scope, rep) {
    const box = el("div", "rep-card");
    const head = el("div", "rep-head");
    head.appendChild(el("code", "ip ip-lg", ip));
    if (scope === "internal") head.appendChild(el("span", "rep rep-int", tx("rep_internal")));
    else if (rep) head.appendChild(el("span", "rep rep-" + rep.verdict, tx("rep_" + rep.verdict)));
    box.appendChild(head);
    if (scope === "internal") { box.appendChild(el("p", "muted small", tx("internal_ip"))); return box; }
    const out = el("div");
    if (rep) {
      const m = el("div", "meter rep-meter " + rep.verdict);
      const i = el("i"); i.style.width = rep.score + "%"; m.appendChild(i);
      out.appendChild(m);
      out.appendChild(el("div", "muted small", "AbuseIPDB " + rep.score + "/100 · " + (rep.reports || 0) + " " + t("reports") +
        (rep.checked_at ? " · " + tx("checked") + " " + ago(rep.checked_at) : "")));
      out.appendChild(facts([
        [t("f_country"), countryName(rep.country)], [t("f_isp"), rep.isp], [t("f_usage"), rep.usage_type],
        [t("f_domain"), rep.domain], [t("f_last"), rep.last_reported ? fixTime(rep.last_reported) : null],
        [t("f_tor"), rep.is_tor ? t("yes") : null],
      ]));
    } else {
      out.appendChild(el("p", "muted small", tx("not_checked")));
    }
    box.appendChild(out);
    if (staff()) {
      const b = btn(tx("check_now"), "btn-sec btn-sm", "i-refresh", async () => {
        b.disabled = true;
        const r = await call("POST", "/respond/lookup", { client: client(), ip });
        if (!r || r.error) { toast(r && r.error || tx("err_generic"), true); b.disabled = false; return; }
        out.replaceChildren(el("span", "muted", t("checking")));
        for (let i = 0; i < 12; i++) {
          await new Promise((res) => setTimeout(res, 2000));
          const d = await call("GET", "/respond/lookup/" + encodeURIComponent(r.request_id));
          if (d && d.status === "done") { showVerdict(out, ip, d); b.disabled = false; return; }
        }
        out.replaceChildren(el("span", "muted", t("lookup_slow")));
        b.disabled = false;
      });
      box.appendChild(b);
    }
    return box;
  }

  // ---------- alert drawer ----------
  function openAlert(a, group, back) {
    const lv = levelClass(a.level);
    const body = openDrawerShell(a.description || "", String(a.level), lv, false);
    if (back) body.appendChild(btn("← " + back.label, "ghost btn-sm back-btn", null, back.fn));
    window.YOdrawerBack = () => ({ label: (a.description || "").slice(0, 28) || tx("nav_alerts"), fn: () => openAlert(a, group, back) });

    if (staff() && a.id) {
      const ids = (group && group.length ? group : [a]).map((x) => x.id);
      const s = a.state;
      if (s) {
        const line = el("div", "state-line");
        if (s.status === "escalated") {
          line.appendChild(el("span", "", tx("in_case") + " "));
          line.appendChild(stateChip(a));
        } else {
          line.appendChild(el("span", "", (s.status === "ack" ? tx("acked_by") : tx("fp_by")) + " " + s.actor + " · " + ago(s.ts)));
          line.appendChild(btn(tx("reopen"), "ghost btn-sm", null, () => triage(ids, "reopen")));
        }
        body.appendChild(line);
      }
      if (!s || s.status !== "escalated") {
        const bar = el("div", "action-bar");
        if (!s || s.status !== "ack") bar.appendChild(btn(tx("act_ack"), "btn-sec", "i-check", () => triage(ids, "ack")));
        if (!s || s.status !== "fp") bar.appendChild(btn(tx("act_fp"), "btn-sec", "i-ban", () => triage(ids, "fp")));
        bar.appendChild(btn(tx("act_case"), "primary", "i-folder", () => caseForm(group && group.length ? group : [a])));
        bar.appendChild(btn(tx("act_suppress"), "ghost", "i-mute", () => suppressForm(a)));
        body.appendChild(bar);
      }
      if (group && group.length > 1) body.appendChild(el("p", "muted small", group.length + " " + tx("nav_alerts").toLowerCase() + " " + tx("in_group")));
    }

    const hint = el("div", "hint");
    hint.appendChild(el("b", "", t("d_mean")));
    hint.appendChild(el("div", "", HINTS[lv] || HINTS.low));
    (a.mitre || []).forEach((id) => { const k = MEANING[id] || MEANING[String(id).split(".")[0]]; if (k) hint.appendChild(el("div", "muted", id + ": " + k)); });
    body.appendChild(hint);

    if (a.src_ip && staff()) {
      section(body, tx("ip_rep"));
      body.appendChild(repBlock(a.src_ip, a.ip_scope, a.rep));
    }

    if (staff()) body.appendChild(entityRow([["host", a.agent], ["ip", a.src_ip], ["ip", a.dst_ip],
      ["user", a.win_target_user], ["user", a.win_subject_user], ["user", a.src_user], ["user", a.dst_user]]));
    body.appendChild(facts([
      [tx("proc"), a.process], [tx("cmdline"), a.cmdline ? el("code", "cmd", a.cmdline) : null], [tx("parent"), a.parent],
      [tx("dst"), a.dst_ip ? a.dst_ip + (a.dst_port ? ":" + a.dst_port : "") : null], [tx("dns"), a.dns_query],
      [tx("hashes"), a.hashes || a.sha256 ? el("code", "cmd", a.hashes || a.sha256) : null],
    ]));
    body.appendChild(facts([
      [t("time"), fixTime(a.time)], [t("agent"), a.agent], [t("d_rule"), a.rule_id],
      [t("d_check"), a.check_title], [t("d_result"), a.check_result], [t("d_event"), a.win_event_id],
      [t("who2"), [a.win_subject_user, a.win_target_user].filter(Boolean).join(" → ")],
      [t("d_ip"), a.src_ip], [t("d_logon"), a.win_logon_type],
    ]));

    const tags = el("div", "tags");
    (a.groups || []).forEach((g) => tags.appendChild(el("span", "tag", String(g).trim())));
    (a.mitre || []).forEach((id) => {
      if (!/^T\d{4}(\.\d{3})?$/.test(id)) return;
      const link = el("a", "tag", id);
      link.href = "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      tags.appendChild(link);
    });
    if (tags.children.length) body.appendChild(tags);

    if (group && group.length > 1) {
      section(body, tx("similar") + " (" + group.length + ")");
      const ul = el("ul", "mini-list");
      group.slice(0, 30).forEach((g) => ul.appendChild(el("li", "", fixTime(g.time) + (g.src_ip ? " · " + g.src_ip : ""))));
      body.appendChild(ul);
    }
    const msg = a.win_message || a.log;
    if (msg) { section(body, t("d_msg")); body.appendChild(el("div", "msgbox", msg)); }
  }

  async function triage(ids, action) {
    const r = await call("POST", "/soc/" + encodeURIComponent(client()) + "/triage", { alert_ids: ids, action });
    if (!r || r.error) { toast(r && r.error || tx("err_generic"), true); return; }
    toast(tx(action === "ack" ? "st_ack" : action === "fp" ? "st_fp" : "reopen") + " · " + r.updated);
    window.closeDrawer();
    refreshViews();
  }

  // ---------- create case form ----------
  function caseForm(alerts) {
    const body = openDrawerShell(tx("new_case"), null, null, false);
    const top = alerts[0];
    const maxLv = alerts.reduce((m, a) => Math.max(m, a.level || 0), 0);
    const title = el("input");
    title.maxLength = 160;
    title.value = !alerts.length ? "" : alerts.length === 1 || alerts.every((a) => a.description === top.description)
      ? (top.description || "") + (top.src_ip ? " from " + top.src_ip : "")
      : alerts.length + " alerts: " + (top.description || "");
    const sev = el("select");
    SEV.forEach((s) => { const o = el("option", "", tx("sev_" + s)); o.value = s; sev.appendChild(o); });
    sev.value = alerts.length ? band(maxLv) : "medium";
    const note = el("textarea");
    note.rows = 4; note.maxLength = 2000; note.placeholder = tx("note_ph");
    const err = el("p", "err");
    const field = (label, input) => { const l = el("label", "field"); l.appendChild(el("span", "", label)); l.appendChild(input); return l; };
    const form = el("div", "stack");
    form.append(field(tx("c_title"), title), field(tx("severity"), sev), field(tx("note"), note), err);
    if (alerts.length) {
      section(form, tx("sel_alerts") + " (" + alerts.length + ")");
      const ul = el("ul", "mini-list");
      alerts.slice(0, 12).forEach((a) => {
        const li = el("li");
        li.appendChild(el("span", "pill mini " + levelClass(a.level), a.level));
        li.appendChild(document.createTextNode(" " + (a.description || "") + " · " + a.agent));
        ul.appendChild(li);
      });
      form.appendChild(ul);
    }
    const row = el("div", "action-bar");
    const go = btn(tx("cc_create"), "primary", "i-folder", async () => {
      if (title.value.trim().length < 3) { err.textContent = tx("c_title") + "?"; title.focus(); return; }
      go.disabled = true;
      const r = await call("POST", "/cases", {
        client: client(), title: title.value.trim(), severity: sev.value,
        alert_ids: alerts.map((a) => a.id).filter(Boolean), note: note.value.trim() || null,
      });
      go.disabled = false;
      if (!r || r.error) { err.textContent = r && r.error || tx("err_generic"); return; }
      toast(r.ref + " · " + tx("cc_create"));
      sel.clear();
      refreshViews();
      openCase(r.id);
    });
    row.append(go, btn(tx("cancel"), "ghost", null, () => window.closeDrawer()));
    form.appendChild(row);
    body.appendChild(form);
    title.focus();
  }

  // ---------- suppression ----------
  function suppressForm(a) {
    const body = openDrawerShell(tx("act_suppress"), String(a.level), levelClass(a.level), false);
    body.appendChild(el("p", "muted small", tx("sup_hint")));
    body.appendChild(facts([[tx("rule"), a.rule_id + " · " + (a.description || "")]]));
    const chk = (label, on) => {
      const l = el("label", "chk-row");
      const c = document.createElement("input"); c.type = "checkbox"; c.checked = on;
      l.append(c, el("span", "", label));
      return [l, c];
    };
    const [lA, cA] = chk(tx("sup_scope_agent") + " (" + a.agent + ")", true);
    body.appendChild(lA);
    let cI = null;
    if (a.src_ip) { const [lI, c] = chk(tx("sup_scope_ip") + " (" + a.src_ip + ")", false); cI = c; body.appendChild(lI); }
    const reason = el("input"); reason.maxLength = 200; reason.placeholder = tx("reason_ph");
    const days = el("select");
    [["30", "d30"], ["7", "d7"], ["90", "d90"], ["", "forever"]].forEach(([v, k]) => { const o = el("option", "", tx(k)); o.value = v; days.appendChild(o); });
    const field = (label, input) => { const l = el("label", "field"); l.appendChild(el("span", "", label)); l.appendChild(input); return l; };
    const err = el("p", "err");
    body.append(field(tx("reason"), reason), field(tx("duration"), days), err);
    const go = btn(tx("sup_go"), "primary", "i-mute", async () => {
      if (reason.value.trim().length < 3) { err.textContent = tx("reason") + "?"; reason.focus(); return; }
      go.disabled = true;
      const r = await call("POST", "/soc/" + encodeURIComponent(client()) + "/suppressions", {
        rule_id: String(a.rule_id), agent: cA.checked ? a.agent : null, src_ip: cI && cI.checked ? a.src_ip : null,
        reason: reason.value.trim(), days: days.value ? Number(days.value) : null,
      });
      go.disabled = false;
      if (!r || r.error) { err.textContent = r && r.error || tx("err_generic"); return; }
      toast(tx("suppressed") + " · " + tx("rule") + " " + r.rule_id);
      window.closeDrawer();
      refreshViews();
    });
    const row = el("div", "action-bar");
    row.append(go, btn(tx("cancel"), "ghost", null, () => window.closeDrawer()));
    body.appendChild(row);
    reason.focus();
  }

  async function openSuppressions() {
    const body = openDrawerShell(tx("sup_rules"), null, null, false);
    body.appendChild(el("p", "muted small", tx("sup_hint")));
    const list = await call("GET", "/soc/" + encodeURIComponent(client()) + "/suppressions");
    if (!Array.isArray(list)) { body.appendChild(el("p", "err", list && list.error || tx("err_generic"))); return; }
    if (!list.length) { body.appendChild(el("div", "empty", tx("sup_none"))); return; }
    list.forEach((s) => {
      const card = el("div", "sup-item");
      card.appendChild(el("b", "", tx("rule") + " " + s.rule_id));
      card.appendChild(el("div", "", s.reason));
      card.appendChild(el("div", "muted small", [s.agent && "agent " + s.agent, s.src_ip && "IP " + s.src_ip].filter(Boolean).join(" · ") || "all machines"));
      card.appendChild(el("div", "muted small", tx("by") + " " + s.created_by + " · " + ago(s.created) + " · " + tx("expires") + ": " +
        (s.expires ? new Date(s.expires * 1000).toLocaleDateString() : tx("never"))));
      let armed = false;
      const rm = btn(tx("remove"), "ghost btn-sm danger", null, async () => {
        if (!armed) { armed = true; rm.querySelector("span").textContent = tx("confirm_remove"); return; }
        const r = await call("DELETE", "/soc/" + encodeURIComponent(client()) + "/suppressions/" + s.id);
        if (r && !r.error) { card.remove(); refreshViews(); }
      });
      card.appendChild(rm);
      body.appendChild(card);
    });
  }

  async function loadSupCount() {
    if (!staff() || !client()) return;
    const list = await call("GET", "/soc/" + encodeURIComponent(client()) + "/suppressions");
    $("sup-n").textContent = Array.isArray(list) && list.length ? list.length : "";
  }

  // ---------- alerts page ----------
  let acat = "threats", alist = [], rowsData = [], openCases = [];
  const sel = new Set();

  async function loadAlerts() {
    if (!token || !client()) return;
    const q = new URLSearchParams({ limit: staff() ? "300" : "100", min_level: $("a-lvl").value, category: acat });
    if (staff()) {
      q.set("status", $("a-status").value);
      if ($("a-supp").checked) q.set("show_suppressed", "true");
    }
    const r = await call("GET", "/clients/" + encodeURIComponent(client()) + "/alerts?" + q);
    if (!Array.isArray(r)) return;
    alist = r;
    sel.clear();
    renderAlerts();
    if (staff()) { loadOpenCases(); loadSupCount(); }
  }

  function groupKey(a) { return [a.rule_id, a.agent, a.src_ip || ""].join("|"); }

  function renderAlerts() {
    const q = $("a-q").value.trim().toLowerCase();
    const list = q ? alist.filter((a) => [a.description, a.agent, a.win_subject_user, a.win_target_user, a.check_title, a.src_ip, a.rule_id]
      .filter(Boolean).join(" ").toLowerCase().includes(q)) : alist;
    rowsData = [];
    if ($("a-group").checked) {
      const m = new Map();
      list.forEach((a) => { const k = groupKey(a); if (!m.has(k)) { m.set(k, []); rowsData.push(m.get(k)); } m.get(k).push(a); });
    } else rowsData = list.map((a) => [a]);
    const body = $("a-rows");
    body.replaceChildren();
    $("a-empty").classList.toggle("hide", rowsData.length > 0);
    $("a-count").textContent = list.length + " " + t("alerts") + (rowsData.length !== list.length ? " · " + rowsData.length + " " + tx("groups") : "");
    rowsData.forEach((g, idx) => {
      const a = g[0];
      const tr = el("tr", "click" + (a.rep && a.rep.verdict === "bad" ? " row-bad" : ""));
      tr.tabIndex = 0;
      tr.dataset.idx = idx;
      if (staff()) {
        const td = el("td", "cb");
        const c = document.createElement("input");
        c.type = "checkbox"; c.setAttribute("aria-label", "Select");
        c.checked = g.every((x) => sel.has(x.id));
        c.addEventListener("click", (ev) => ev.stopPropagation());
        c.addEventListener("change", () => { g.forEach((x) => (c.checked ? sel.add(x.id) : sel.delete(x.id))); syncBulk(); });
        td.appendChild(c);
        tr.appendChild(td);
      }
      tr.appendChild(el("td", "t", fixTime(a.time)));
      const lv = el("td"); lv.appendChild(el("span", "pill " + levelClass(a.level), a.level)); tr.appendChild(lv);
      tr.appendChild(el("td", "nowrap")).appendChild(E("host", a.agent));
      const d = el("td", "desc");
      d.appendChild(el("span", "", a.description || ""));
      if (g.length > 1) d.appendChild(el("span", "count", "×" + g.length));
      if (a.check_result) d.appendChild(el("span", "tag", a.check_result));
      const who = [a.win_subject_user, a.win_target_user].filter(Boolean).join(" → ");
      if (who && staff()) d.appendChild(el("small", "sub", who));
      tr.appendChild(d);
      tr.appendChild(srcCell(a));
      if (staff()) { const s = el("td"); const c = stateChip(a); if (c) s.appendChild(c); tr.appendChild(s); }
      const open = () => openAlert(a, g);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") open(); });
      body.appendChild(tr);
    });
    syncBulk();
  }

  function selectedAlerts() { return alist.filter((a) => sel.has(a.id)); }

  function syncBulk() {
    const n = sel.size;
    $("bulk").classList.toggle("hide", n === 0);
    $("bulk-n").textContent = n + " " + tx("selected");
    const all = $("a-all");
    const ids = rowsData.flat().map((a) => a.id);
    all.checked = ids.length > 0 && ids.every((i) => sel.has(i));
    all.indeterminate = n > 0 && !all.checked;
    $("bulk").querySelector(".bulk-add").classList.toggle("hide", openCases.length === 0);
  }

  async function loadOpenCases() {
    const r = await call("GET", "/cases?status=open&client=" + encodeURIComponent(client()));
    openCases = Array.isArray(r) ? r : [];
    const s = $("bulk-case");
    s.replaceChildren();
    openCases.forEach((c) => { const o = el("option", "", c.ref + " · " + c.title.slice(0, 40)); o.value = c.id; s.appendChild(o); });
    syncBulk();
    updateNav();
  }

  async function updateNav() {
    const m = await call("GET", "/cases/metrics");
    if (m && !m.error) $("nav-cases-n").textContent = (m.decision + m.contained) || "";
  }

  // ---------- cases page ----------
  let cf = "decision", clist = [];
  const csel = new Set();
  const cclient = () => $("c-client").value;

  function fillClientFilter() {
    const sel = $("c-client"), keep = sel.value;
    sel.replaceChildren();
    const all = el("option", "", tx("all_clients")); all.value = ""; sel.appendChild(all);
    [...$("client").options].forEach((o) => { const x = el("option", "", o.textContent); x.value = o.value; sel.appendChild(x); });
    sel.value = [...sel.options].some((o) => o.value === keep) ? keep : "";
  }

  async function loadCases() {
    if (!token || !staff()) return;
    if (!$("c-client").options.length) fillClientFilter();
    const cq = cclient() ? "&client=" + encodeURIComponent(cclient()) : "";
    const status = cf === "mine" ? "open" : cf;
    const [list, m] = await Promise.all([
      call("GET", "/cases?status=" + status + cq + (cf === "mine" ? "&mine=true" : "")),
      call("GET", "/cases/metrics?" + cq.slice(1)),
    ]);
    if (m && !m.error) {
      ["decision", "contained", "investigating"].forEach((k) => {
        $("cm-" + k).textContent = m[k];
        $("cn-" + k).textContent = m[k] || "";
      });
      $("cm-mtta").textContent = dur(m.mtta_seconds); $("cm-mttr").textContent = dur(m.mttr_seconds);
    }
    clist = Array.isArray(list) ? list : [];
    renderCases();
    updateNav();
  }

  function statusChip(s) { return el("span", "chip cs-" + s, tx("s_" + s)); }
  const hhmm = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

  function responseChip(c) {
    if (c.action_state === "done") {
      const live = c.action_until && c.action_until * 1000 > Date.now();
      return el("span", "chip " + (live ? "resp-blocked" : "resp-expired"), live ? "🛡 " + tx("blocked_until") + " " + hhmm(c.action_until) : tx("block_expired"));
    }
    if (c.action_state === "recommended") return el("span", "chip resp-rec", "⚖ " + tx("recommended"));
    if (c.action_state === "failed") return el("span", "chip resp-fail", tx("block_failed"));
    return el("span", "muted", "—");
  }

  function renderCases() {
    const q = $("c-q").value.trim().toLowerCase();
    const list = q ? clist.filter((c) => [c.ref, c.title, c.assignee, c.source_ip, c.client].filter(Boolean).join(" ").toLowerCase().includes(q)) : clist;
    const body = $("c-rows");
    body.replaceChildren();
    $("c-empty").classList.toggle("hide", list.length > 0);
    list.forEach((c) => {
      const tr = el("tr", "click sev-row-" + c.severity);
      tr.tabIndex = 0;
      const cbt = el("td", "cb");
      const cb = document.createElement("input");
      cb.type = "checkbox"; cb.checked = csel.has(c.id); cb.setAttribute("aria-label", "Select " + c.ref);
      cb.addEventListener("click", (ev) => ev.stopPropagation());
      cb.addEventListener("change", () => { cb.checked ? csel.add(c.id) : csel.delete(c.id); syncCbulk(list); });
      cbt.appendChild(cb);
      tr.appendChild(cbt);
      tr.appendChild(el("td", "nowrap mono", c.ref));
      const ti = el("td", "desc");
      ti.appendChild(el("span", "", c.title));
      if (c.created_by === "enricher" || c.created_by === "automation") ti.appendChild(el("span", "tag tag-auto", "auto"));
      if (!cclient()) ti.appendChild(el("span", "tag", c.client));
      if (c.reason) ti.appendChild(el("small", "sub", c.reason.length > 140 ? c.reason.slice(0, 137) + "…" : c.reason));
      tr.appendChild(ti);
      const sv = el("td"); sv.appendChild(el("span", "pill " + sevCls[c.severity], tx("sev_" + c.severity))); tr.appendChild(sv);
      const st = el("td"); st.appendChild(statusChip(c.status)); tr.appendChild(st);
      const sl = el("td", "nowrap"); sl.appendChild(window.YOsla ? YOsla(c.sla) : el("span", "", "")); tr.appendChild(sl);
      const rs = el("td", "nowrap"); rs.appendChild(responseChip(c)); tr.appendChild(rs);
      tr.appendChild(el("td", c.assignee ? "" : "muted", c.assignee || tx("unassigned")));
      tr.appendChild(el("td", "", String(c.alerts)));
      tr.appendChild(el("td", "t", ago(c.updated)));
      tr.addEventListener("click", () => openCase(c.id));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openCase(c.id); });
      body.appendChild(tr);
    });
    syncCbulk(list);
  }

  function syncCbulk(list) {
    [...csel].forEach((id) => { if (!clist.some((c) => c.id === id)) csel.delete(id); });
    $("c-bulk").classList.toggle("hide", csel.size === 0);
    $("c-bulk-n").textContent = csel.size + " " + tx("selected");
    const all = $("c-all");
    all.checked = list.length > 0 && list.every((c) => csel.has(c.id));
    all.indeterminate = csel.size > 0 && !all.checked;
  }

  const RULE_LABEL = {
    critical_alert: "Critical alert", brute_force: "Brute force", brute_success: "Login after failures",
    defense_evasion: "Security tool disabled", privilege_change: "Privilege change", known_bad_ip: "Known malicious IP",
    fim_critical: "Critical file changed", agent_offline: "Machine offline",
    threat_intel: "Threat-intel match", suspicious_process: "Suspicious process (Sysmon)",
  };
  const EV_ICON = { created: "i-folder", note: "i-msg", status: "i-layers", assign: "i-user", severity: "i-alert", link: "i-link",
    action: "i-shield", correlate: "i-layers", playbook: "i-check" };

  function durSelect() {
    const s = el("select", "dur-sel");
    s.setAttribute("aria-label", "Block duration");
    [["3600", "h1"], ["600", "m10"], ["86400", "h24"]].forEach(([v, k]) => { const o = el("option", "", tx(k)); o.value = v; s.appendChild(o); });
    return s;
  }

  function decisionPanel(c, id, patch, closed) {
    const lane = closed ? "closed" : c.status === "new" ? "decision" : c.status === "contained" ? "contained" : "investigating";
    const box = el("div", "decide decide-" + lane);
    const titles = { decision: "dp_decide", contained: "dp_contained", investigating: "dp_inv", closed: "dp_closed" };
    box.appendChild(el("b", "decide-title", tx(titles[lane])));
    const live = c.action_state === "done" && c.action_until && c.action_until * 1000 > Date.now();
    if (c.action_detail) box.appendChild(el("div", "decide-detail", c.action_detail));
    else if (lane === "decision") box.appendChild(el("div", "decide-detail", tx("dp_new_hint")));
    const bar = el("div", "action-bar");
    const canBlock = c.source_ip && !c.block_blocked_reason && !live && !closed;
    const blockBtn = () => {
      const wrap = el("span", "block-ctl");
      const d = durSelect();
      const b = btn(tx("block_ip") + " " + c.source_ip, "danger-btn", "i-ban", async () => {
        b.disabled = true;
        const r = await call("POST", "/cases/" + id + "/block", { duration: Number(d.value) });
        b.disabled = false;
        if (!r || r.error) { toast(r && r.error || tx("err_generic"), true); return; }
        toast("🛡 " + r.detail);
        openCase(id); refreshViews();
      });
      wrap.append(b, d);
      return wrap;
    };
    const mine = me && c.assignee === me.username;
    if (lane === "decision") {
      if (canBlock) bar.appendChild(blockBtn());
      bar.appendChild(btn(tx("investigate"), canBlock ? "btn-sec" : "primary", "i-search",
        () => patch({ status: "investigating", assignee: mine || !me ? undefined : me.username })));
      bar.appendChild(btn(tx("dismiss"), "ghost", "i-ban", () => patch({ status: "false_positive" })));
    } else if (lane === "contained") {
      bar.appendChild(btn(tx("confirm_close"), "primary", "i-check", () => patch({ status: "resolved" })));
      bar.appendChild(btn(tx("keep_inv"), "btn-sec", "i-search", () => patch({ status: "investigating", assignee: mine || !me ? undefined : me.username })));
      bar.appendChild(btn(tx("dismiss"), "ghost", "i-ban", () => patch({ status: "false_positive" })));
    } else if (lane === "investigating") {
      if (canBlock) bar.appendChild(blockBtn());
      if (!mine && me) bar.appendChild(btn(tx("take"), "btn-sec", "i-hand", () => patch({ assignee: me.username })));
      bar.appendChild(btn(tx("resolve"), "primary", "i-check", () => patch({ status: "resolved" })));
      bar.appendChild(btn(tx("dismiss"), "ghost", "i-ban", () => patch({ status: "false_positive" })));
    } else {
      bar.appendChild(btn(tx("reopen"), "btn-sec", "i-refresh", () => patch({ status: "investigating" })));
    }
    box.appendChild(bar);
    if (c.source_ip && c.block_blocked_reason && !closed)
      box.appendChild(el("div", "muted small", tx("cant_block") + ": " + c.source_ip + " · " + c.block_blocked_reason));
    if (live) box.appendChild(el("div", "muted small", tx("expires_note")));
    return box;
  }

  async function openCase(id) {
    const c = await call("GET", "/cases/" + id);
    if (!c || c.error) { toast(c && c.error || tx("err_generic"), true); return; }
    const body = openDrawerShell(c.ref + " · " + c.title, tx("sev_" + c.severity), sevCls[c.severity], true);
    window.YOdrawerBack = () => ({ label: c.ref, fn: () => openCase(id) });
    let pb = null;
    const patch = async (p) => {
      if (p.status === "resolved" && pb && pb.done < pb.total && window.YOconfirm) {
        const go = await YOconfirm({ title: tx("pb_unfinished_t"), text: (pb.total - pb.done) + " " + tx("pb_unfinished"), ok: tx("resolve") });
        if (!go) return;
      }
      const r = await call("PATCH", "/cases/" + id, p);
      if (!r || r.error) { toast(r && r.error || tx("err_generic"), true); return; }
      openCase(id);
      refreshViews();
    };
    const closed = c.status === "resolved" || c.status === "false_positive";

    body.appendChild(decisionPanel(c, id, patch, closed));

    if (c.reason) {
      const why = el("div", "hint why");
      why.appendChild(el("b", "", (c.rule_key ? tx("why_auto") : tx("why")) + (c.rule_key ? " · " + (RULE_LABEL[c.rule_key] || c.rule_key) : "")));
      why.appendChild(el("div", "", c.reason));
      body.appendChild(why);
    }
    const ents = [["ip", c.source_ip]];
    (c.alert_list || []).slice(0, 50).forEach((a) => ents.push(["host", a.agent], ["user", a.win_target_user], ["user", a.dst_user], ["ip", a.dst_ip]));
    body.appendChild(entityRow(ents.slice(0, 40), c.client));

    const pbBox = el("div", "pb");
    body.appendChild(pbBox);
    const drawPb = (d) => {
      pb = d;
      pbBox.replaceChildren();
      const h = el("div", "pb-head");
      h.append(el("b", "", "📋 " + tx("pb_title") + " · " + d.name), el("span", "muted small", d.done + " / " + d.total));
      const m = el("div", "meter pb-meter"); const i = el("i"); i.style.width = (100 * d.done / Math.max(1, d.total)) + "%"; m.appendChild(i);
      pbBox.append(h, m);
      d.steps.forEach((s) => {
        const row = el("label", "pb-step" + (s.done ? " done" : ""));
        const cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = s.done; cb.disabled = closed;
        cb.addEventListener("change", async () => {
          cb.disabled = true;
          const r = await call("POST", "/cases/" + id + "/playbook/" + s.id, { done: cb.checked });
          if (!r || r.error) { toast(r && r.error || tx("err_generic"), true); cb.checked = !cb.checked; cb.disabled = false; return; }
          drawPb(r);
        });
        const txt = el("span", "pb-txt");
        txt.appendChild(el("span", "", s.text));
        if (s.hint) txt.appendChild(el("small", "muted", s.hint));
        if (s.done && s.by) txt.appendChild(el("small", "pb-by", "✓ " + s.by + " · " + ago(s.ts)));
        row.append(cb, txt);
        pbBox.appendChild(row);
      });
    };
    call("GET", "/cases/" + id + "/playbook").then((d) => { if (d && !d.error) drawPb(d); });

    if (c.status === "false_positive" && c.alert_list && c.alert_list.length && c.alert_list[0].rule_id) {
      const tip = el("div", "state-line");
      tip.appendChild(el("span", "", tx("fp_tip")));
      tip.appendChild(btn(tx("act_suppress"), "btn-sec btn-sm", "i-mute", () => suppressForm(c.alert_list[0])));
      body.appendChild(tip);
    }

    // editable fields
    const grid = el("div", "case-grid");
    const mk = (label, options, value, onChange) => {
      const l = el("label", "field");
      l.appendChild(el("span", "", label));
      const s = el("select");
      options.forEach(([v, txt]) => { const o = el("option", "", txt); o.value = v; s.appendChild(o); });
      s.value = value;
      s.addEventListener("change", () => onChange(s.value));
      l.appendChild(s);
      grid.appendChild(l);
      return s;
    };
    mk(t("status"), STATUS.map((s) => [s, tx("s_" + s)]), c.status, (v) => patch({ status: v }));
    const asel = mk(tx("assignee"), [["", tx("unassigned")]].concat(c.assignee ? [[c.assignee, c.assignee]] : []), c.assignee || "", (v) => patch({ assignee: v }));
    mk(tx("severity"), SEV.map((s) => [s, tx("sev_" + s)]), c.severity, (v) => patch({ severity: v }));
    body.appendChild(grid);
    call("GET", "/cases/assignees?client=" + encodeURIComponent(c.client)).then((list) => {
      if (!Array.isArray(list)) return;
      list.forEach((u) => { if (u !== c.assignee) { const o = el("option", "", u); o.value = u; asel.appendChild(o); } });
    });

    body.appendChild(facts([
      [tx("c_client"), c.client], [tx("opened_by"), c.created_by], [tx("opened"), new Date(c.created * 1000).toLocaleString()],
      [t("updated"), ago(c.updated)], ["SLA", window.YOsla ? YOsla(c.sla) : null], [tx("tta"), c.acked ? dur(c.acked - c.created) : null],
      [tx("ttr"), c.resolved ? dur(c.resolved - c.created) : null],
    ]));

    if (c.blocks && c.blocks.length) {
      section(body, tx("blocks"));
      const ul = el("ul", "mini-list");
      c.blocks.forEach((b) => ul.appendChild(el("li", "", "🛡 " + b.ip + " · " + b.agent + " · " + tx("by") + " " + b.by + " · " +
        (b.until * 1000 > Date.now() ? tx("blocked_until") + " " + hhmm(b.until) : tx("block_expired")))));
      body.appendChild(ul);
    }
    if (c.source_ip) { section(body, tx("ip_rep")); body.appendChild(repBlock(c.source_ip, c.source_scope || "public", c.source_rep)); }

    const back = { label: c.ref, fn: () => openCase(id) };
    if (c.alert_list && c.alert_list.length) {
      section(body, tx("linked") + " (" + c.alert_list.length + ")");
      const ul = el("ul", "linked");
      c.alert_list.forEach((a) => {
        const li = el("li", "click");
        li.tabIndex = 0;
        li.appendChild(el("span", "pill mini " + levelClass(a.level), a.level));
        const txt = el("div");
        txt.appendChild(el("div", "", a.description || a.id));
        txt.appendChild(el("small", "muted", (a.time ? fixTime(a.time) : "") + (a.agent ? " · " + a.agent : "") + (a.src_ip ? " · " + a.src_ip : "") + (a.process ? " · " + a.process.split("\\").pop() : "")));
        li.appendChild(txt);
        li.addEventListener("click", () => openAlert(a, null, back));
        li.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openAlert(a, null, back); });
        ul.appendChild(li);
      });
      body.appendChild(ul);
    }

    section(body, tx("timeline"));
    const tl = el("ol", "timeline");
    c.events.forEach((e) => {
      const li = el("li", "ev ev-" + e.kind);
      const dot = el("span", "ev-ico"); dot.appendChild(icon(EV_ICON[e.kind] || "i-info")); li.appendChild(dot);
      const box = el("div");
      const head = el("div", "ev-head");
      head.appendChild(el("b", "", e.actor));
      head.appendChild(el("span", "muted", new Date(e.ts * 1000).toLocaleString()));
      box.appendChild(head);
      box.appendChild(el("div", e.kind === "note" ? "ev-notebody" : "ev-text", e.text));
      li.appendChild(box);
      tl.appendChild(li);
    });
    body.appendChild(tl);

    const note = el("textarea");
    note.rows = 3; note.maxLength = 2000; note.placeholder = tx("note_ph");
    const addN = btn(tx("add_note"), "primary", "i-msg", async () => {
      if (!note.value.trim()) { note.focus(); return; }
      addN.disabled = true;
      const r = await call("POST", "/cases/" + id + "/notes", { text: note.value.trim() });
      addN.disabled = false;
      if (r && !r.error) openCase(id);
    });
    const comp = el("div", "composer");
    comp.append(note, addN);
    body.appendChild(comp);
  }

  // ---------- wiring ----------
  function refreshViews() {
    const h = location.hash.slice(1);
    if (h === "alerts") loadAlerts();
    else if (h === "cases") loadCases();
    else if (typeof refreshAll === "function") refreshAll();
    if (staff()) loadOpenCases();
  }

  window.YO = { openAlert, openCase, decorateCell, caseForm, openDrawerShell, facts, section, repBlock, btn, call, toast, icon };

  window.addEventListener("yo:page", (ev) => {
    if (ev.detail === "alerts") loadAlerts();
    if (ev.detail === "cases") { if (!staff()) { location.hash = "#overview"; return; } loadCases(); }
  });
  document.querySelectorAll("#page-alerts .tabs button").forEach((b) => b.addEventListener("click", () => {
    acat = b.dataset.acat;
    document.querySelectorAll("#page-alerts .tabs button").forEach((x) => x.classList.toggle("on", x === b));
    loadAlerts();
  }));
  ["a-lvl", "a-status", "a-supp"].forEach((i) => $(i).addEventListener("change", loadAlerts));
  $("a-group").addEventListener("change", renderAlerts);
  $("a-q").addEventListener("input", renderAlerts);
  $("a-refresh").addEventListener("click", loadAlerts);
  $("a-all").addEventListener("change", () => {
    rowsData.flat().forEach((a) => ($("a-all").checked ? sel.add(a.id) : sel.delete(a.id)));
    renderAlerts();
  });
  $("bulk").addEventListener("click", async (ev) => {
    const b = ev.target.closest("button[data-bulk]");
    if (!b) return;
    const act = b.dataset.bulk;
    if (act === "clear") { sel.clear(); renderAlerts(); return; }
    if (act === "ack" || act === "fp") { await triage([...sel], act); sel.clear(); return; }
    if (act === "case") { caseForm(selectedAlerts()); return; }
    if (act === "link") {
      const id = $("bulk-case").value;
      if (!id) return;
      const r = await call("POST", "/cases/" + id + "/alerts", { alert_ids: [...sel] });
      if (!r || r.error) { toast(r && r.error || tx("err_generic"), true); return; }
      toast("+" + r.linked + " → CASE-" + String(id).padStart(4, "0"));
      sel.clear();
      loadAlerts();
    }
  });
  $("sup-open").addEventListener("click", openSuppressions);
  const setLane = (v) => {
    cf = v;
    csel.clear();
    document.querySelectorAll("#c-tabs button").forEach((x) => x.classList.toggle("on", x.dataset.cf === v));
    loadCases();
  };
  document.querySelectorAll("#c-tabs button").forEach((b) => b.addEventListener("click", () => setLane(b.dataset.cf)));
  document.querySelectorAll("#page-cases [data-goto]").forEach((k) => k.addEventListener("click", () => setLane(k.dataset.goto)));
  $("c-client").addEventListener("change", () => { csel.clear(); loadCases(); });
  $("c-all").addEventListener("change", () => {
    const q = $("c-q").value.trim().toLowerCase();
    clist.filter((c) => !q || [c.ref, c.title, c.assignee, c.source_ip, c.client].filter(Boolean).join(" ").toLowerCase().includes(q))
      .forEach((c) => ($("c-all").checked ? csel.add(c.id) : csel.delete(c.id)));
    renderCases();
  });
  $("c-bulk").addEventListener("click", async (ev) => {
    const b = ev.target.closest("button[data-cb]");
    if (!b) return;
    if (b.dataset.cb === "clear") { csel.clear(); renderCases(); return; }
    b.disabled = true;
    const r = await call("POST", "/cases/bulk", { ids: [...csel], status: b.dataset.cb });
    b.disabled = false;
    if (!r || r.error) { toast(r && r.error || tx("err_generic"), true); return; }
    toast(tx("s_" + b.dataset.cb) + " · " + r.updated.length);
    csel.clear();
    loadCases();
  });
  $("c-q").addEventListener("input", renderCases);
  $("c-refresh").addEventListener("click", loadCases);
  $("c-new").addEventListener("click", () => caseForm([]));
  // overview queue rows open the same alert drawer
  $("rows").addEventListener("click", (ev) => {
    const tr = ev.target.closest("tr[data-idx]");
    if (tr && ovList[tr.dataset.idx]) openAlert(ovList[tr.dataset.idx], null);
  });
  $("rows").addEventListener("keydown", (ev) => {
    const tr = ev.target.closest("tr[data-idx]");
    if (ev.key === "Enter" && tr && ovList[tr.dataset.idx]) openAlert(ovList[tr.dataset.idx], null);
  });
  const setPh = () => { $("c-q").placeholder = tx("search_cases"); };
  $("lang").addEventListener("click", () => { setPh(); if (token) refreshViews(); });
  new MutationObserver(async () => {
    if ($("app-view").classList.contains("hide")) { me = null; sel.clear(); $("c-client").replaceChildren(); return; }
    const r = await call("GET", "/me");
    me = r && !r.error ? r : null;
    if (staff()) loadOpenCases();
  }).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
  $("client").addEventListener("change", () => { sel.clear(); if (staff()) loadOpenCases(); });
  setInterval(() => { if (token && staff() && client()) loadOpenCases(); }, 60000);
  setPh();
  applyLang();
})();

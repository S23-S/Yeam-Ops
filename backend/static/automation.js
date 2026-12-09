// Admin → Automation tab: detection rules, auto-assignment, engine status.
(() => {
  "use strict";
  Object.assign(T.en, {
    t_auto: "Automation", au_title: "Detection & response automation",
    au_flow1: "Wazuh alerts", au_flow2: "Detection rules", au_flow3: "Case (grouped)", au_flow4: "Playbook", au_flow5: "Analyst review",
    au_flow4d: "assign · Telegram · Shuffle", au_flow3d: "one attack = one case",
    au_last: "Engine", au_never: "Not run yet. The yeam-enrich service runs it every 30 seconds.",
    au_scanned: "alerts scanned", au_opened: "opened", au_updated: "updated",
    au_hook_on: "Shuffle case webhook connected", au_hook_off: "Shuffle case webhook not set (optional: SHUFFLE_CASE_WEBHOOK in .env)",
    au_assign: "Auto-assignment", au_rr: "Rotation", au_oncall: "On-call", au_off: "Off",
    au_rr_d: "New cases rotate between analysts allowed to see that client.",
    au_oncall_d: "Every new case goes to one person (falls back to rotation if they can't see the client).",
    au_off_d: "Cases stay unassigned until someone takes them.", au_save: "Save",
    au_rules: "Detection rules", au_7d: "cases in 7 days", au_saved: "Saved", au_readonly: "Only admins can change these settings.",
    ti_title: "Threat-intel feeds", ti_about: "Public lists of malicious IPs, domains and file hashes. Every alert is checked against them, and Wazuh checks Sysmon network and DNS events on the machines themselves. A hit opens a “Threat-intel match” case.",
    ti_ind: "indicators", ti_needkey: "Needs a free abuse.ch Auth-Key (ABUSECH_AUTH_KEY in .env)", ti_wait: "Not downloaded yet",
    ti_refreshed: "updated", ti_every: "refreshed every", ti_sync: "pushed to Wazuh", ti_domains: "domains", ti_refresh: "Refresh feeds now", ti_working: "Downloading and pushing to Wazuh…",
    p_min_level: "Minimum level", p_failures: "Failed logins", p_window_minutes: "Within (minutes)",
    p_min_score: "Minimum AbuseIPDB score", p_paths: "Watched files (comma separated)", p_minutes: "Offline for (minutes)",
    p_ignore_paths: "Ignore completely (known-noisy locations)", p_ignore_modified: "Ignore modifications under (new/deleted files still alert, * wildcards allowed)", p_response: "Response", r_auto: "🛡 Auto-block the source IP", r_rec: "⚖️ Recommend block (analyst decides)", r_none: "Case only (analyst decides)",
    rs_title: "Response & containment", rs_dur: "Block duration",
    rs_about: "Blocks use Wazuh active response (Linux firewall-drop, Windows netsh) on the attacked machine and expire on their own.",
    rs_private: "Allow automatic blocks of private / internal IPs", rs_allow: "Never block (IPs or networks, comma separated)",
    rs_allow_note: "Always protected as well: localhost, the Wazuh manager and every enrolled machine's own IP.",
    rt_title: "Data retention", rt_days: "days", rt_alerts: "Alerts searchable for", rt_logs: "Raw alert logs archived for",
    rt_about: "Older data is deleted automatically so the disk never fills. Searchable alerts power the dashboard, cases and hunting; the compressed raw logs stay on the Wazuh manager for investigations and audits.",
    rt_managed: "alert indices under the policy", rt_oldest: "oldest", rt_ops: "monitoring data kept", rt_maint: "Last weekly clean-up",
    rt_logs_del: "old raw logs deleted", rt_cont: "finished Shuffle job containers removed",
    rt_warn: "A shorter period permanently deletes the older alerts the next time the indexer checks (within a few hours).",
    ph_title: "Platform health", ph_ok: "All systems normal", ph_bad: "Problem detected", ph_checked: "Checked",
    ph_every: "every 5 minutes; admins are alerted on Telegram",
    fb_title: "File integrity baseline", fb_switch: "Watch critical files in real time on every machine",
    fb_about: "One FIM policy for all clients, pushed to every Wazuh agent group. New clients get it automatically within 10 minutes.",
    fb_applying: "Applying to every client group…", fb_groups: "Client groups",
    fb_note: "✓ = applied · ↻ = older version, updating · grey = not applied. Agents restart once to load a change; that restart does not open a case.",
  });
  Object.assign(T.km, {
    t_auto: "ស្វ័យប្រវត្តិកម្ម", au_title: "ការរកឃើញ និងការឆ្លើយតបស្វ័យប្រវត្តិ",
    au_flow1: "ការជូនដំណឹង Wazuh", au_flow2: "ច្បាប់រកឃើញ", au_flow3: "ករណី (ដាក់ជាក្រុម)", au_flow4: "Playbook", au_flow5: "អ្នកវិភាគពិនិត្យ",
    au_flow4d: "ចាត់តាំង · Telegram · Shuffle", au_flow3d: "ការវាយប្រហារមួយ = ករណីមួយ",
    au_last: "ម៉ាស៊ីនរកឃើញ", au_never: "មិនទាន់ដំណើរការ។ សេវា yeam-enrich ដំណើរការរៀងរាល់ ៣០ វិនាទី។",
    au_scanned: "ការជូនដំណឹងបានស្កេន", au_opened: "បានបើក", au_updated: "បានធ្វើបច្ចុប្បន្នភាព",
    au_hook_on: "Shuffle webhook បានភ្ជាប់", au_hook_off: "មិនទាន់កំណត់ Shuffle webhook (ជាជម្រើស)",
    au_assign: "ការចាត់តាំងស្វ័យប្រវត្តិ", au_rr: "វេនគ្នា", au_oncall: "អ្នកប្រចាំការ", au_off: "បិទ",
    au_rr_d: "ករណីថ្មីត្រូវបានចែកវេនគ្នាក្នុងចំណោមអ្នកវិភាគ។",
    au_oncall_d: "ករណីថ្មីទាំងអស់ទៅមនុស្សម្នាក់។",
    au_off_d: "ករណីនៅតែមិនចាត់តាំងរហូតដល់មាននរណាម្នាក់ទទួលយក។", au_save: "រក្សាទុក",
    au_rules: "ច្បាប់រកឃើញ", au_7d: "ករណីក្នុង ៧ ថ្ងៃ", au_saved: "បានរក្សាទុក", au_readonly: "មានតែអ្នកគ្រប់គ្រងទេដែលអាចផ្លាស់ប្តូរ។",
    ti_title: "បញ្ជីគំរាមកំហែង", ti_about: "បញ្ជី IP ដែន និង hash ដែលមានគ្រោះថ្នាក់។ ការជូនដំណឹងទាំងអស់ត្រូវបានពិនិត្យ។",
    ti_ind: "សូចនាករ", ti_needkey: "ត្រូវការ Auth-Key ពី abuse.ch", ti_wait: "មិនទាន់ទាញយក",
    ti_refreshed: "បានធ្វើបច្ចុប្បន្នភាព", ti_every: "ធ្វើបច្ចុប្បន្នភាពរៀងរាល់", ti_sync: "បានបញ្ជូនទៅ Wazuh", ti_domains: "ដែន", ti_refresh: "ធ្វើបច្ចុប្បន្នភាពឥឡូវ", ti_working: "កំពុងទាញយក…",
    p_min_level: "កម្រិតអប្បបរមា", p_failures: "ការចូលបរាជ័យ", p_window_minutes: "ក្នុងរយៈពេល (នាទី)",
    p_min_score: "ពិន្ទុ AbuseIPDB អប្បបរមា", p_paths: "ឯកសារដែលតាមដាន", p_minutes: "ដាច់ក្នុងរយៈពេល (នាទី)",
    p_ignore_paths: "មិនអើពើទាំងស្រុង", p_ignore_modified: "មិនអើពើការកែប្រែក្រោម", p_response: "ការឆ្លើយតប", r_auto: "🛡 បិទ IP ប្រភពដោយស្វ័យប្រវត្តិ", r_rec: "⚖️ ណែនាំឱ្យបិទ (អ្នកវិភាគសម្រេច)", r_none: "តែករណី (អ្នកវិភាគសម្រេច)",
    rs_title: "ការឆ្លើយតប និងការទប់ស្កាត់", rs_dur: "រយៈពេលបិទ",
    rs_about: "ការបិទប្រើ Wazuh active response លើម៉ាស៊ីនដែលរងការវាយប្រហារ ហើយផុតកំណត់ដោយខ្លួនឯង។",
    rs_private: "អនុញ្ញាតឱ្យបិទ IP ឯកជនដោយស្វ័យប្រវត្តិ", rs_allow: "កុំបិទ (IP ឬបណ្តាញ)",
    rs_allow_note: "ការពារជានិច្ច៖ localhost, Wazuh manager និង IP របស់ម៉ាស៊ីនដែលបានចុះឈ្មោះ។",
    fb_title: "គោលការណ៍តាមដានឯកសារ", fb_switch: "តាមដានឯកសារសំខាន់ភ្លាមៗលើម៉ាស៊ីនទាំងអស់",
    fb_about: "គោលការណ៍ FIM តែមួយសម្រាប់អតិថិជនទាំងអស់។ អតិថិជនថ្មីទទួលបានដោយស្វ័យប្រវត្តិក្នុង ១០ នាទី។",
    fb_applying: "កំពុងអនុវត្ត…", fb_groups: "ក្រុមអតិថិជន",
    fb_note: "✓ = បានអនុវត្ត · ↻ = កំពុងធ្វើបច្ចុប្បន្នភាព។",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;
  const SEV = ["low", "medium", "high", "critical"];
  let data = null;

  async function call(method, path, body) {
    try {
      const r = await api(path, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
      let d = null;
      try { d = await r.json(); } catch (e) { /* empty */ }
      return r.ok ? d : { error: d && typeof d.detail === "string" ? d.detail : "Request failed (" + r.status + ")" };
    } catch (e) { return { error: "" }; }
  }

  function since(sec) {
    const d = Math.max(0, Date.now() / 1000 - sec);
    return d < 60 ? Math.round(d) + "s" : d < 3600 ? Math.round(d / 60) + "m" : Math.round(d / 3600) + "h";
  }

  async function load() {
    const d = await call("GET", "/automation");
    if (!d || d.error) { $("au-auto").replaceChildren(el("p", "err", d && d.error || "Failed to load")); return; }
    data = d;
    render();
  }

  function flow() {
    const wrap = el("div", "flow");
    [["au_flow1", null], ["au_flow2", null], ["au_flow3", "au_flow3d"], ["au_flow4", "au_flow4d"], ["au_flow5", null]].forEach(([k, d], i) => {
      if (i) wrap.appendChild(el("span", "flow-arrow", "→"));
      const s = el("div", "flow-step" + (i === 4 ? " human" : ""));
      s.appendChild(el("b", "", tx(k)));
      if (d) s.appendChild(el("small", "", tx(d)));
      wrap.appendChild(s);
    });
    return wrap;
  }

  function render() {
    const root = $("au-auto");
    root.replaceChildren();
    const edit = data.can_edit;

    root.appendChild(healthCard());

    // engine status
    const top = el("div", "card au-top");
    top.appendChild(el("h3", "", tx("au_title")));
    top.appendChild(flow());
    const st = el("div", "au-status");
    const l = data.last_run;
    const dot = el("span", "dot " + (l && Date.now() / 1000 - l.at < 120 ? "up" : "down"));
    st.appendChild(dot);
    st.appendChild(el("span", "", l
      ? tx("au_last") + ": " + since(l.at) + " " + tx("t_ago") + " · " + l.alerts + " " + tx("au_scanned") + " · " +
        l.opened + " " + tx("au_opened") + " · " + l.updated + " " + tx("au_updated") + " · " + l.ms + " ms"
      : tx("au_never")));
    top.appendChild(st);
    top.appendChild(el("div", "muted small", data.shuffle_hook ? "✓ " + tx("au_hook_on") : tx("au_hook_off")));
    if (!edit) top.appendChild(el("p", "note-warn small", tx("au_readonly")));
    root.appendChild(top);

    // assignment
    const as = el("div", "card");
    as.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("au_assign")));
    const seg = el("div", "seg");
    let mode = data.assign.mode;
    const desc = el("p", "muted small");
    const oncall = el("select");
    data.staff.forEach((u) => { const o = el("option", "", u); o.value = u; oncall.appendChild(o); });
    if (data.assign.oncall) oncall.value = data.assign.oncall;
    const sync = () => {
      seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.dataset.m === mode));
      desc.textContent = tx(mode === "round_robin" ? "au_rr_d" : mode === "oncall" ? "au_oncall_d" : "au_off_d");
      oncall.classList.toggle("hide", mode !== "oncall");
    };
    [["round_robin", "au_rr"], ["oncall", "au_oncall"], ["none", "au_off"]].forEach(([m, k]) => {
      const b = el("button", "", tx(k));
      b.type = "button"; b.dataset.m = m; b.disabled = !edit;
      b.addEventListener("click", () => { mode = m; sync(); });
      seg.appendChild(b);
    });
    const row = el("div", "ctl");
    row.append(seg, oncall);
    const msg = el("span", "muted small");
    if (edit) {
      const save = el("button", "primary", tx("au_save"));
      save.type = "button";
      save.addEventListener("click", async () => {
        const r = await call("PUT", "/automation/assign", { mode, oncall: mode === "oncall" ? oncall.value : null });
        msg.textContent = r && !r.error ? tx("au_saved") : (r && r.error) || "";
        msg.className = r && !r.error ? "muted small" : "err";
      });
      row.append(save, msg);
    } else oncall.disabled = true;
    as.append(row, desc);
    root.appendChild(as);
    sync();

    root.appendChild(responseCard(edit));
    root.appendChild(fimCard(edit));
    root.appendChild(intelCard(edit));
    if (edit) root.appendChild(reportsCard());
    root.appendChild(mfaCard(edit));
    root.appendChild(retentionCard(edit));

    // rules
    const head = el("div", "card-head au-rules-head");
    head.appendChild(el("h3", "", tx("au_rules")));
    root.appendChild(head);
    const grid = el("div", "rule-grid");
    data.rules.forEach((r) => grid.appendChild(ruleCard(r, edit)));
    root.appendChild(grid);
  }

  function responseCard(edit) {
    const card = el("div", "card");
    card.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("rs_title")));
    card.appendChild(el("p", "muted small", tx("rs_about")));
    const grid = el("div", "rule-params");
    const dur = el("select");
    [["600", "m10"], ["3600", "h1"], ["86400", "h24"]].forEach(([v, k]) => { const o = el("option", "", T[lang][k] || T.en[k]); o.value = v; dur.appendChild(o); });
    const f1 = el("label", "field"); f1.append(el("span", "", tx("rs_dur")), dur); grid.appendChild(f1);
    const sw = el("label", "switch rs-priv"); const pv = document.createElement("input"); pv.type = "checkbox";
    sw.append(pv, el("span", "", tx("rs_private"))); grid.appendChild(sw);
    const allow = el("textarea"); allow.rows = 2;
    const f2 = el("label", "field wide"); f2.append(el("span", "", tx("rs_allow")), allow); grid.appendChild(f2);
    card.appendChild(grid);
    card.appendChild(el("p", "muted small", tx("rs_allow_note")));
    const msg = el("span", "small");
    [dur, pv, allow].forEach((x) => { x.disabled = !edit; });
    call("GET", "/automation/response").then((d) => {
      if (!d || d.error) return;
      dur.value = String(d.duration); pv.checked = d.auto_private; allow.value = d.allowlist;
    });
    if (edit) {
      const save = el("button", "primary btn-sm", tx("au_save")); save.type = "button";
      save.addEventListener("click", async () => {
        const r = await call("PUT", "/automation/response", { duration: Number(dur.value), auto_private: pv.checked, allowlist: allow.value });
        msg.className = r && !r.error ? "small ok-txt" : "small err";
        msg.textContent = r && !r.error ? "✓ " + tx("au_saved") : (r && r.error) || "";
      });
      const row = el("div", "ctl"); row.append(save, msg); card.appendChild(row);
    }
    return card;
  }

  function intelCard(edit) {
    const card = el("div", "card");
    const head = el("div", "card-head"); head.appendChild(el("h3", "", tx("ti_title"))); card.appendChild(head);
    card.appendChild(el("p", "muted small", tx("ti_about")));
    const body = el("div", "ti-feeds"); card.appendChild(body);
    const foot = el("p", "muted small"); card.appendChild(foot);
    const render = (d) => {
      body.replaceChildren();
      d.feeds.forEach((f) => {
        const r = el("div", "ti-feed");
        const st = f.ok === true ? "up" : f.ok === false ? "down" : "off";
        r.appendChild(el("span", "dot " + st));
        const t = el("div", "ti-name");
        t.append(el("b", "", f.label), el("span", "muted small", f.about + " (" + f.kinds + ")"));
        r.appendChild(t);
        r.appendChild(el("span", f.ok === false ? "err small" : "muted small", f.ok === true ? f.count.toLocaleString() + " " + tx("ti_ind")
          : f.error || (f.needs_key && !f.key_set ? tx("ti_needkey") : tx("ti_wait"))));
        body.appendChild(r);
      });
      const s = d.wazuh_sync;
      foot.textContent = d.total.toLocaleString() + " " + tx("ti_ind") + " · " + (d.last_refresh ? tx("ti_refreshed") + " " + new Date(d.last_refresh * 1000).toLocaleString() : tx("ti_wait")) +
        " · " + tx("ti_every") + " " + d.refresh_hours + "h" + (s ? " · " + tx("ti_sync") + " " + new Date(s.at * 1000).toLocaleString() + " (" + s.ip + " IPs, " + s.domain + " " + tx("ti_domains") + ")" : "");
    };
    call("GET", "/soc/intel").then((d) => { if (d && !d.error) render(d); });
    if (edit) {
      const msg = el("span", "small");
      const b = el("button", "btn-sec btn-sm", tx("ti_refresh")); b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true; msg.className = "muted small"; msg.textContent = tx("ti_working");
        const d = await call("POST", "/soc/intel/refresh");
        b.disabled = false;
        if (!d || d.error) { msg.className = "small err"; msg.textContent = (d && d.error) || ""; return; }
        msg.className = "small ok-txt"; msg.textContent = "✓ " + tx("au_saved");
        render(d);
      });
      const row = el("div", "ctl"); row.append(b, msg); card.appendChild(row);
    }
    return card;
  }

  // Scheduled PDF reports on Telegram (admin only).
  function reportsCard() {
    const L = (en, km) => (lang === "km" ? km : en);
    const card = el("div", "card");
    card.appendChild(el("div", "card-head")).appendChild(el("h3", "", L("Scheduled reports", "របាយការណ៍តាមកាលវិភាគ")));
    card.appendChild(el("p", "muted small", L(
      "PDF security reports sent on Telegram. Admins get an overview of all clients plus every client's report; analysts get their clients; client users get only their own organisation (client-safe version).",
      "របាយការណ៍ PDF ផ្ញើតាម Telegram។ អ្នកគ្រប់គ្រងទទួលបានទិដ្ឋភាពទូទៅ និងរបាយការណ៍អតិថិជនទាំងអស់ អ្នកវិភាគទទួលបានអតិថិជនរបស់ខ្លួន អ្នកប្រើប្រាស់អតិថិជនទទួលបានតែស្ថាប័នរបស់ខ្លួន។")));
    const body = el("div", "stack"); card.appendChild(body);
    const render = (d) => {
      body.replaceChildren();
      const row = el("div", "ctl");
      const mk = (on, text) => { const sw = el("label", "switch"); const cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = on; sw.append(cb, el("span", "", text)); row.appendChild(sw); return cb; };
      const wk = mk(d.weekly, L("Weekly (Monday " + d.hour + ":00)", "ប្រចាំសប្តាហ៍ (ថ្ងៃច័ន្ទ " + d.hour + ":00)"));
      const mo = mk(d.monthly, L("Monthly (1st, " + d.hour + ":00)", "ប្រចាំខែ (ថ្ងៃទី១ " + d.hour + ":00)"));
      const msg = el("span", "small");
      const save = el("button", "primary btn-sm", tx("au_save")); save.type = "button";
      save.addEventListener("click", async () => {
        save.disabled = true;
        const r = await call("PUT", "/automation/reports", { weekly: wk.checked, monthly: mo.checked });
        save.disabled = false;
        if (r && !r.error) { render(r); return; }
        msg.className = "small err"; msg.textContent = (r && r.error) || "";
      });
      const test = el("button", "btn-sec btn-sm", L("Send me a test now", "ផ្ញើសាកល្បងមកខ្ញុំ")); test.type = "button";
      test.addEventListener("click", async () => {
        test.disabled = true; msg.className = "muted small"; msg.textContent = L("Preparing PDFs…", "កំពុងរៀបចំ PDF…");
        const r = await call("POST", "/automation/reports/send-now?period=weekly&target=me");
        test.disabled = false;
        if (!r || r.error) { msg.className = "small err"; msg.textContent = (r && r.error) || ""; return; }
        msg.className = "small ok-txt"; msg.textContent = "✓ " + r.sent + " PDF(s) " + L("sent to your Telegram", "បានផ្ញើទៅ Telegram");
      });
      row.append(save, test, msg);
      body.appendChild(row);
      const who = d.recipients.length ? d.recipients.map((r) => r.user + " (" + r.role + ")").join(", ") : L("nobody has linked Telegram yet", "មិនទាន់មាននរណាភ្ជាប់ Telegram");
      body.appendChild(el("p", "muted small", L("Recipients (linked Telegram): ", "អ្នកទទួល (បានភ្ជាប់ Telegram)៖ ") + who +
        L(" · Anyone can also type /report to the bot.", " · អាចវាយ /report ទៅ bot ផងដែរ។")));
    };
    call("GET", "/automation/reports").then((d) => { if (d && !d.error) render(d); });
    return card;
  }

  function healthCard() {
    const card = el("div", "card health");
    const head = el("div", "card-head"); head.appendChild(el("h3", "", T[lang].ph_title || "Platform health"));
    card.appendChild(head);
    const body = el("div", "health-grid"); card.appendChild(body);
    const foot = el("p", "muted small"); card.appendChild(foot);
    call("GET", "/automation/health").then((d) => {
      if (!d || d.error) { body.appendChild(el("p", "err", (d && d.error) || "")); return; }
      const w = d.watchdog;
      if (!w) { body.appendChild(el("p", "muted small", "Watchdog has not run yet.")); return; }
      const allOk = Object.values(w.checks).every((c) => c.ok);
      head.appendChild(el("span", "chip " + (allOk ? "resp-blocked" : "resp-fail"), allOk ? "✓ " + (T[lang].ph_ok || "All systems normal") : "⚠ " + (T[lang].ph_bad || "Problem detected")));
      Object.entries(w.checks).forEach(([name, c]) => {
        const r = el("div", "hc-row");
        r.append(el("span", "dot " + (c.ok ? "up" : "down")), el("b", "", name), el("span", "muted small", c.detail));
        body.appendChild(r);
      });
      const age = Math.round((Date.now() / 1000 - w.at) / 60);
      const b = d.backup;
      foot.textContent = (T[lang].ph_checked || "Checked") + " " + age + " min ago · " + (T[lang].ph_every || "every 5 minutes, admins are alerted on Telegram") +
        (b && b.ok ? " · Last backup " + new Date(b.at * 1000).toLocaleString() + " (" + Math.round(b.bytes / 1024) + " KB, " + b.kept + " kept)" : "");
    });
    return card;
  }

  function retentionCard(edit) {
    const card = el("div", "card");
    card.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("rt_title")));
    card.appendChild(el("p", "muted small", tx("rt_about")));
    const body = el("div", "stack"); card.appendChild(body);
    const render = (d) => {
      body.replaceChildren();
      const grid = el("div", "rule-params");
      const sel = (label, choices, value) => {
        const f = el("label", "field"); f.appendChild(el("span", "", label));
        const s = el("select"); choices.forEach((c) => { const o = el("option", "", c + " " + tx("rt_days")); o.value = c; s.appendChild(o); });
        s.value = String(value); s.disabled = !edit; f.appendChild(s); grid.appendChild(f); return s;
      };
      const al = sel(tx("rt_alerts"), d.alert_choices, d.alerts_days);
      const lg = sel(tx("rt_logs"), d.log_choices, d.logs_days);
      body.appendChild(grid);
      const st = d.status || {};
      body.appendChild(el("p", "small", st.error ? "⚠ " + st.error :
        "✓ " + st.managed + "/" + st.alert_indices + " " + tx("rt_managed") + (st.oldest_days != null ? " · " + tx("rt_oldest") + " " + Math.round(st.oldest_days) + " " + tx("rt_days") : "") +
        " · " + tx("rt_ops") + " " + d.ops_days + " " + tx("rt_days")));
      if (d.maintenance) body.appendChild(el("p", "muted small", tx("rt_maint") + " " + new Date(d.maintenance.at * 1000).toLocaleString() + ": " +
        d.maintenance.raw_logs_deleted + " " + tx("rt_logs_del") + ", " + d.maintenance.containers_removed + " " + tx("rt_cont") + ", disk " + d.maintenance.disk_percent + "%"));
      if (edit) {
        const warn = el("p", "note-warn small hide", tx("rt_warn"));
        const row = el("div", "ctl"); const msg = el("span", "small");
        const save = el("button", "primary btn-sm", tx("au_save")); save.type = "button";
        al.addEventListener("change", () => warn.classList.toggle("hide", Number(al.value) >= d.alerts_days));
        save.addEventListener("click", async () => {
          save.disabled = true;
          const r = await call("PUT", "/automation/retention", { alerts_days: Number(al.value), logs_days: Number(lg.value) });
          save.disabled = false;
          if (r && !r.error) { render(r); return; }
          msg.className = "small err"; msg.textContent = (r && r.error) || "";
        });
        row.append(save, msg); body.append(warn, row);
      }
    };
    call("GET", "/automation/retention").then((d) => { if (d && !d.error) render(d); else body.appendChild(el("p", "err", (d && d.error) || "")); });
    return card;
  }

  function mfaCard(edit) {
    const card = el("div", "card");
    card.appendChild(el("div", "card-head")).appendChild(el("h3", "", T[lang].ms_title || "Login security"));
    card.appendChild(el("p", "muted small", T[lang].ms_about || T.en.ms_about));
    const body = el("div", "stack");
    card.appendChild(body);
    const render = (d) => {
      body.replaceChildren();
      const row = el("div", "ctl");
      const sw = el("label", "switch"); const cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = d.required;
      const mine = d.staff.find((u) => u.username === ($("who").textContent.split(" ")[0] || ""));
      cb.disabled = !edit;
      sw.append(cb, el("span", "", T[lang].ms_switch || T.en.ms_switch));
      row.appendChild(sw);
      const msg = el("span", "small");
      if (edit) {
        const save = el("button", "primary btn-sm", tx("au_save")); save.type = "button";
        save.addEventListener("click", async () => {
          save.disabled = true;
          const r = await call("PUT", "/automation/mfa", { required: cb.checked });
          save.disabled = false;
          if (r && !r.error) { render(r); return; }
          msg.className = "small err"; msg.textContent = (r && r.error) || "";
        });
        row.append(save, msg);
      }
      body.appendChild(row);
      if (edit && mine && !mine.mfa) body.appendChild(el("p", "note-warn small", T[lang].ms_need_own || T.en.ms_need_own));
      const tags = el("div", "tags");
      d.staff.forEach((u) => tags.appendChild(el("span", "chip " + (u.mfa ? "resp-blocked" : "resp-rec"), (u.mfa ? "✓ " : "✗ ") + u.username + " · " + u.role)));
      body.appendChild(tags);
      body.appendChild(el("p", "muted small", d.encrypted ? "🔐 " + (T[lang].ms_enc_on || T.en.ms_enc_on) : "⚠️ " + (T[lang].ms_enc_off || T.en.ms_enc_off)));
    };
    call("GET", "/automation/mfa").then((d) => { if (d && !d.error) render(d); });
    return card;
  }

  function fimCard(edit) {
    const card = el("div", "card");
    card.appendChild(el("div", "card-head")).appendChild(el("h3", "", tx("fb_title")));
    card.appendChild(el("p", "muted small", tx("fb_about")));
    const body = el("div", "stack");
    card.appendChild(body);
    const render = (d) => {
      body.replaceChildren();
      const row = el("div", "ctl");
      const sw = el("label", "switch"); const cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = d.enabled; cb.disabled = !edit;
      sw.append(cb, el("span", "", tx("fb_switch")));
      row.appendChild(sw);
      const msg = el("span", "small");
      if (edit) {
        const save = el("button", "primary btn-sm", tx("au_save")); save.type = "button";
        save.addEventListener("click", async () => {
          save.disabled = true; msg.className = "muted small"; msg.textContent = tx("fb_applying");
          const r = await call("PUT", "/automation/fim", { enabled: cb.checked });
          save.disabled = false;
          if (r && !r.error) render(r); else { msg.className = "small err"; msg.textContent = (r && r.error) || ""; }
        });
        row.append(save, msg);
      }
      body.appendChild(row);
      const paths = el("div", "fb-paths");
      [["Linux", d.paths.linux], ["Windows", d.paths.windows]].forEach(([os, list]) => {
        const col = el("div"); col.appendChild(el("b", "small", os));
        const ul = el("ul", "mini-list"); list.forEach((p) => ul.appendChild(el("li", "", p))); col.appendChild(ul);
        paths.appendChild(col);
      });
      body.appendChild(paths);
      const st = el("div", "tags");
      d.groups.forEach((g) => st.appendChild(el("span", "chip " + (g.applied ? "resp-blocked" : g.outdated ? "resp-rec" : "rep-int"),
        (g.applied ? "✓ " : g.outdated ? "↻ " : "") + g.group)));
      body.appendChild(el("b", "small", tx("fb_groups")));
      body.appendChild(st);
      body.appendChild(el("p", "muted small", tx("fb_note")));
    };
    call("GET", "/automation/fim").then((d) => { if (d && !d.error) render(d); });
    return card;
  }

  function ruleCard(r, edit) {
    const card = el("div", "card rule" + (r.enabled ? "" : " off"));
    const top = el("div", "rule-top");
    const sw = el("label", "switch");
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.checked = r.enabled; cb.disabled = !edit;
    cb.setAttribute("aria-label", r.label);
    sw.appendChild(cb);
    top.appendChild(sw);
    top.appendChild(el("b", "", r.label));
    const sev = el("select");
    SEV.forEach((s) => { const o = el("option", "", T[lang]["sev_" + s] || s); o.value = s; sev.appendChild(o); });
    sev.value = r.severity; sev.disabled = !edit;
    sev.setAttribute("aria-label", "Severity");
    sev.className = "sev-sel sev-" + r.severity;
    top.appendChild(sev);
    card.appendChild(top);
    card.appendChild(el("p", "muted small", r.about));
    const inputs = {};
    const keys = Object.keys(r.params);
    if (keys.length) {
      const pg = el("div", "rule-params");
      keys.forEach((k) => {
        const f = el("label", "field" + (k === "paths" || k === "response" || k === "ignore_modified" || k === "ignore_paths" ? " wide" : ""));
        f.appendChild(el("span", "", tx("p_" + k)));
        if (k === "response") {
          const s = el("select", "resp-sel");
          [["auto", "r_auto"], ["recommend", "r_rec"], ["none", "r_none"]].forEach(([v, key]) => { const o = el("option", "", tx(key)); o.value = v; s.appendChild(o); });
          s.value = r.params[k]; s.disabled = !edit;
          inputs[k] = s;
          f.appendChild(s);
          pg.appendChild(f);
          return;
        }
        const i = el("input");
        if (typeof r.defaults[k] === "number") { i.type = "number"; i.min = 1; }
        i.value = r.params[k];
        i.disabled = !edit;
        inputs[k] = i;
        f.appendChild(i);
        pg.appendChild(f);
      });
      card.appendChild(pg);
    }
    const foot = el("div", "rule-foot");
    foot.appendChild(el("span", "muted small", r.cases_7d + " " + tx("au_7d")));
    const msg = el("span", "small");
    foot.appendChild(msg);
    if (edit) {
      const save = el("button", "btn-sec btn-sm hide", tx("au_save"));
      save.type = "button";
      const dirty = () => save.classList.remove("hide");
      [cb, sev].forEach((x) => x.addEventListener("change", dirty));
      Object.values(inputs).forEach((x) => { x.addEventListener("input", dirty); x.addEventListener("change", dirty); });
      cb.addEventListener("change", () => card.classList.toggle("off", !cb.checked));
      sev.addEventListener("change", () => { sev.className = "sev-sel sev-" + sev.value; });
      save.addEventListener("click", async () => {
        const params = {};
        Object.entries(inputs).forEach(([k, i]) => { params[k] = i.type === "number" ? Number(i.value) : i.value; });
        save.disabled = true;
        const res = await call("PUT", "/automation/rules/" + r.key, { enabled: cb.checked, severity: sev.value, params });
        save.disabled = false;
        if (res && !res.error) { save.classList.add("hide"); msg.className = "small ok-txt"; msg.textContent = "✓ " + tx("au_saved"); }
        else { msg.className = "small err"; msg.textContent = (res && res.error) || ""; }
      });
      foot.appendChild(save);
    }
    card.appendChild(foot);
    return card;
  }

  document.querySelector('.tabs2 [data-atab="automation"]').addEventListener("click", load);
  $("lang").addEventListener("click", () => { if (data && !$("au-auto").classList.contains("hide")) render(); });
  applyLang();
})();

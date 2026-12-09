// Threat hunting: search every alert of a client by IP, user, file, hash, rule or text.
(() => {
  "use strict";
  Object.assign(T.en, {
    nav_hunt: "Hunt", hu_sub: "Search all alerts: an IP, a username, a file path, a hash, a rule or any text from the log.",
    hu_any: "Anything", hu_user: "User", hu_file: "File path", hu_rule: "Rule / MITRE ID", hu_text: "Description / machine",
    hu_go: "Search", hu_match: "Matched", hu_none: "Nothing found. Try a shorter term, another field, or a longer period.",
    hu_results: "results", hu_try: "Try:", off_for: "for",
  });
  Object.assign(T.km, {
    nav_hunt: "ស្វែងរក", hu_sub: "ស្វែងរកការជូនដំណឹងទាំងអស់៖ IP ឈ្មោះអ្នកប្រើ ផ្លូវឯកសារ hash ច្បាប់ ឬអត្ថបទ។",
    hu_any: "អ្វីក៏បាន", hu_user: "អ្នកប្រើ", hu_file: "ផ្លូវឯកសារ", hu_rule: "ច្បាប់ / MITRE", hu_text: "ពិពណ៌នា / ម៉ាស៊ីន",
    hu_go: "ស្វែងរក", hu_match: "ត្រូវគ្នា", hu_none: "រកមិនឃើញ។", hu_results: "លទ្ធផល", hu_try: "សាកល្បង៖", off_for: "រយៈពេល",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;
  let items = [], filters = {};
  const EX = [["wronguser", "any"], ["Failed password", "any"], ["/etc/cron.d", "file"], ["T1110", "rule"]];

  function examples() {
    const box = $("hu-ex");
    box.replaceChildren(el("span", "muted small", tx("hu_try")));
    EX.forEach(([q, f]) => {
      const b = el("button", "chip chip-new", q); b.type = "button";
      b.addEventListener("click", () => { $("hu-q").value = q; $("hu-field").value = f; filters = {}; run(); });
      box.appendChild(b);
    });
  }

  function matched(a, q) {
    const ql = q.toLowerCase();
    const cands = [a.src_ip, a.fim_path, ...(a.users || []), a.rule_id, ...(a.mitre || [])].filter(Boolean);
    const hit = cands.find((c) => String(c).toLowerCase().includes(ql));
    return hit || (a.users && a.users[0]) || a.src_ip || a.fim_path || "";
  }

  async function run(ev) {
    if (ev) ev.preventDefault();
    const q = $("hu-q").value.trim();
    if (q.length < 2 || !$("client").value) return;
    const p = new URLSearchParams({ q, field: $("hu-field").value, days: $("hu-days").value });
    if (filters.agent) p.set("agent", filters.agent);
    if (filters.rule) p.set("rule_id", filters.rule);
    $("hu-results").classList.remove("hide");
    $("hu-count").textContent = "…";
    let d;
    try {
      const r = await api("/clients/" + encodeURIComponent($("client").value) + "/hunt?" + p);
      d = await r.json();
      if (!r.ok) throw new Error(d.detail || "failed");
    } catch (e) { $("hu-count").textContent = e.message === "expired" ? "" : String(e.message); return; }
    items = d.items;
    $("hu-count").textContent = Number(d.total).toLocaleString() + " " + tx("hu_results") + (d.total > items.length ? " (" + items.length + " shown)" : "");
    // active filters
    const fb = $("hu-filters"); fb.replaceChildren();
    Object.entries(filters).forEach(([k, v]) => {
      const c = el("button", "chip chip-esc", (k === "rule" ? "rule " : "") + v + " ✕"); c.type = "button";
      c.addEventListener("click", () => { delete filters[k]; run(); });
      fb.appendChild(c);
    });
    // facets
    const fc = $("hu-facets"); fc.replaceChildren();
    const facet = (label, list, key, fmtFn) => {
      if (!list.length || filters[key]) return;
      const g = el("div", "facet"); g.appendChild(el("b", "small", label));
      list.forEach((x) => {
        const c = el("button", "chip chip-new", fmtFn(x) + " · " + x.n); c.type = "button";
        c.addEventListener("click", () => { filters[key] = x.key; run(); });
        g.appendChild(c);
      });
      fc.appendChild(g);
    };
    facet(T[lang].agent || "Machine", d.facets.agents, "agent", (x) => x.key);
    facet(T[lang].d_rule || "Rule", d.facets.rules, "rule", (x) => x.key + " " + (x.label || "").slice(0, 34));
    const body = $("hu-rows"); body.replaceChildren();
    $("hu-empty").classList.toggle("hide", items.length > 0);
    $("hu-case").classList.toggle("hide", items.length === 0);
    items.forEach((a) => {
      const tr = el("tr", "click"); tr.tabIndex = 0;
      tr.appendChild(el("td", "t", fixTime(a.time)));
      tr.appendChild(el("td")).appendChild(el("span", "pill " + levelClass(a.level), a.level));
      tr.appendChild(el("td", "nowrap")).appendChild(window.YOent ? YOent("host", a.agent) : el("span", "", a.agent));
      tr.appendChild(el("td", "desc", a.description || ""));
      tr.appendChild(el("td")).appendChild(el("code", "ip", matched(a, q)));
      const open = () => window.YO && YO.openAlert(a, null);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
      body.appendChild(tr);
    });
  }

  $("hu-form").addEventListener("submit", (e) => { filters = {}; run(e); });
  $("hu-days").addEventListener("change", () => { if ($("hu-q").value.trim()) run(); });
  $("hu-case").addEventListener("click", () => { if (window.YO && items.length) YO.caseForm(items.slice(0, 200)); });
  window.addEventListener("yo:page", (ev) => {
    if (ev.detail !== "hunt") return;
    if (document.body.classList.contains("is-client")) { location.hash = "#overview"; return; }
    examples();
    setTimeout(() => $("hu-q").focus(), 50);
  });
  $("client").addEventListener("change", () => { items = []; $("hu-results").classList.add("hide"); });
  const ph = () => { $("hu-q").placeholder = "192.168.1.50 · root · /etc/passwd · sha256 · 5710 · Failed password"; };
  ph();
  $("lang").addEventListener("click", () => { if (location.hash === "#hunt") examples(); });
  applyLang();
})();

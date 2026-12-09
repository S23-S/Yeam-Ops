"use strict";

const T = {
  en: { signin:"Sign in", user:"Username", pass:"Password", go:"Sign in", logout:"Sign out",
    client:"Client", threats:"Threats", posture:"Security posture", all:"All", time:"Time",
    level:"Level", agent:"Agent", desc:"Description", who2:"Account", refresh:"Refresh",
    none:"No alerts", bad:"Incorrect username or password", locked:"Too many attempts. Try again later.",
    noclient:"No clients available", updated:"Updated", last24:"Last 24 hours",
    critical:"Critical (12+)", high:"High (9-11)", medium:"Medium (7-8)", low:"Low (under 7)",
    machines:"Machines", seen:"Last seen", nomachines:"No machines", online:"online",
    st_active:"Online", st_disconnected:"Offline", st_never_connected:"Never connected", st_pending:"Pending",
    lookupip:"Check an IP address", check:"Check", checking:"Checking...",
    risk_low:"Low risk", risk_sus:"Suspicious", risk_bad:"Known bad", reports:"reports",
    lookup_fail:"Lookup failed", lookup_invalid:"Enter a public IP address", lookup_slow:"Still waiting for a result",
    f_isp:"ISP", f_usage:"Usage type", f_domain:"Domain", f_country:"Country", f_reporters:"Distinct reporters", f_last:"Last reported", f_tor:"Tor exit node", yes:"Yes",
    overview:"Security overview", sevmix:"Severity mix", perhour:"Alerts per hour", queue:"Alert queue",
    alerts:"alerts", ago:"24h ago", now:"now",
    tagline:"Standing guard for your business.", sub:"One place to watch, understand and respond." },
  km: { signin:"ចូលប្រើប្រាស់", user:"ឈ្មោះអ្នកប្រើប្រាស់", pass:"ពាក្យសម្ងាត់", go:"ចូល", logout:"ចាកចេញ",
    client:"អតិថិជន", threats:"ការគំរាមកំហែង", posture:"ស្ថានភាពសុវត្ថិភាព", all:"ទាំងអស់", time:"ពេលវេលា",
    level:"កម្រិត", agent:"ភ្នាក់ងារ", desc:"ពិពណ៌នា", who2:"គណនី", refresh:"ផ្ទុកឡើងវិញ",
    none:"គ្មានការជូនដំណឹង", bad:"ឈ្មោះអ្នកប្រើប្រាស់ ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវ",
    locked:"ព្យាយាមច្រើនពេក សូមព្យាយាមម្តងទៀតពេលក្រោយ",
    noclient:"មិនមានអតិថិជនទេ", updated:"ធ្វើបច្ចុប្បន្នភាព", last24:"២៤ ម៉ោងចុងក្រោយ",
    critical:"ធ្ងន់ធ្ងរខ្លាំង (12+)", high:"ខ្ពស់ (9-11)", medium:"មធ្យម (7-8)", low:"ទាប (ក្រោម 7)",
    machines:"ម៉ាស៊ីន", seen:"ឃើញចុងក្រោយ", nomachines:"គ្មានម៉ាស៊ីន", online:"តភ្ជាប់",
    st_active:"តភ្ជាប់", st_disconnected:"ដាច់ការតភ្ជាប់", st_never_connected:"មិនទាន់តភ្ជាប់", st_pending:"កំពុងរង់ចាំ",
    lookupip:"ពិនិត្យអាសយដ្ឋាន IP", check:"ពិនិត្យ", checking:"កំពុងពិនិត្យ...",
    risk_low:"ហានិភ័យទាប", risk_sus:"គួរឱ្យសង្ស័យ", risk_bad:"គ្រោះថ្នាក់ដែលស្គាល់", reports:"របាយការណ៍",
    lookup_fail:"ការពិនិត្យបរាជ័យ", lookup_invalid:"សូមបញ្ចូលអាសយដ្ឋាន IP សាធារណៈ",
    lookup_slow:"នៅតែកំពុងរង់ចាំលទ្ធផល",
    f_isp:"អ្នកផ្តល់សេវាអ៊ីនធឺណិត (ISP)", f_usage:"ប្រភេទការប្រើប្រាស់", f_domain:"ដែន", f_country:"ប្រទេស", f_reporters:"អ្នករាយការណ៍ផ្សេងគ្នា", f_last:"រាយការណ៍ចុងក្រោយ", f_tor:"ថ្នាំង Tor", yes:"បាទ/ចាស",
    overview:"ទិដ្ឋភាពសុវត្ថិភាព", sevmix:"សមាសភាគកម្រិតធ្ងន់ធ្ងរ", perhour:"ការជូនដំណឹងក្នុងមួយម៉ោង",
    queue:"បញ្ជីការជូនដំណឹង", alerts:"ការជូនដំណឹង", ago:"២៤ ម៉ោងមុន", now:"ឥឡូវនេះ",
    tagline:"យាមការពារអាជីវកម្មរបស់អ្នក។", sub:"កន្លែងតែមួយសម្រាប់តាមដាន យល់ និងឆ្លើយតប។" },
};

let lang = "en", token = null, timer = null, cat = "threats";
const $ = (id) => document.getElementById(id);
const t = (k) => T[lang][k] || k;
const NS = "http://www.w3.org/2000/svg";
const COL = { critical:"#e84a3c", high:"#f1814f", medium:"#f8b78a", low:"#fbd9b9" };

function svg(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}
function fixTime(s) {
  return new Date(String(s).replace(/([+-]\d{2})(\d{2})$/, "$1:$2")).toLocaleString();
}
function levelClass(n) { return n >= 12 ? "crit" : n >= 9 ? "high" : n >= 7 ? "med" : "low"; }

function applyLang() {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i]").forEach((e) => { e.textContent = t(e.dataset.i); });
  $("lang").textContent = lang === "en" ? "ខ្មែរ" : "English";
}

async function api(path, opts) {
  const o = opts || {};
  const r = await fetch(path, { ...o, headers: { ...(o.headers || {}), Authorization: "Bearer " + token } });
  if (r.status === 401) { logout(); throw new Error("expired"); }
  return r;
}

let mfaToken = null;
function mfaStep(on) {
  mfaToken = on ? mfaToken : null;
  $("u").closest(".field").classList.toggle("hide", on);
  $("p").closest(".field").classList.toggle("hide", on);
  $("mfa-field").classList.toggle("hide", !on);
  $("mfa-back").classList.toggle("hide", !on);
  $("mfa").value = "";
  const btn = $("login-btn"), label = btn.querySelector("[data-i]");
  btn.classList.remove("busy");
  btn.disabled = false;
  label.dataset.i = on ? "mfa_verify" : "go";
  label.textContent = t(label.dataset.i);
  if (on) setTimeout(() => $("mfa").focus(), 0);
}

async function login(ev) {
  ev.preventDefault();
  $("err").textContent = "";
  if (mfaToken) {
    const r = await fetch("/login/mfa", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mfa_token: mfaToken, code: $("mfa").value.replace(/\s/g, "") }) });
    if (r.status === 429) { $("err").textContent = t("locked"); return; }
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      if (String(d.detail || "").startsWith("Sign-in expired")) { mfaStep(false); $("err").textContent = t("mfa_expired"); return; }
      $("err").textContent = t("mfa_bad"); $("mfa").select(); return;   // error text also clears the busy state
    }
    token = (await r.json()).access_token;
    mfaStep(false);
    saveSession();
    $("p").value = "";
    await start();
    return;
  }
  const body = new URLSearchParams({ username: $("u").value.trim(), password: $("p").value });
  const r = await fetch("/login", { method: "POST", body });
  if (r.status === 429) { $("err").textContent = t("locked"); return; }
  if (!r.ok) { $("err").textContent = t("bad"); return; }
  const d = await r.json();
  if (d.mfa_required) { mfaToken = d.mfa_token; mfaStep(true); $("p").value = ""; return; }
  token = d.access_token;
  saveSession();
  $("p").value = "";
  await start();
}

function saveSession() {
  try { sessionStorage.setItem("yeam-token", token); sessionStorage.setItem("yeam-last", String(Date.now())); } catch (e) { /* storage blocked */ }
}

function logout() {
  token = null;
  try { sessionStorage.removeItem("yeam-token"); sessionStorage.removeItem("yeam-last"); } catch (e) { /* ignore */ }
  clearInterval(timer);
  $("rows").replaceChildren();
  ["app-view", "out", "client-wrap"].forEach((i) => $(i).classList.add("hide"));
  $("who").textContent = "";
  $("login-view").classList.remove("hide");
}

async function start() {
  const me = await (await api("/me")).json();
  if (me.mfa_required && !me.mfa && window.YOenroll) {
    // Two-factor login is required for this role: set it up before anything else opens.
    const ok = await window.YOenroll(me);
    if (!ok) { logout(); return; }
    me.mfa = true;
  }
  const clients = await (await api("/clients")).json();
  const sel = $("client");
  sel.replaceChildren();
  clients.filter((c) => c.name !== "default").forEach((c) => {
    const o = el("option", "", c.display || c.name);
    o.value = c.name;
    sel.appendChild(o);
  });
  document.body.classList.toggle("is-client", me.role === "client");
  $("who").textContent = me.username + " · " + me.role;
  $("login-view").classList.add("hide");
  ["app-view", "out", "client-wrap"].forEach((i) => $(i).classList.remove("hide"));
  await refreshAll();
  clearInterval(timer);
  timer = setInterval(refreshAll, 30000);
}

async function refreshAll() {
  const c = $("client").value;
  if (!c) { render([]); $("status").textContent = t("noclient"); return; }
  const e = encodeURIComponent(c);
  try {
    await Promise.all([loadAlerts(e), loadSummary(e), loadTimeline(e), loadAgents(e)]);
    $("status").textContent = t("updated") + ": " + new Date().toLocaleTimeString();
  } catch (x) { /* session expired: logout() already ran */ }
}

async function loadAlerts(e) {
  const q = new URLSearchParams({ limit: "100", min_level: $("lvl").value, category: cat });
  const r = await api("/clients/" + e + "/alerts?" + q);
  if (r.ok) render(await r.json());
}

let ovList = [];
function render(list) {
  const rows = $("rows");
  rows.replaceChildren();
  ovList = list;
  $("empty").classList.toggle("hide", list.length > 0);
  list.forEach((a, idx) => {
    const tr = el("tr", "click");
    tr.tabIndex = 0;
    tr.dataset.idx = idx;
    tr.appendChild(el("td", "t", fixTime(a.time)));
    const lv = el("td");
    lv.appendChild(el("span", "pill " + levelClass(a.level), a.level));
    tr.appendChild(lv);
    tr.appendChild(el("td", "", a.agent));
    const d = el("td", "", a.description || "");
    if (a.check_result) d.appendChild(el("span", "tag", a.check_result));
    if (window.YO) YO.decorateCell(d, a);
    tr.appendChild(d);
    tr.appendChild(el("td", "col-who", [a.win_subject_user, a.win_target_user].filter(Boolean).join(" → ")));
    rows.appendChild(tr);
  });
}

async function loadSummary(e) {
  const r = await api("/clients/" + e + "/summary?hours=24");
  if (!r.ok) return;
  const s = await r.json();
  ["critical", "high", "medium", "low"].forEach((k) => { $("n-" + k).textContent = s[k]; });
  donut(s);
}

function donut(s) {
  const box = $("donut");
  box.replaceChildren();
  const total = s.critical + s.high + s.medium + s.low;
  const g = svg("svg", { viewBox: "0 0 42 42" }, box);
  svg("circle", { cx: 21, cy: 21, r: 15.915, fill: "none", class: "donut-track", "stroke-width": 4.2 }, g);
  let off = 25;
  if (total > 0) {
    ["critical", "high", "medium", "low"].forEach((k) => {
      const p = (s[k] / total) * 100;
      if (!p) return;
      svg("circle", { cx: 21, cy: 21, r: 15.915, fill: "none", class: "seg-" + k, "stroke-width": 4.2,
        "stroke-dasharray": p + " " + (100 - p), "stroke-dashoffset": off }, g);
      off -= p;
    });
  }
  svg("text", { x: 21, y: 22.5, "text-anchor": "middle", class: "donut-n" }, g).textContent = total;
  svg("text", { x: 21, y: 27, "text-anchor": "middle", class: "donut-l" }, g).textContent = t("alerts");
}

async function loadTimeline(e) {
  const r = await api("/clients/" + e + "/timeline?hours=24");
  if (!r.ok) return;
  const list = await r.json();
  const box = $("bars");
  box.replaceChildren();
  const g = svg("svg", { viewBox: "0 0 240 90", preserveAspectRatio: "none" }, box);
  const max = Math.max(1, ...list.map((x) => x.n));
  const w = 240 / list.length;
  list.forEach((x, i) => {
    const h = Math.max(x.n ? 3 : 1.5, (x.n / max) * 80);
    const cls = !x.n ? "bar bar-zero" : i === list.length - 1 ? "bar bar-now" : "bar";
    const bar = svg("rect", { x: i * w + 1.5, y: 88 - h, width: w - 3, height: h, rx: 1.5, class: cls }, g);
    svg("title", {}, bar).textContent =
      new Date(x.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) + " · " + x.n;
  });
}

async function loadAgents(e) {
  const r = await api("/clients/" + e + "/status");
  if (!r.ok) return;
  const list = await r.json();
  const ul = $("agents");
  ul.replaceChildren();
  $("no-agents").classList.toggle("hide", list.length > 0);
  const up = list.filter((a) => a.status === "active").length;
  $("m-count").textContent = list.length ? up + "/" + list.length + " " + t("online") : "";
  list.forEach((a) => {
    const li = el("li");
    li.appendChild(el("span", "dot " + (a.status === "active" ? "up" : "down")));
    li.appendChild(el("span", "", a.name + " · " + (T[lang]["st_" + a.status] || a.status)));
    li.appendChild(el("small", "", (a.os || "") + (a.last_seen ? " · " + fixTime(a.last_seen) : "")));
    ul.appendChild(li);
  });
}

function countryName(code) {
  if (!code) return null;
  try {
    return new Intl.DisplayNames([lang === "km" ? "km" : "en"], { type: "region" }).of(code) + " (" + code + ")";
  } catch (e) { return code; }
}

function showVerdict(out, ip, d) {
  const k = d.score >= 75 ? "risk_bad" : d.score >= 25 ? "risk_sus" : "risk_low";
  const cls = d.score >= 75 ? "crit" : d.score >= 25 ? "med" : "low";
  const meter = el("div", "meter");
  const bar = el("i");
  bar.style.width = d.score + "%";
  meter.appendChild(bar);
  const facts = el("dl", "facts");
  const add = (label, value) => {
    if (value == null || value === "") return;
    facts.appendChild(el("dt", "", t(label)));
    facts.appendChild(el("dd", "", value));
  };
  add("f_isp", d.isp);
  add("f_usage", d.usage_type);
  add("f_domain", d.domain);
  add("f_country", countryName(d.country));
  add("f_reporters", d.reporters);
  add("f_last", d.last_reported ? fixTime(d.last_reported) : null);
  if (d.is_tor) add("f_tor", t("yes"));
  out.replaceChildren(
    el("div", "verdict-ip", ip),
    el("span", "pill " + cls, t(k)),
    meter,
    el("div", "muted", d.score + "/100 · " + d.reports + " " + t("reports")),
    facts
  );
}

async function lookupIp() {
  const out = $("lookup-out");
  const ip = $("ip").value.trim();
  const c = $("client").value;
  const say = (k) => { out.replaceChildren(el("span", "muted", t(k))); };
  if (!ip || !c) { say("lookup_invalid"); return; }
  say("checking");
  $("lookup-go").disabled = true;
  try {
    const r = await api("/respond/lookup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client: c, ip: ip }),
    });
    if (r.status === 422) { say("lookup_invalid"); return; }
    if (!r.ok) { say("lookup_fail"); return; }
    const id = (await r.json()).request_id;
    for (let i = 0; i < 12; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      const s = await api("/respond/lookup/" + encodeURIComponent(id));
      if (!s.ok) break;
      const d = await s.json();
      if (d.status === "done") { showVerdict(out, ip, d); return; }
    }
    say("lookup_slow");
  } catch (err) {
    if (err.message !== "expired") say("lookup_fail");
  } finally {
    $("lookup-go").disabled = false;
  }
}

$("login-form").addEventListener("submit", login);
$("out").addEventListener("click", logout);   // clicked by the user menu after the confirm dialog (ux.js)
$("refresh").addEventListener("click", refreshAll);
$("lvl").addEventListener("change", refreshAll);
$("client").addEventListener("change", refreshAll);
$("lookup-go").addEventListener("click", lookupIp);
$("ip").addEventListener("keydown", (ev) => { if (ev.key === "Enter") lookupIp(); });
document.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => {
  cat = b.dataset.cat;
  document.querySelectorAll(".seg button").forEach((x) => x.classList.toggle("on", x === b));
  refreshAll();
}));
$("lang").addEventListener("click", () => {
  lang = lang === "en" ? "km" : "en";
  applyLang();
  if (token) refreshAll();
});
applyLang();

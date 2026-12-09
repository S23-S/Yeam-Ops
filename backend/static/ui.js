// UI shell: theme, remembered language, password reveal, sidebar state, extra translations.
(() => {
  "use strict";
  Object.assign(T.en, {
    soc: "Security Operations Center",
    tagline: "Standing guard for your business, day and night.",
    sub: "Monitor threats, understand what happened, and respond, all from one place.",
    f1t: "Around-the-clock detection", f1d: "Every machine watched; related alerts become one incident.",
    f2t: "Respond in one tap", f2d: "Attackers contained automatically, or blocked from your phone.",
    f3t: "Clear reporting", f3d: "SLA tracking and weekly PDF reports for every client.",
    signin: "Welcome back", signin_sub: "Sign in to your Yeam Ops account.", go: "Sign in",
    secure_note: "Protected connection. Activity is audited.",
    nav_monitor: "Monitor", nav_manage: "Manage", collapse: "Collapse",
    lookup_help: "Check whether an IP address has been reported for abuse.",
    machines_sub: "Every enrolled machine, its health and security posture.",
    admin_sub: "Manage clients, users and the audit log.",
    add_client: "Add client", t_users: "Users", t_audit: "Audit log",
    w_s1: "Name", w_s2: "Install", w_s3: "Approve", w_s4: "Login",
    w_create: "Create client", w_update: "Update", w_finish: "Finish", w_login: "Create login",
    w_id_help: "The short id is permanent (lowercase letters, digits, dashes). The display name is what people see and can be changed later.",
    w_secret_warn: "These commands contain the enrollment password. Share them privately, and never paste them into chats or tickets.",
    w_next: "I ran it, wait for the machine →",
    w_wait: "Waiting for the machine to appear. It can take a minute after the install.",
    w_login_help: "Create the first login for this client (role: client, the read-only safe view).",
    th_machine: "Machine", th_clients: "Clients", th_actor: "Actor", th_action: "Action", th_target: "Target", th_detail: "Detail",
    pending_title: "Pending machines waiting for approval", new_user: "New user", role: "Role", create: "Create user",
  });
  Object.assign(T.km, {
    soc: "មជ្ឈមណ្ឌលប្រតិបត្តិការសុវត្ថិភាព",
    tagline: "យាមការពារអាជីវកម្មរបស់អ្នក ទាំងយប់ទាំងថ្ងៃ។",
    sub: "តាមដានការគំរាមកំហែង យល់ពីអ្វីដែលបានកើតឡើង និងឆ្លើយតប ពីកន្លែងតែមួយ។",
    f1t: "ការរកឃើញ ២៤/៧", f1d: "តាមដានគ្រប់ម៉ាស៊ីនជានិច្ច ការជូនដំណឹងដែលពាក់ព័ន្ធក្លាយជាឧប្បត្តិហេតុតែមួយ។",
    f2t: "ឆ្លើយតបភ្លាមៗ", f2d: "បិទអ្នកវាយប្រហារដោយស្វ័យប្រវត្តិ ឬដោយចុចតែម្តងលើទូរស័ព្ទ។",
    f3t: "របាយការណ៍ច្បាស់លាស់", f3d: "តាមដាន SLA និងរបាយការណ៍ PDF ប្រចាំសប្តាហ៍សម្រាប់អតិថិជនគ្រប់រូប។",
    signin: "សូមស្វាគមន៍", signin_sub: "ចូលគណនី Yeam Ops របស់អ្នក។", go: "ចូល",
    secure_note: "ការតភ្ជាប់មានសុវត្ថិភាព។ សកម្មភាពត្រូវបានកត់ត្រា។",
    nav_monitor: "តាមដាន", nav_manage: "គ្រប់គ្រង", collapse: "បង្រួម",
    lookup_help: "ពិនិត្យថាតើអាសយដ្ឋាន IP ត្រូវបានរាយការណ៍ពីការរំលោភបំពានឬទេ។",
    machines_sub: "ម៉ាស៊ីនដែលបានចុះឈ្មោះទាំងអស់ ស្ថានភាព និងសុវត្ថិភាព។",
    admin_sub: "គ្រប់គ្រងអតិថិជន អ្នកប្រើប្រាស់ និងកំណត់ត្រាសកម្មភាព។",
    add_client: "បន្ថែមអតិថិជន", t_users: "អ្នកប្រើប្រាស់", t_audit: "កំណត់ត្រាសកម្មភាព",
    w_s1: "ឈ្មោះ", w_s2: "ដំឡើង", w_s3: "អនុម័ត", w_s4: "គណនី",
    w_create: "បង្កើតអតិថិជន", w_update: "ធ្វើបច្ចុប្បន្នភាព", w_finish: "បញ្ចប់", w_login: "បង្កើតគណនី",
    w_id_help: "លេខសម្គាល់ខ្លីមិនអាចប្តូរបានទេ (អក្សរតូច លេខ និងសញ្ញា -)។ ឈ្មោះបង្ហាញអាចប្តូរបានពេលក្រោយ។",
    w_secret_warn: "ពាក្យបញ្ជាទាំងនេះមានពាក្យសម្ងាត់ចុះឈ្មោះ។ សូមចែករំលែកដោយឯកជន កុំបិទភ្ជាប់ក្នុងការជជែក។",
    w_next: "បានដំណើរការហើយ រង់ចាំម៉ាស៊ីន →",
    w_wait: "កំពុងរង់ចាំម៉ាស៊ីនបង្ហាញ។ វាអាចចំណាយពេលមួយនាទីបន្ទាប់ពីដំឡើង។",
    w_login_help: "បង្កើតគណនីដំបូងសម្រាប់អតិថិជននេះ (តួនាទី៖ client អាចមើលបានតែប៉ុណ្ណោះ)។",
    th_machine: "ម៉ាស៊ីន", th_clients: "អតិថិជន", th_actor: "អ្នកធ្វើ", th_action: "សកម្មភាព", th_target: "គោលដៅ", th_detail: "ព័ត៌មានលម្អិត",
    pending_title: "ម៉ាស៊ីនកំពុងរង់ចាំការអនុម័ត", new_user: "អ្នកប្រើប្រាស់ថ្មី", role: "តួនាទី", create: "បង្កើតអ្នកប្រើប្រាស់",
  });

  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* ignore */ } },
  };

  // Theme
  $("theme").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    store.set("yeam-theme", next);
  });

  // Language: remember choice (other modules listen to the same click and re-render)
  $("lang").addEventListener("click", () => store.set("yeam-lang", lang));
  if (store.get("yeam-lang") === "km" && lang !== "km") $("lang").click();

  // Password reveal
  $("pw-toggle").addEventListener("click", () => {
    const p = $("p");
    const show = p.type === "password";
    p.type = show ? "text" : "password";
    $("pw-toggle").setAttribute("aria-pressed", String(show));
    $("pw-toggle").setAttribute("aria-label", show ? "Hide password" : "Show password");
    p.focus();
  });

  // Login button busy state + clear error while typing
  const btn = $("login-btn");
  $("login-form").addEventListener("submit", () => {
    btn.classList.add("busy");
    btn.disabled = true;
    setTimeout(() => { btn.classList.remove("busy"); btn.disabled = false; }, 8000);
  }, true);
  ["u", "p"].forEach((i) => $(i).addEventListener("input", () => { $("err").textContent = ""; }));
  new MutationObserver(() => {
    if ($("err").textContent) { btn.classList.remove("busy"); btn.disabled = false; }
  }).observe($("err"), { childList: true, characterData: true, subtree: true });

  // App vs login state
  const sync = () => {
    const inApp = !$("app-view").classList.contains("hide");
    document.body.classList.toggle("in-app", inApp);
    if (inApp) { btn.classList.remove("busy"); btn.disabled = false; }
    else { setTimeout(() => $("u").focus(), 0); }
  };
  new MutationObserver(sync).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
  sync();

  // Remember collapsed sidebar
  if (store.get("yeam-nav") === "1") document.body.classList.add("nav-collapsed");
  $("nav-toggle").addEventListener("click", () => {
    store.set("yeam-nav", document.body.classList.contains("nav-collapsed") ? "1" : "0");
  });

  // ---------- Session: survive refresh, sign out when idle ----------
  const IDLE_MS = 30 * 60 * 1000, RENEW_MS = 10 * 60 * 1000;
  let lastAct = Date.now(), lastRenew = Date.now();
  const get = (k) => { try { return sessionStorage.getItem(k); } catch (e) { return null; } };
  const set = (k, v) => { try { sessionStorage.setItem(k, v); } catch (e) { /* ignore */ } };
  const bump = () => {
    if (!token) return;
    const now = Date.now();
    if (now - lastAct > 5000) { lastAct = now; set("yeam-last", String(now)); }
  };
  ["mousedown", "keydown", "wheel", "touchstart", "mousemove"].forEach((e) => window.addEventListener(e, bump, { passive: true }));
  setInterval(async () => {
    if (!token) return;
    const now = Date.now();
    const last = Math.max(lastAct, Number(get("yeam-last") || 0));
    if (now - last > IDLE_MS) {
      logout();
      $("err").textContent = T[lang].idle_out || T.en.idle_out;
      return;
    }
    if (now - lastRenew > RENEW_MS && now - last < RENEW_MS) {
      lastRenew = now;
      try {
        const r = await api("/token/refresh", { method: "POST" });
        if (r.ok) { token = (await r.json()).access_token; set("yeam-token", token); }
      } catch (e) { /* expired: api() already logged out */ }
    }
  }, 30000);
  Object.assign(T.en, { idle_out: "You were signed out after 30 minutes of inactivity." });
  Object.assign(T.km, { idle_out: "អ្នកត្រូវបានចាកចេញ បន្ទាប់ពីគ្មានសកម្មភាព ៣០ នាទី។" });

  // Resume a saved session after a page refresh.
  (async () => {
    const saved = get("yeam-token");
    const last = Number(get("yeam-last") || 0);
    if (saved && Date.now() - last < IDLE_MS) {
      token = saved;
      lastAct = last;
      try { await start(); } catch (e) { logout(); }
    } else if (saved) {
      logout();
      $("err").textContent = T[lang].idle_out || T.en.idle_out;
    }
    document.documentElement.classList.remove("resuming");
  })();

  applyLang();
})();

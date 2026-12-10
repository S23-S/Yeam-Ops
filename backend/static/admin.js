(() => {
  "use strict";
  Object.assign(T.en, { nav_admin: "Admin" });
  Object.assign(T.km, { nav_admin: "គ្រប់គ្រង" });
  let isAdmin = false, names = [], users = [];

  const call = (method, path, body) => api(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });

  const msg = (text) => { $("au-msg").textContent = text || ""; };

  async function act(method, path, body) {
    try {
      const r = await call(method, path, body);
      let d = null;
      try { d = await r.json(); } catch (e) { /* no body */ }
      if (!r.ok) {
        msg(d && typeof d.detail === "string" ? d.detail : "Request failed (" + r.status + ")");
        return null;
      }
      msg("");
      return d === null ? {} : d;
    } catch (e) { return null; }
  }

  function checkboxes(box, selected) {
    box.replaceChildren();
    const lab = el("label", "field");
    lab.appendChild(el("span", "", T[lang].th_clients || "Clients"));
    const s = el("select", "clients-ms");
    s.multiple = true;
    s.setAttribute("aria-label", "Clients");
    s.dataset.placeholder = "Choose clients…";
    names.forEach((n) => { const o = el("option", "", n); o.value = n; o.selected = selected.includes(n); s.appendChild(o); });
    lab.appendChild(s);
    box.appendChild(lab);
    const go = el("button", "linkish small", "Rename or delete clients →");
    go.type = "button";
    go.addEventListener("click", () => { if (window.YOgoClients) window.YOgoClients(); });
    box.appendChild(go);
  }
  const picked = (box) => { const s = box.querySelector("select"); return s ? [...s.selectedOptions].map((o) => o.value) : []; };

  function showSecret(box, label, value) {
    const s = el("div", "secret");
    s.appendChild(el("div", "muted", label));
    s.appendChild(el("code", "", value));
    box.replaceChildren(s);
  }

  async function loadAdmin() {
    const cl = await act("GET", "/clients");
    names = (Array.isArray(cl) ? cl : []).map((c) => c.name).filter((n) => n !== "default");
    checkboxes($("nu-clients"), []);
    const u = await act("GET", "/admin/users");
    users = Array.isArray(u) ? u : [];
    renderUsers();
  }

  function renderUsers() {
    const body = $("au-rows");
    body.replaceChildren();
    users.forEach((u) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      tr.appendChild(el("td", "", u.username));
      tr.appendChild(el("td", "", u.role));
      const st = el("td");
      st.appendChild(el("span", "dot " + (u.active ? "up" : "down")));
      st.appendChild(document.createTextNode(u.active ? "Active" : "Disabled"));
      tr.appendChild(st);
      tr.appendChild(el("td", "", u.role === "admin" ? "all" : u.clients.join(", ")));
      tr.appendChild(el("td", "", u.telegram ? "linked" : "—"));
      tr.appendChild(el("td", u.mfa ? "ok-txt" : "muted", u.mfa ? "✓ on" : "off"));
      tr.addEventListener("click", () => openUser(u));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openUser(u); });
      body.appendChild(tr);
    });
  }

  async function createUser() {
    const role = $("nu-role").value;
    const d = await act("POST", "/admin/users", {
      username: $("nu-name").value.trim(),
      role: role,
      clients: role === "admin" ? [] : picked($("nu-clients")),
    });
    if (!d || !d.password) return;
    $("nu-name").value = "";
    showSecret($("nu-secret"), "Password for " + d.username + " (shown once, share it privately):", d.password);
    loadAdmin();
  }

  function openUser(u) {
    const enc = "/admin/users/" + encodeURIComponent(u.username);
    $("d-title").textContent = u.username;
    const pill = $("d-pill");
    pill.className = "pill low";
    pill.textContent = u.role;
    const body = $("d-body");
    body.replaceChildren();

    const facts = el("dl", "facts");
    [["Status", u.active ? "Active" : "Disabled"],
     ["Clients", u.role === "admin" ? "all" : (u.clients.join(", ") || "none")],
     ["Telegram", u.telegram ? "linked" : "not linked"], ["Two-factor login", u.mfa ? "on" : "off"]].forEach((p) => {
      facts.appendChild(el("dt", "", p[0]));
      facts.appendChild(el("dd", "", p[1]));
    });
    body.appendChild(facts);

    const out = el("div");
    const row = el("div", "ctl");
    const btn = (label, fn) => {
      const b = el("button", "", label);
      b.type = "button";
      b.addEventListener("click", fn);
      row.appendChild(b);
    };
    btn(u.active ? "Disable" : "Enable", async () => {
      const d = await act("PATCH", enc, { active: !u.active });
      if (d && d.username) { await loadAdmin(); openUser(d); }
    });
    btn("Reset password", async () => {
      if (!(await YOconfirm({ title: "Reset the password for " + u.username + "?", text: "Their current password stops working immediately.", ok: "Reset password", danger: true }))) return;
      const d = await act("POST", enc + "/reset-password");
      if (d && d.password) showSecret(out, "New password (shown once):", d.password);
    });
    if (u.mfa) {
      btn("Reset 2FA (lost phone)", async () => {
        if (!(await YOconfirm({ title: "Reset two-factor login for " + u.username + "?", text: "Use this when they lost their phone. They set it up again at their next sign-in.", ok: "Reset 2FA", danger: true }))) return;
        const d = await act("POST", enc + "/reset-2fa");
        if (d) { await loadAdmin(); openUser({ ...u, mfa: false }); }
      });
    }
    if (u.active) {
      btn("Telegram code", async () => {
        const d = await act("POST", enc + "/telegram-code");
        if (d && d.code) showSecret(out, "Valid 15 minutes, one use. In Telegram, send this to the bot:", "/start " + d.code);
      });
    }
    body.appendChild(row);
    body.appendChild(out);

    if (u.role !== "admin") {
      body.appendChild(el("b", "", "Clients"));
      const box = el("div", "tags");
      checkboxes(box, u.clients);
      body.appendChild(box);
      const save = el("button", "primary", "Save clients");
      save.type = "button";
      save.addEventListener("click", async () => {
        const d = await act("PATCH", enc, { clients: picked(box) });
        if (d && d.username) { await loadAdmin(); openUser(d); }
      });
      body.appendChild(save);
    }
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  async function loadAudit() {
    const d = await act("GET", "/admin/audit?limit=200");
    const body = $("ad-rows");
    body.replaceChildren();
    (Array.isArray(d) ? d : []).forEach((r) => {
      const tr = el("tr");
      tr.appendChild(el("td", "t", new Date(r.time * 1000).toLocaleString()));
      tr.appendChild(el("td", "", r.actor));
      tr.appendChild(el("td", "", r.action));
      tr.appendChild(el("td", "", r.target));
      tr.appendChild(el("td", "", r.detail));
      body.appendChild(tr);
    });
  }

  async function whoami() {
    try {
      const me = await (await api("/me")).json();
      isAdmin = me.role === "admin";
    } catch (e) { isAdmin = false; }
    document.body.classList.toggle("is-admin", isAdmin);
    if (!isAdmin && location.hash === "#admin") location.hash = "#overview";
    if (isAdmin && location.hash === "#admin") loadAdmin();
  }

  document.querySelectorAll(".tabs2 button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tabs2 button").forEach((x) => x.classList.toggle("on", x === b));
    const tab = b.dataset.atab;
    $("au-users").classList.toggle("hide", tab !== "users");
    $("au-audit").classList.toggle("hide", tab !== "audit");
    $("au-auto").classList.toggle("hide", tab !== "automation");
    $("wiz-open").classList.toggle("hide", tab !== "users" && tab !== "clients");
    if (tab === "audit") loadAudit(); else if (tab === "users") loadAdmin();
  }));
  $("nu-go").addEventListener("click", createUser);
  $("nu-role").addEventListener("change", () => {
    $("nu-clients").classList.toggle("hide", $("nu-role").value === "admin");
  });
  window.addEventListener("hashchange", () => { if (isAdmin && location.hash === "#admin") loadAdmin(); });
  new MutationObserver(() => {
    if ($("app-view").classList.contains("hide")) {
      isAdmin = false;
      document.body.classList.remove("is-admin");
      $("nu-secret").replaceChildren();
    } else {
      whoami();
    }
  }).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
  applyLang();
})();

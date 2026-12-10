(() => {
  "use strict";
  // Admin → Clients tab: list every client, open one to rename, see machines and logins,
  // get the agent install commands again, or delete it (only when it has no machines).
  Object.assign(T.en, {
    t_clients: "Clients", cl_name: "Client", cl_id: "ID", cl_machines: "Machines", cl_logins: "Logins",
    cl_cases: "Open cases", cl_none: "No clients yet. Use “Add client” to create one.",
  });
  Object.assign(T.km, {
    t_clients: "អតិថិជន", cl_name: "អតិថិជន", cl_id: "លេខសម្គាល់", cl_machines: "ម៉ាស៊ីន", cl_logins: "គណនីចូល",
    cl_cases: "ករណីបើក", cl_none: "មិនទាន់មានអតិថិជន។ ប្រើ “បន្ថែមអតិថិជន” ដើម្បីបង្កើត។",
  });

  const enc = encodeURIComponent;
  let rows = [];

  const msg = (text) => { $("au-msg").textContent = text || ""; };

  async function act(method, path, body, out) {
    try {
      const r = await api(path, {
        method,
        headers: body ? { "Content-Type": "application/json" } : {},
        body: body ? JSON.stringify(body) : undefined,
      });
      let d = null;
      try { d = await r.json(); } catch (e) { /* no body */ }
      if (!r.ok) {
        const text = d && typeof d.detail === "string" ? d.detail : "Request failed (" + r.status + ")";
        if (out) out.textContent = text; else msg(text);
        return null;
      }
      if (out) out.textContent = ""; else msg("");
      return d === null ? {} : d;
    } catch (e) { return null; }
  }

  const visible = () => !$("au-clients").classList.contains("hide") && location.hash === "#admin";

  async function load() {
    let r = null;
    try { r = await api("/admin/clients"); } catch (e) { r = null; }
    if (r && r.ok) {
      const d = await r.json();
      rows = Array.isArray(d) ? d : [];
      $("cl-err").textContent = "";
    } else {
      rows = [];
      $("cl-err").textContent = r && (r.status === 404 || r.status === 405)
        ? "The server has not loaded the client manager yet. Restart the dashboard service (yeam-api), then reload this page."
        : "Could not load the client list. Try again in a moment.";
    }
    render();
  }

  async function deleteClient(c, out) {
    const who = c.logins.length ? " These logins lose access to it (their accounts stay): " + c.logins.join(", ") + "." : "";
    if (!(await YOconfirm({ title: "Delete client " + (c.display || c.name) + "?", text: "This cannot be undone." + who, ok: "Delete client", danger: true }))) return false;
    const d = await act("DELETE", "/admin/clients/" + enc(c.name), null, out);
    if (!d) return false;
    msg("Client " + (c.display || c.name) + " deleted.");
    await load();
    return true;
  }

  function render() {
    const body = $("cl-rows");
    body.replaceChildren();
    $("cl-empty").classList.toggle("hide", rows.length > 0 || $("cl-err").textContent !== "");
    rows.forEach((c) => {
      const tr = el("tr", "click");
      tr.tabIndex = 0;
      const name = el("td");
      name.appendChild(el("b", "", c.display || c.name));
      tr.appendChild(name);
      tr.appendChild(el("td", "muted", c.name));
      const approved = c.machines.filter((m) => m.approved).length;
      const waiting = c.machines.length - approved;
      tr.appendChild(el("td", "", approved + (waiting ? " (+" + waiting + " waiting)" : "")));
      tr.appendChild(el("td", "", c.logins.length ? c.logins.join(", ") : "—"));
      tr.appendChild(el("td", "", String(c.open_cases)));
      const acts = el("td", "cl-acts");
      const edit = el("button", "btn-sec", "Edit");
      edit.type = "button";
      edit.addEventListener("click", (ev) => { ev.stopPropagation(); openClient(c); });
      acts.appendChild(edit);
      const del = el("button", "ghost danger", "Delete");
      del.type = "button";
      if (c.machines.length) {
        del.disabled = true;
        del.title = "Has " + c.machines.length + " machine(s): uninstall or move them first";
      }
      del.addEventListener("click", (ev) => { ev.stopPropagation(); deleteClient(c); });
      acts.appendChild(del);
      tr.appendChild(acts);
      tr.addEventListener("click", () => openClient(c));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openClient(c); });
      body.appendChild(tr);
    });
  }

  function copy(node, btn) {
    const done = () => { btn.textContent = "Copied"; setTimeout(() => { btn.textContent = "Copy"; }, 1500); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(node.textContent).then(done);
      return;
    }
    const range = document.createRange();
    range.selectNodeContents(node);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    try { if (document.execCommand("copy")) done(); } catch (e) { /* select-and-copy by hand */ }
  }

  async function showInstall(c, box, err) {
    const d = await act("GET", "/admin/clients/" + enc(c.name) + "/install", null, err);
    if (!d || !d.windows) return;
    box.replaceChildren();
    [["windows", "Windows · PowerShell as Administrator"], ["linux", "Linux · Terminal"]].forEach(([os, label]) => {
      box.appendChild(el("b", "", label));
      d[os].forEach((cmd, i) => {
        const row = el("div");
        row.appendChild(el("div", "muted small", "Step " + (i + 1)));
        const code = el("div", "codebox", cmd);
        row.appendChild(code);
        const b = el("button", "ghost", "Copy");
        b.type = "button";
        b.addEventListener("click", () => copy(code, b));
        row.appendChild(b);
        box.appendChild(row);
      });
    });
    box.appendChild(el("p", "note-warn small", "These commands contain the enrollment password. Share them privately."));
  }

  function openClient(c) {
    $("d-title").textContent = c.display || c.name;
    const pill = $("d-pill");
    pill.className = "pill low";
    pill.textContent = "client";
    $("d-body").replaceChildren();
    const body = el("div", "cl-drawer");
    $("d-body").appendChild(body);
    const err = el("p", "err");

    const facts = el("dl", "facts");
    [["ID", c.name],
     ["Created", c.created ? new Date(c.created * 1000).toLocaleString() + (c.created_by ? " by " + c.created_by : "") : "—"],
     ["Logins", c.logins.length ? c.logins.join(", ") : "none"],
     ["Open cases", String(c.open_cases)]].forEach((p) => {
      facts.appendChild(el("dt", "", p[0]));
      facts.appendChild(el("dd", "", p[1]));
    });
    body.appendChild(facts);

    // Rename
    body.appendChild(el("h3", "", "Display name"));
    const nameRow = el("div", "ctl");
    const input = el("input");
    input.maxLength = 80;
    input.value = c.display || "";
    input.placeholder = c.name;
    input.setAttribute("aria-label", "Display name");
    nameRow.appendChild(input);
    const save = el("button", "primary", "Save name");
    save.type = "button";
    save.addEventListener("click", async () => {
      const d = await act("PATCH", "/admin/clients/" + enc(c.name), { display_name: input.value.trim() || null }, err);
      if (!d) return;
      await load();
      const fresh = rows.find((r) => r.name === c.name);
      if (fresh) openClient(fresh);
    });
    nameRow.appendChild(save);
    body.appendChild(nameRow);

    // Machines
    body.appendChild(el("h3", "", "Machines"));
    if (!c.machines.length) {
      body.appendChild(el("p", "muted small", "No machines yet. Run the install command on a machine to add it."));
    } else {
      const ul = el("ul");
      c.machines.forEach((m) => {
        ul.appendChild(el("li", "", m.name + " (" + (m.ip || "no IP") + ") · " + (m.status || "unknown")
          + (m.approved ? "" : " · waiting for approval")));
      });
      body.appendChild(ul);
    }
    const instBox = el("div", "stack");
    const inst = el("button", "btn-sec", "Show install commands");
    inst.type = "button";
    inst.addEventListener("click", () => showInstall(c, instBox, err));
    body.appendChild(inst);
    body.appendChild(instBox);

    // Delete
    body.appendChild(el("h3", "", "Delete client"));
    if (c.machines.length) {
      body.appendChild(el("p", "muted small",
        "This client has " + c.machines.length + " machine(s). Uninstall the Wazuh agent or move the machines to another client before deleting it."));
    } else {
      body.appendChild(el("p", "muted small",
        "Removes the client and its agent group. Logins keep their accounts but lose access to this client. Case history stays in the audit trail."));
      const del = el("button", "danger-btn", "Delete client");
      del.type = "button";
      del.addEventListener("click", async () => {
        if (await deleteClient(c, err)) $("d-close").click();
      });
      body.appendChild(del);
    }
    body.appendChild(err);

    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  window.YOgoClients = () => {
    $("d-close").click();
    const b = document.querySelector('.tabs2 button[data-atab="clients"]');
    if (b) b.click();
  };

  document.querySelectorAll(".tabs2 button").forEach((b) => b.addEventListener("click", () => {
    $("au-clients").classList.toggle("hide", b.dataset.atab !== "clients");
    if (b.dataset.atab === "clients") load();
  }));
  window.addEventListener("hashchange", () => { if (visible()) load(); });
  applyLang();
})();

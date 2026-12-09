// Shared UX pieces: styled dropdowns for every <select>, a confirm dialog, the top-bar user menu.
(() => {
  "use strict";
  Object.assign(T.en, {
    um_account: "My account & 2FA", um_signout: "Sign out", so_title: "Sign out of Yeam Ops?",
    so_text: "You will need your password (and 2FA code) to sign in again.", cancel: "Cancel", n_selected: "selected",
    none_selected: "None selected",
  });
  Object.assign(T.km, {
    um_account: "គណនី និង 2FA", um_signout: "ចាកចេញ", so_title: "ចាកចេញពី Yeam Ops?",
    so_text: "អ្នកនឹងត្រូវការពាក្យសម្ងាត់ (និងលេខកូដ 2FA) ដើម្បីចូលម្តងទៀត។", cancel: "បោះបង់", n_selected: "បានជ្រើស",
    none_selected: "មិនទាន់ជ្រើស",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;

  // =============================== Confirm dialog ===============================
  window.YOconfirm = ({ title, text, ok, danger }) => new Promise((resolve) => {
    const back = el("div", "modal-back");
    const box = el("div", "modal");
    box.setAttribute("role", "alertdialog");
    box.setAttribute("aria-modal", "true");
    const h = el("h2", "", title);
    h.id = "modal-title";
    box.setAttribute("aria-labelledby", "modal-title");
    box.append(h);
    if (text) box.appendChild(el("p", "muted", text));
    const row = el("div", "modal-actions");
    const no = el("button", "btn-sec", tx("cancel"));
    const yes = el("button", danger ? "danger-btn" : "primary", ok || "OK");
    no.type = yes.type = "button";
    row.append(no, yes);
    box.appendChild(row);
    back.appendChild(box);
    document.body.appendChild(back);
    const prev = document.activeElement;
    const done = (v) => {
      document.removeEventListener("keydown", key, true);
      back.remove();
      if (prev && prev.focus) prev.focus();
      resolve(v);
    };
    const key = (e) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); done(false); }
      if (e.key === "Tab") {       // keep focus inside the dialog
        e.preventDefault();
        (document.activeElement === yes ? no : yes).focus();
      }
    };
    document.addEventListener("keydown", key, true);
    no.addEventListener("click", () => done(false));
    yes.addEventListener("click", () => done(true));
    back.addEventListener("click", (e) => { if (e.target === back) done(false); });
    yes.focus();
  });

  // =============================== Styled select ===============================
  // Keeps the native <select> (value, change events, forms all still work) and draws a
  // rounded button + popover list over it. Multi-selects get checkboxes.
  let openSel = null;
  const desc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
  Object.defineProperty(HTMLSelectElement.prototype, "value", {
    get() { return desc.get.call(this); },
    set(v) { desc.set.call(this, v); if (this._ysync) this._ysync(); },
    configurable: true,
  });

  function label(sel) {
    if (sel.multiple) {
      const picked = [...sel.options].filter((o) => o.selected);
      if (!picked.length) return sel.dataset.placeholder || tx("none_selected");
      return picked.length <= 2 ? picked.map((o) => o.textContent).join(", ") : picked.length + " " + tx("n_selected");
    }
    const o = sel.options[sel.selectedIndex];
    return o ? o.textContent : "";
  }

  function closeOpen() {
    if (!openSel) return;
    const { list, btn } = openSel;
    list.remove();
    btn.setAttribute("aria-expanded", "false");
    openSel = null;
  }

  function enhance(sel) {
    if (sel._ysync || sel.closest(".ysel")) return;
    const wrap = el("span", "ysel" + (sel.multiple ? " ysel-multi" : ""));
    sel.parentNode.insertBefore(wrap, sel);
    wrap.appendChild(sel);
    const btn = el("button", "ysel-btn");
    btn.type = "button";
    btn.setAttribute("aria-haspopup", "listbox");
    btn.setAttribute("aria-expanded", "false");
    if (sel.getAttribute("aria-label")) btn.setAttribute("aria-label", sel.getAttribute("aria-label"));
    const txt = el("span", "ysel-text");
    const chev = el("span", "ysel-chev");
    chev.setAttribute("aria-hidden", "true");
    btn.append(txt, chev);
    wrap.appendChild(btn);
    const base = wrap.className;
    const copyClasses = () => {
      // "hide" must hide the whole control; other classes become w-<name> hooks for styling
      wrap.className = base + [...sel.classList].filter((c) => c !== "ysel-native")
        .map((c) => (c === "hide" ? " hide" : " w-" + c)).join("");
    };
    copyClasses();
    sel.classList.add("ysel-native");
    sel.tabIndex = -1;
    sel.setAttribute("aria-hidden", "true");
    // a <label> around the select should open our button
    const lab = sel.closest("label");
    if (lab) lab.addEventListener("click", (e) => { if (e.target === lab || e.target.tagName === "SPAN" && !e.target.closest(".ysel")) { e.preventDefault(); btn.focus(); } });

    sel._ysync = () => {
      copyClasses();
      txt.textContent = label(sel);
      btn.disabled = sel.disabled;
      wrap.classList.toggle("is-disabled", sel.disabled);
    };
    sel._ysync();
    new MutationObserver(() => { sel._ysync(); if (openSel && openSel.sel === sel) render(); })
      .observe(sel, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["disabled", "class"] });
    sel.addEventListener("change", () => sel._ysync());

    let list, active = -1;
    const opts = () => [...sel.options].filter((o) => !o.hidden);

    function render() {
      list.replaceChildren();
      opts().forEach((o, i) => {
        const li = el("li", "ysel-opt" + (o.selected ? " on" : "") + (i === active ? " active" : "") + (o.disabled ? " dis" : ""));
        li.setAttribute("role", "option");
        li.setAttribute("aria-selected", String(o.selected));
        li.id = "yso-" + i;
        if (sel.multiple) li.appendChild(el("span", "ysel-box"));
        li.appendChild(el("span", "", o.textContent));
        li.addEventListener("mousedown", (e) => e.preventDefault());
        li.addEventListener("click", () => choose(i));
        list.appendChild(li);
      });
      if (active >= 0) btn.setAttribute("aria-activedescendant", "yso-" + active);
    }

    function place() {
      const r = btn.getBoundingClientRect();
      const below = window.innerHeight - r.bottom;
      list.style.minWidth = r.width + "px";
      list.style.left = Math.min(r.left, window.innerWidth - list.offsetWidth - 8) + "px";
      if (below < 240 && r.top > below) { list.style.top = ""; list.style.bottom = (window.innerHeight - r.top + 6) + "px"; }
      else { list.style.bottom = ""; list.style.top = (r.bottom + 6) + "px"; }
    }

    function open() {
      if (sel.disabled) return;
      closeOpen();
      list = el("ul", "ysel-list");
      list.setAttribute("role", "listbox");
      if (sel.multiple) list.setAttribute("aria-multiselectable", "true");
      document.body.appendChild(list);
      active = Math.max(0, opts().findIndex((o) => o.selected));
      render();
      place();
      btn.setAttribute("aria-expanded", "true");
      openSel = { sel, list, btn };
      const on = list.querySelector(".active");
      if (on) on.scrollIntoView({ block: "nearest" });
    }

    function choose(i) {
      const o = opts()[i];
      if (!o || o.disabled) return;
      if (sel.multiple) { o.selected = !o.selected; active = i; render(); }
      else { desc.set.call(sel, o.value); closeOpen(); btn.focus(); }
      sel._ysync();
      sel.dispatchEvent(new Event("change", { bubbles: true }));
    }

    btn.addEventListener("click", () => (openSel && openSel.sel === sel ? closeOpen() : open()));
    let typed = "", typedAt = 0;
    btn.addEventListener("keydown", (e) => {
      const n = opts().length;
      const isOpen = openSel && openSel.sel === sel;
      if (["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) {
        e.preventDefault();
        if (!isOpen) { open(); return; }
        active = e.key === "Home" ? 0 : e.key === "End" ? n - 1 : (active + (e.key === "ArrowDown" ? 1 : -1) + n) % n;
        render();
        const a = list.querySelector(".active");
        if (a) a.scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        if (isOpen) choose(active); else open();
      } else if (e.key === "Escape" && isOpen) {
        e.preventDefault(); e.stopPropagation(); closeOpen();
      } else if (e.key === "Tab") {
        closeOpen();
      } else if (e.key.length === 1 && isOpen) {         // type to jump
        const now = Date.now();
        typed = (now - typedAt > 700 ? "" : typed) + e.key.toLowerCase();
        typedAt = now;
        const hit = opts().findIndex((o) => o.textContent.toLowerCase().startsWith(typed));
        if (hit >= 0) { active = hit; render(); }
      }
    });
  }

  document.addEventListener("mousedown", (e) => {
    if (openSel && !openSel.list.contains(e.target) && !openSel.btn.contains(e.target)) closeOpen();
  });
  window.addEventListener("resize", closeOpen);
  document.addEventListener("scroll", (e) => { if (openSel && !openSel.list.contains(e.target)) closeOpen(); }, true);

  const scan = (root) => (root.querySelectorAll ? root.querySelectorAll("select") : []).forEach(enhance);
  scan(document);
  new MutationObserver((muts) => muts.forEach((m) => m.addedNodes.forEach((n) => {
    if (n.nodeType !== 1) return;
    if (n.tagName === "SELECT") enhance(n); else scan(n);
  }))).observe(document.body, { childList: true, subtree: true });

  // =============================== User menu ===============================
  const acct = $("acct");
  const menu = el("div", "user-menu hide");
  menu.setAttribute("role", "menu");
  const head = el("div", "um-head");
  const go = (label, cls, fn) => {
    const b = el("button", "um-item " + (cls || ""), label);
    b.type = "button";
    b.setAttribute("role", "menuitem");
    b.addEventListener("click", () => { hideMenu(); fn(); });
    return b;
  };
  const itemAccount = go(tx("um_account"), "", () => window.YOaccount && window.YOaccount());
  const itemOut = go(tx("um_signout"), "danger", async () => {
    if (await YOconfirm({ title: tx("so_title"), text: tx("so_text"), ok: tx("um_signout"), danger: true })) $("out").click();
  });
  menu.append(head, itemAccount, el("div", "um-sep"), itemOut);
  acct.parentNode.appendChild(menu);
  const hideMenu = () => { menu.classList.add("hide"); acct.setAttribute("aria-expanded", "false"); };
  acct.setAttribute("aria-haspopup", "menu");
  acct.setAttribute("aria-expanded", "false");
  acct.addEventListener("click", (e) => {
    e.stopImmediatePropagation();
    const show = menu.classList.contains("hide");
    head.replaceChildren(el("b", "", ($("who").textContent || "").split(" · ")[0]), el("span", "muted small", ($("who").textContent || "").split(" · ")[1] || ""));
    itemAccount.textContent = tx("um_account");
    itemOut.textContent = tx("um_signout");
    menu.classList.toggle("hide", !show);
    acct.setAttribute("aria-expanded", String(show));
    if (show) itemAccount.focus();
  }, true);
  document.addEventListener("mousedown", (e) => { if (!menu.contains(e.target) && !acct.contains(e.target)) hideMenu(); });
  menu.addEventListener("keydown", (e) => {
    const items = [itemAccount, itemOut];
    const i = items.indexOf(document.activeElement);
    if (e.key === "Escape") { hideMenu(); acct.focus(); }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); items[(i + (e.key === "ArrowDown" ? 1 : -1) + 2) % 2].focus(); }
  });

  // language + theme buttons live in the top bar while signed in, top-right on the login page
  const prefs = document.querySelector(".prefs");
  const home = prefs.parentNode;
  const place = () => {
    const inApp = !$("app-view").classList.contains("hide");
    const bar = document.querySelector(".topbar");
    if (inApp && prefs.parentNode !== bar) bar.appendChild(prefs);
    if (!inApp && prefs.parentNode !== home) home.insertBefore(prefs, home.firstChild);
    if (!inApp) hideMenu();
  };
  new MutationObserver(place).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
  place();
  applyLang();
})();

// ---------- drawer: drag the left edge to resize (remembered; double-click resets) ----------
(() => {
  "use strict";
  const drawer = document.getElementById("drawer");
  if (!drawer) return;
  const KEY = "yo_drawer_w";
  const grip = document.createElement("div");
  grip.className = "drawer-grip";
  grip.setAttribute("role", "separator");
  grip.setAttribute("aria-orientation", "vertical");
  grip.title = "Drag to resize · double-click to reset";
  drawer.appendChild(grip);
  const clamp = (w) => Math.round(Math.max(420, Math.min(w, window.innerWidth - 80)));
  const apply = (w) => { if (w) drawer.style.width = clamp(w) + "px"; else drawer.style.removeProperty("width"); };
  const redraw = () => window.dispatchEvent(new Event("resize"));   // charts redraw at the new width
  apply(Number(localStorage.getItem(KEY)) || 0);
  grip.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    grip.setPointerCapture(ev.pointerId);
    document.body.classList.add("resizing");
    const move = (e) => apply(window.innerWidth - e.clientX);
    const up = () => {
      grip.removeEventListener("pointermove", move);
      grip.removeEventListener("pointerup", up);
      grip.removeEventListener("pointercancel", up);
      document.body.classList.remove("resizing");
      localStorage.setItem(KEY, String(parseInt(drawer.style.width, 10) || ""));
      redraw();
    };
    grip.addEventListener("pointermove", move);
    grip.addEventListener("pointerup", up);
    grip.addEventListener("pointercancel", up);
  });
  grip.addEventListener("dblclick", () => { localStorage.removeItem(KEY); apply(0); redraw(); });
  window.addEventListener("resize", () => { const w = Number(localStorage.getItem(KEY)); if (w) apply(w); });
})();

// My account: two-factor login setup, nudge for staff without 2FA.
(() => {
  "use strict";
  Object.assign(T.en, {
    mfa_code: "Authentication code", mfa_hint: "Open your authenticator app and enter the 6-digit code for Yeam Ops.",
    mfa_bad: "That code is wrong or expired. Try the current one.", mfa_expired: "Sign-in took too long. Enter your password again.",
    mfa_back: "← Use a different account", mfa_verify: "Verify", mfa_nudge: "Turn on 2FA",
    acct: "My account", acct_role: "Role", acct_clients: "Clients", acct_all: "All clients",
    tfa: "Two-factor login", tfa_on: "On: a code from your phone is needed at every sign-in.",
    tfa_off: "Off: anyone with your password can sign in.", tfa_why: "Protects your account even if your password leaks. Strongly recommended for admins and analysts.",
    tfa_setup: "Set up two-factor login", tfa_s1: "1. Install an authenticator app (Google Authenticator, Microsoft Authenticator, Authy).",
    tfa_s2: "2. Scan this QR code, or type the key by hand:", tfa_s3: "3. Enter the 6-digit code the app shows:",
    tfa_enable: "Turn on", tfa_done: "Two-factor login is on.", tfa_disable: "Turn off two-factor login",
    tfa_disable_hint: "Enter a current code to turn it off:", tfa_off_done: "Two-factor login is off.",
    enr_title: "Set up two-factor login", enr_sub: "Your organisation requires it for admins and analysts. It takes a minute.",
    enr_cancel: "Sign out", tfa_locked: "Required for your role by your organisation.",
    ms_title: "Login security", ms_switch: "Require two-factor login for admins and analysts",
    ms_about: "Staff without it must set it up at their next sign-in before they can see anything. Client accounts stay optional.",
    ms_need_own: "Turn on two-factor login for your own account first (click your name, top right).",
    ms_enc_on: "2FA secrets are encrypted at rest.", ms_enc_off: "2FA secrets are NOT encrypted (YEAM_DATA_KEY missing).",
  });
  Object.assign(T.km, {
    mfa_code: "លេខកូដផ្ទៀងផ្ទាត់", mfa_hint: "បើកកម្មវិធី authenticator ហើយបញ្ចូលលេខកូដ ៦ ខ្ទង់សម្រាប់ Yeam Ops។",
    mfa_bad: "លេខកូដខុស ឬផុតកំណត់។", mfa_expired: "ការចូលយូរពេក។ សូមបញ្ចូលពាក្យសម្ងាត់ម្តងទៀត។",
    mfa_back: "← ប្រើគណនីផ្សេង", mfa_verify: "ផ្ទៀងផ្ទាត់", mfa_nudge: "បើក 2FA",
    acct: "គណនីរបស់ខ្ញុំ", acct_role: "តួនាទី", acct_clients: "អតិថិជន", acct_all: "អតិថិជនទាំងអស់",
    tfa: "ការចូលពីរជំហាន", tfa_on: "បើក៖ ត្រូវការលេខកូដពីទូរស័ព្ទរាល់ពេលចូល។",
    tfa_off: "បិទ៖ អ្នកណាដែលមានពាក្យសម្ងាត់អាចចូលបាន។", tfa_why: "ការពារគណនីរបស់អ្នក ទោះបីពាក្យសម្ងាត់លេចធ្លាយក៏ដោយ។",
    tfa_setup: "រៀបចំការចូលពីរជំហាន", tfa_s1: "១. ដំឡើងកម្មវិធី authenticator។",
    tfa_s2: "២. ស្កេន QR នេះ ឬវាយសោដោយដៃ៖", tfa_s3: "៣. បញ្ចូលលេខកូដ ៦ ខ្ទង់៖",
    tfa_enable: "បើក", tfa_done: "ការចូលពីរជំហានបានបើក។", tfa_disable: "បិទការចូលពីរជំហាន",
    tfa_disable_hint: "បញ្ចូលលេខកូដបច្ចុប្បន្នដើម្បីបិទ៖", tfa_off_done: "ការចូលពីរជំហានបានបិទ។",
    enr_title: "រៀបចំការចូលពីរជំហាន", enr_sub: "ស្ថាប័នរបស់អ្នកតម្រូវឱ្យមានសម្រាប់អ្នកគ្រប់គ្រង និងអ្នកវិភាគ។",
    enr_cancel: "ចាកចេញ", tfa_locked: "តម្រូវសម្រាប់តួនាទីរបស់អ្នក។",
    ms_title: "សុវត្ថិភាពការចូល", ms_switch: "តម្រូវឱ្យមានការចូលពីរជំហានសម្រាប់អ្នកគ្រប់គ្រង និងអ្នកវិភាគ",
    ms_about: "បុគ្គលិកដែលមិនទាន់មាន ត្រូវរៀបចំនៅពេលចូលបន្ទាប់។", ms_need_own: "សូមបើកការចូលពីរជំហានសម្រាប់គណនីរបស់អ្នកជាមុនសិន។",
    ms_enc_on: "សម្ងាត់ 2FA ត្រូវបានអ៊ិនគ្រីប។", ms_enc_off: "សម្ងាត់ 2FA មិនត្រូវបានអ៊ិនគ្រីប។",
  });
  const tx = (k) => T[lang][k] || T.en[k] || k;
  let me = null;

  async function call(method, path, body) {
    try {
      const r = await api(path, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
      const d = await r.json().catch(() => null);
      return r.ok ? d : { error: (d && d.detail) || "Request failed" };
    } catch (e) { return { error: "" }; }
  }

  async function refreshMe() {
    const d = await call("GET", "/me");
    me = d && !d.error ? d : null;
    const staff = me && me.role !== "client";
    $("mfa-nudge").classList.toggle("hide", !(staff && !me.mfa));
  }

  function codeInput() {
    const i = el("input", "code-in");
    i.inputMode = "numeric"; i.autocomplete = "one-time-code"; i.maxLength = 7; i.placeholder = "123 456";
    return i;
  }

  async function openAccount() {
    await refreshMe();
    if (!me) return;
    $("d-title").textContent = me.username;
    $("d-pill").className = "pill low"; $("d-pill").textContent = me.role;
    $("d-pill").classList.remove("hide");
    $("drawer").classList.remove("wide");
    const body = $("d-body");
    body.replaceChildren();
    const dl = el("dl", "facts");
    [[tx("acct_role"), me.role], [tx("acct_clients"), me.role === "admin" ? tx("acct_all") : (me.clients || []).join(", ") || "—"]]
      .forEach(([k, v]) => { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", v)); });
    body.appendChild(dl);

    const box = el("div", "decide " + (me.mfa ? "decide-contained" : "decide-decision"));
    box.appendChild(el("b", "decide-title", (me.mfa ? "✓ " : "") + tx("tfa")));
    box.appendChild(el("div", "decide-detail", me.mfa ? tx("tfa_on") : tx("tfa_off")));
    const area = el("div", "stack");
    box.appendChild(area);
    const err = el("p", "err");
    if (!me.mfa) {
      box.appendChild(el("p", "muted small", tx("tfa_why")));
      const go = el("button", "primary", tx("tfa_setup")); go.type = "button";
      go.addEventListener("click", async () => {
        go.disabled = true;
        const s = await call("POST", "/me/2fa/setup");
        go.remove();
        if (!s || s.error) { area.appendChild(el("p", "err", (s && s.error) || "")); return; }
        area.appendChild(el("p", "small", tx("tfa_s1")));
        area.appendChild(el("p", "small", tx("tfa_s2")));
        const img = el("img", "qr"); img.src = s.qr; img.alt = "QR code for your authenticator app"; area.appendChild(img);
        area.appendChild(el("code", "secret-key", s.secret.replace(/(.{4})/g, "$1 ").trim()));
        area.appendChild(el("p", "small", tx("tfa_s3")));
        const row = el("div", "ctl"); const ci = codeInput(); const on = el("button", "primary", tx("tfa_enable")); on.type = "button";
        row.append(ci, on); area.append(row, err);
        const submit = async () => {
          on.disabled = true;
          const r = await call("POST", "/me/2fa/enable", { code: ci.value.replace(/\s/g, "") });
          on.disabled = false;
          if (!r || r.error) { err.textContent = (r && r.error) || ""; ci.select(); return; }
          openAccount();
        };
        on.addEventListener("click", submit);
        ci.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
        ci.focus();
      });
      area.appendChild(go);
    } else if (me.mfa_required) {
      area.appendChild(el("p", "small muted", "🔒 " + tx("tfa_locked")));
    } else {
      area.appendChild(el("p", "small muted", tx("tfa_disable_hint")));
      const row = el("div", "ctl"); const ci = codeInput(); const off = el("button", "btn-sec", tx("tfa_disable")); off.type = "button";
      row.append(ci, off); area.append(row, err);
      off.addEventListener("click", async () => {
        off.disabled = true;
        const r = await call("POST", "/me/2fa/disable", { code: ci.value.replace(/\s/g, "") });
        off.disabled = false;
        if (!r || r.error) { err.textContent = (r && r.error) || ""; return; }
        openAccount();
      });
    }
    body.appendChild(box);
    $("scrim").classList.remove("hide");
    $("drawer").classList.remove("hide");
    $("d-close").focus();
  }

  // Forced set-up inside the login card (used by app.js start() when 2FA is required).
  window.YOenroll = (meData) => new Promise((resolve) => {
    const form = $("login-form");
    const kids = [...form.children];
    kids.forEach((k) => k.classList.add("enr-hidden"));
    const box = el("div", "stack enroll");
    box.append(el("h2", "", tx("enr_title")), el("p", "muted", tx("enr_sub")));
    const area = el("div", "stack");
    box.appendChild(area);
    const err = el("p", "err");
    const done = (ok) => { box.remove(); kids.forEach((k) => k.classList.remove("enr-hidden")); resolve(ok); };
    const cancel = el("button", "ghost", tx("enr_cancel")); cancel.type = "button";
    cancel.addEventListener("click", () => done(false));
    form.appendChild(box);
    call("POST", "/me/2fa/setup").then((s) => {
      if (!s || s.error) { area.appendChild(el("p", "err", (s && s.error) || "")); box.appendChild(cancel); return; }
      area.appendChild(el("p", "small", tx("tfa_s1")));
      area.appendChild(el("p", "small", tx("tfa_s2")));
      const img = el("img", "qr"); img.src = s.qr; img.alt = "QR code for your authenticator app"; area.appendChild(img);
      area.appendChild(el("code", "secret-key", s.secret.replace(/(.{4})/g, "$1 ").trim()));
      area.appendChild(el("p", "small", tx("tfa_s3")));
      const row = el("div", "ctl"); const ci = codeInput(); const on = el("button", "primary", tx("tfa_enable")); on.type = "button";
      row.append(ci, on); area.append(row, err);
      const submit = async () => {
        on.disabled = true;
        const r = await call("POST", "/me/2fa/enable", { code: ci.value.replace(/\s/g, "") });
        on.disabled = false;
        if (!r || r.error) { err.textContent = (r && r.error) || ""; ci.select(); return; }
        done(true);
      };
      on.addEventListener("click", submit);
      ci.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } });
      box.appendChild(cancel);
      ci.focus();
    });
  });

  window.YOaccount = openAccount;   // opened from the user menu (ux.js)
  $("mfa-nudge").addEventListener("click", openAccount);
  $("mfa-back").addEventListener("click", () => { mfaStep(false); $("err").textContent = ""; $("u").focus(); });
  new MutationObserver(() => {
    if ($("app-view").classList.contains("hide")) { me = null; $("mfa-nudge").classList.add("hide"); return; }
    refreshMe();
  }).observe($("app-view"), { attributes: true, attributeFilter: ["class"] });
  applyLang();
})();

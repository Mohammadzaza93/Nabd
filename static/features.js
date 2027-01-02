"use strict";
/* Nabd dashboard features split from app.js: command palette, Web Push,
   update check, per-user preferences, user accounts, passkeys.
   Loaded after app.js; shares its global scope (classic scripts). */

/* لوحة الأوامر Ctrl+K: تنقل وإجراءات ببحث فوري */
function paletteCommands(){
  const cmds = [];
  document.querySelectorAll(".views button[data-view]").forEach(b => {
    const label = (b.querySelector("span") || b).textContent.trim();
    cmds.push({label: "فتح: " + label, run: () => setView(b.dataset.view)});
  });
  cmds.push(
    {label: "إضافة جهاز جديد", run: () => openForm(null)},
    {label: "اكتشاف الشبكة", run: () => openNetwork()},
    {label: "فتح الإعدادات", run: () => openSettings()},
    {label: "تحديث البيانات الآن", run: () => load()},
    {label: "تبديل الثيم (فاتح/داكن)", run: () => $("themebtn").click()},
    {label: "Switch language / تبديل اللغة",
     run: () => window.NabdI18n && NabdI18n.toggle()},
    {label: "نسخة احتياطية الآن",
     run: async () => { try { await postJSON("/api/db/backup", {}); } catch(e){} }},
    {label: "تثبيت تطبيق الجوال", run: () => location.assign("/app")},
    {label: "اختصارات لوحة المفاتيح",
     run: () => { const d = $("shortcuts"); if (d && !d.open) d.showModal(); }},
    {label: "جرّب الديمو", run: () => location.assign("/demo")},
  );
  return cmds;
}
let paletteItems = [], paletteIndex = 0;
function renderPalette(){
  const q = $("palette-q").value.trim().toLowerCase();
  const list = $("palette-list");
  paletteItems = paletteCommands().filter(c => {
    if (!q) return true;
    const en = window.NabdI18n ? NabdI18n.t(c.label) : c.label;
    return c.label.toLowerCase().includes(q) || en.toLowerCase().includes(q);
  });
  paletteIndex = 0;
  list.replaceChildren();
  paletteItems.forEach((c, i) => {
    const b = mk("button", "palette-item" + (i === 0 ? " active" : ""), c.label);
    b.type = "button"; b.setAttribute("role", "option");
    b.addEventListener("click", () => runPalette(i));
    list.appendChild(b);
  });
  if (!paletteItems.length)
    list.appendChild(mk("div", "hint", "لا أوامر مطابقة"));
}
function runPalette(i){
  const c = paletteItems[i];
  $("palette").close();
  if (c) c.run();
}
function openPalette(){
  const dlg = $("palette");
  if (!dlg) return;
  if (!dlg.open) dlg.showModal();
  $("palette-q").value = "";
  renderPalette();
  $("palette-q").focus();
}
if ($("palette-q")){
  $("palette-q").addEventListener("input", renderPalette);
  $("palette-q").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp"){
      e.preventDefault();
      paletteIndex = Math.max(0, Math.min(paletteItems.length - 1,
        paletteIndex + (e.key === "ArrowDown" ? 1 : -1)));
      document.querySelectorAll(".palette-item").forEach((el, i) =>
        el.classList.toggle("active", i === paletteIndex));
    } else if (e.key === "Enter"){
      e.preventDefault(); runPalette(paletteIndex);
    }
  });
}

// MFA

/* Web Push: اشتراك هذا الجهاز في تنبيهات المتصفح */
function pushMsg(t, cls){ msg("push-msg", t, cls); }
function urlB64ToBytes(s){
  const pad = "=".repeat((4 - s.length % 4) % 4);
  const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function pushRegistration(){
  if (!("serviceWorker" in navigator) || !("PushManager" in window))
    throw new Error("المتصفح لا يدعم إشعارات Push");
  return navigator.serviceWorker.ready;
}
if ($("push-enable")) $("push-enable").addEventListener("click", async () => {
  try {
    const perm = await Notification.requestPermission();
    if (perm !== "granted") throw new Error("لم يُمنح إذن الإشعارات");
    const reg = await pushRegistration();
    const {key} = await fetch("/api/push/key").then(r => r.json());
    const sub = await reg.pushManager.subscribe({
      userVisibleOnly: true, applicationServerKey: urlB64ToBytes(key)});
    await postJSON("/api/push/subscribe", sub.toJSON());
    pushMsg("فُعّلت إشعارات هذا الجهاز ✓", "ok");
  } catch(e){ pushMsg(e.message, "err"); }
});
if ($("push-disable")) $("push-disable").addEventListener("click", async () => {
  try {
    const reg = await pushRegistration();
    const sub = await reg.pushManager.getSubscription();
    if (sub){
      await postJSON("/api/push/unsubscribe", {endpoint: sub.endpoint});
      await sub.unsubscribe();
    }
    pushMsg("أُوقفت إشعارات هذا الجهاز", "ok");
  } catch(e){ pushMsg(e.message, "err"); }
});
if ($("push-test")) $("push-test").addEventListener("click", async () => {
  try {
    const j = await postJSON("/api/push/test", {});
    pushMsg(j.ok ? "أُرسل الاختبار إلى " + j.sent + " جهاز" :
      "لا أجهزة مشتركة بعد — فعّل الإشعارات أولاً", j.ok ? "ok" : "err");
  } catch(e){ pushMsg(e.message, "err"); }
});

/* فحص التحديثات من الإعدادات */
if ($("update-check")) $("update-check").addEventListener("click", async () => {
  msg("update-msg", "جارٍ الفحص…");
  try {
    const j = await fetch("/api/update-check").then(r => r.json());
    if ($("about-version"))
      $("about-version").textContent = "الإصدار الحالي: " + j.current;
    if (j.update_available)
      msg("update-msg", "يتوفر إصدار جديد: " + j.latest + " — " + j.url, "ok");
    else if (j.latest)
      msg("update-msg", "أنت على أحدث إصدار (" + j.current + ")", "ok");
    else
      msg("update-msg", "تعذر الوصول إلى GitHub للتحقق من التحديثات", "err");
  } catch(e){ msg("update-msg", e.message, "err"); }
});

/* تفضيلات الدور على الخادم: اللغة والثيم يتبعان المستخدم عبر الأجهزة */
let prefsLoaded = false;
async function loadServerPrefs(){
  try {
    const j = await fetch("/api/prefs").then(r => r.json());
    prefsLoaded = true;
    if (j.theme && document.documentElement.dataset.theme !== j.theme){
      document.documentElement.dataset.theme = j.theme;
      try { localStorage.setItem("nabd.theme", j.theme); } catch(e){}
    }
    if (j.language && window.NabdI18n && NabdI18n.lang !== j.language)
      NabdI18n.setLang(j.language);
    if (j.accent){
      const accent = j.accent === "blue" ? "" : j.accent;
      if (accent) document.documentElement.dataset.accent = accent;
      else delete document.documentElement.dataset.accent;
      try {
        if (accent) localStorage.setItem("nabd.accent", accent);
        else localStorage.removeItem("nabd.accent");
      } catch(e){}
      document.querySelectorAll(".accent-dot").forEach(d =>
        d.classList.toggle("active", d.dataset.accent === accent));
    }
  } catch(e){}
}
function saveServerPrefs(patch){
  if (!prefsLoaded) return;
  fetch("/api/prefs", {method: "PUT",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(patch)}).catch(() => {});
}
document.addEventListener("nabd:langchange", (e) =>
  saveServerPrefs({language: e.detail.lang}));
if ($("themebtn")) $("themebtn").addEventListener("click", () =>
  saveServerPrefs({theme: document.documentElement.dataset.theme}));
loadServerPrefs();

/* حسابات المستخدمين (للمدير) */
async function loadUsers(){
  const box = $("users-list"); if (!box) return;
  try {
    const j = await fetch("/api/users").then(r => r.json());
    box.textContent = "";
    if (!j.users || !j.users.length){
      box.textContent = "لا حسابات بعد — الدخول بكلمة مرور الدور فقط.";
      return;
    }
    for (const u of j.users){
      const row = document.createElement("div");
      row.className = "row-flex";
      const label = document.createElement("span");
      label.textContent = u.username + " — " + u.role +
        (j.me === u.username ? " (أنت)" : "");
      const del = document.createElement("button");
      del.type = "button"; del.className = "btn mini ghost";
      del.textContent = "حذف";
      del.addEventListener("click", async () => {
        if (!confirm("حذف حساب " + u.username + "؟")) return;
        await fetch("/api/users/" + encodeURIComponent(u.username),
                    {method: "DELETE"});
        loadUsers();
      });
      row.append(label, del); box.append(row);
    }
  } catch(e){}
}
if ($("user-add")) $("user-add").addEventListener("click", async () => {
  const msg = $("users-msg");
  const r = await fetch("/api/users", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({username: $("user-name").value.trim(),
      password: $("user-pass").value, role: $("user-role").value})});
  const j = await r.json().catch(() => ({}));
  msg.hidden = false;
  msg.textContent = r.ok ? "أُضيف المستخدم." : (j.error || "تعذّرت الإضافة");
  if (r.ok){ $("user-name").value = ""; $("user-pass").value = ""; loadUsers(); }
});
loadUsers();

/* تسجيل مفتاح مرور للحساب الحالي */
function pkB64ToBytes(s){const b=atob(s.replace(/-/g,"+").replace(/_/g,"/"));const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
function pkBytesToB64(buf){let s="";for(const b of new Uint8Array(buf))s+=String.fromCharCode(b);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
if ($("passkey-add")) $("passkey-add").addEventListener("click", async () => {
  const msg = $("users-msg"); msg.hidden = false; msg.textContent = "";
  try {
    const opts = await fetch("/api/passkeys/register/options", {method:"POST",
      headers:{"Content-Type":"application/json"}, body:"{}"}).then(r => r.json());
    if (!opts.challenge) throw new Error(opts.error || "");
    opts.challenge = pkB64ToBytes(opts.challenge);
    opts.user.id = pkB64ToBytes(opts.user.id);
    const cred = await navigator.credentials.create({publicKey: opts});
    const r = await fetch("/api/passkeys/register/verify", {method:"POST",
      headers:{"Content-Type":"application/json"},
      body: JSON.stringify({
        attestationObject: pkBytesToB64(cred.response.attestationObject),
        clientDataJSON: pkBytesToB64(cred.response.clientDataJSON)})});
    const j = await r.json().catch(() => ({}));
    msg.textContent = r.ok ? "سُجّل مفتاح المرور — يمكنك الدخول به من صفحة الدخول."
                           : (j.error || "تعذر تسجيل المفتاح");
    if (r.ok) loadUsers();
  } catch(e){ msg.textContent = e.message || "تعذر تسجيل المفتاح"; }
});

/* بحث الإعدادات وتنقّل سريع بين أقسامها */
(function settingsSearch(){
  const input = document.getElementById("s-search");
  const jump = document.getElementById("s-jump");
  const form = document.getElementById("settings-form");
  if (!input || !jump || !form) return;
  const sections = [...form.querySelectorAll(".sect")];
  sections.forEach((sect, i) => {
    const title = sect.querySelector("h4");
    if (!title) return;
    sect.id = sect.id || ("s-sect-" + i);
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "s-chip";
    chip.textContent = title.textContent.trim();
    chip.addEventListener("click", () => {
      input.value = "";
      filter("");
      sect.scrollIntoView({behavior: "smooth", block: "start"});
    });
    jump.appendChild(chip);
  });
  function filter(q){
    const needle = q.trim().toLowerCase();
    let visible = 0;
    for (const sect of sections){
      const show = !needle || sect.textContent.toLowerCase().includes(needle);
      sect.hidden = !show;
      if (show) visible++;
    }
    const none = document.getElementById("s-noresults");
    if (none) none.hidden = visible > 0;
    jump.hidden = !!needle;
  }
  input.addEventListener("input", () => filter(input.value));
})();

/* شريط تنبيه عند توفر تحديث (مرة واحدة عند فتح اللوحة، قابل للإخفاء) */
(async function updateBanner(){
  const box = document.getElementById("updatewarn");
  if (!box) return;
  try {
    const j = await fetch("/api/update-check").then(r => r.json());
    if (!j || !j.update_available || !j.latest) return;
    if (localStorage.getItem("nabd.update.dismissed") === j.latest) return;
    const text = document.getElementById("updatewarn-text");
    if (text) text.textContent = "يتوفر تحديث جديد لنبض: " + j.latest +
      " (إصدارك " + (j.current || "") + ").";
    const link = document.getElementById("updatewarn-link");
    if (link && j.url) link.href = j.url;
    box.hidden = false;
    const dismiss = document.getElementById("updatewarn-dismiss");
    if (dismiss) dismiss.addEventListener("click", () => {
      localStorage.setItem("nabd.update.dismissed", j.latest);
      box.hidden = true;
    });
  } catch (e) { /* بلا إنترنت أو GitHub غير متاح: لا إزعاج */ }
})();

/* اختيار لون الواجهة (يُحفظ محلياً ويُستعاد عند الإقلاع) */
(function accentPicker(){
  const dots = document.querySelectorAll(".accent-dot");
  if (!dots.length) return;
  const current = () => document.documentElement.dataset.accent || "";
  const mark = () => dots.forEach(d =>
    d.classList.toggle("active", d.dataset.accent === current()));
  dots.forEach(d => d.addEventListener("click", () => {
    if (d.dataset.accent) {
      document.documentElement.dataset.accent = d.dataset.accent;
      localStorage.setItem("nabd.accent", d.dataset.accent);
    } else {
      delete document.documentElement.dataset.accent;
      localStorage.removeItem("nabd.accent");
    }
    mark();
    if (typeof saveServerPrefs === "function")
      saveServerPrefs({accent: d.dataset.accent || "blue"});
  }));
  mark();
})();

/* تنبيه صحة النسخ الاحتياطي: يظهر للمدير فقط، ويُخفى أسبوعاً عند التأجيل */
(async function backupBanner(){
  const box = document.getElementById("backupwarn");
  if (!box || document.cookie.includes("nabd_demo=1")) return;
  const dismissed = Number(localStorage.getItem("nabd.backup.dismissed") || 0);
  if (Date.now() - dismissed < 7 * 86400e3) return;
  try {
    const j = await fetch("/api/config-backups/status").then(r => r.json());
    if (!j || j.ok === false) return;
    const stale = j.last && (Date.now() / 1000 - j.last > 7 * 86400);
    if (j.enabled && !stale) return;
    const text = document.getElementById("backupwarn-text");
    if (text && stale)
      text.textContent = "آخر نسخة احتياطية لإعدادات الأجهزة قبل أكثر من أسبوع.";
    box.hidden = false;
    const open = document.getElementById("backupwarn-open");
    if (open) open.addEventListener("click", () => {
      const btn = document.getElementById("settingsbtn");
      if (btn) btn.click();
    });
    const dismiss = document.getElementById("backupwarn-dismiss");
    if (dismiss) dismiss.addEventListener("click", () => {
      localStorage.setItem("nabd.backup.dismissed", String(Date.now()));
      box.hidden = true;
    });
  } catch (e) {}
})();

/* مساعدة الاختصارات بمفتاح ؟ */
document.addEventListener("keydown", (e) => {
  const t = e.target;
  const inField = t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable);
  if (inField || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "?"){
    e.preventDefault();
    const dlg = document.getElementById("shortcuts");
    if (dlg && !dlg.open) dlg.showModal();
  }
});

/* الوضع البسيط للعملاء: افتراضي في الديمو، ويُحفظ اختيار المستخدم */
(function simpleMode(){
  const btn = document.getElementById("simple-toggle");
  if (!btn) return;
  const saved = localStorage.getItem("nabd.simple");
  const isDemo = document.cookie.includes("nabd_demo=1") ||
    !!document.querySelector("#demowarn:not([hidden])");
  let on = saved === null ? isDemo : saved === "1";
  function apply(){
    document.body.classList.toggle("simple", on);
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  }
  btn.addEventListener("click", () => {
    on = !on;
    try { localStorage.setItem("nabd.simple", on ? "1" : "0"); } catch(e){}
    apply();
  });
  apply();
  if (saved === null && !on){
    const warn = document.getElementById("demowarn");
    if (warn) new MutationObserver(() => {
      if (!warn.hidden){ on = true; apply(); }
    }).observe(warn, {attributes: true, attributeFilter: ["hidden"]});
  }
})();

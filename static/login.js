/* Nabd login form. */
document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const go = document.getElementById("go"), msg = document.getElementById("msg");
  go.disabled = true; msg.textContent = "";
  try {
    const code = document.getElementById("code").value.trim();
    const r = await fetch("/api/login", {method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({username: document.getElementById("un").value.trim(), password: document.getElementById("pw").value, code: code})});
    if (r.ok) {
      const p = new URLSearchParams(location.search);
      const nxt = p.get("next") || "/";
      const safe = (nxt.startsWith("/") && !nxt.startsWith("//")) ? nxt : "/";
      location.replace(safe);
      return;
    }
    const j = await r.json().catch(() => ({}));
    if (j.mfa_required) {
      document.getElementById("code-wrap").hidden = false;
      document.getElementById("code").focus();
    }
    msg.textContent = j.error || "تعذر الدخول";
  } catch (err) { msg.textContent = "تعذر الاتصال بالخادم"; }
  go.disabled = false;
});

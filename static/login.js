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

/* Passkey sign-in (discoverable credential). */
function b64ToBytes(s){const b=atob(s.replace(/-/g,"+").replace(/_/g,"/"));const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
function bytesToB64(buf){let s="";for(const b of new Uint8Array(buf))s+=String.fromCharCode(b);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
document.getElementById("passkey-go").addEventListener("click", async () => {
  const msg = document.getElementById("msg"); msg.textContent = "";
  try {
    const opts = await fetch("/api/passkeys/login/options", {method:"POST",
      headers:{"Content-Type":"application/json"}, body:"{}"}).then(r => r.json());
    opts.challenge = b64ToBytes(opts.challenge);
    const cred = await navigator.credentials.get({publicKey: opts});
    const r = await fetch("/api/passkeys/login/verify", {method:"POST",
      headers:{"Content-Type":"application/json"},
      body: JSON.stringify({id: bytesToB64(cred.rawId),
        authenticatorData: bytesToB64(cred.response.authenticatorData),
        clientDataJSON: bytesToB64(cred.response.clientDataJSON),
        signature: bytesToB64(cred.response.signature)})});
    if (r.ok){ location.replace("/"); return; }
    const j = await r.json().catch(() => ({}));
    msg.textContent = j.error || "تعذر الدخول بمفتاح المرور";
  } catch (err) { msg.textContent = "تعذر الدخول بمفتاح المرور"; }
});

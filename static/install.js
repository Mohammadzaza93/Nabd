/* Nabd PWA install page. */
(function(){
  var statusEl = document.getElementById("status");
  var btn = document.getElementById("install");
  var promptEvent = null;
  var standalone = (window.matchMedia && matchMedia("(display-mode: standalone)").matches)
    || window.navigator.standalone === true;

  document.getElementById("url").textContent = location.origin;
  document.getElementById("copy").addEventListener("click", function(){
    var t = location.origin;
    var done = function(){ this.textContent = "تم النسخ ✓"; }.bind(this);
    if (navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(t).then(done, function(){});
    } else {
      var ta = document.createElement("textarea"); ta.value = t; document.body.appendChild(ta);
      ta.select(); try{ document.execCommand("copy"); done(); }catch(e){} ta.remove();
    }
  }.bind(document.getElementById("copy")));

  function setInstalled(){
    statusEl.className = "status ok";
    statusEl.textContent = "✓ التطبيق مثبّت بالفعل على هذا الجهاز.";
    btn.disabled = true; btn.textContent = "مثبّت بالفعل";
  }
  if (standalone){ setInstalled(); }
  else {
    statusEl.textContent = "التثبيت متاح على Chrome (أندرويد/حواسيب) وSafari (آيفون) عبر الخطوات أدناه.";
  }

  window.addEventListener("beforeinstallprompt", function(e){
    e.preventDefault();
    promptEvent = e;
    btn.disabled = false;
    statusEl.textContent = "التثبيت متاح الآن — اضغط «تثبيت التطبيق الآن».";
    statusEl.className = "status ok";
  });

  window.addEventListener("appinstalled", function(){
    promptEvent = null;
    setInstalled();
  });

  btn.addEventListener("click", function(){
    if (!promptEvent){ statusEl.textContent = "إن لم يظهر مربع التثبيت، استخدم خطوات المتصفح الموضّحة بالأسفل."; return; }
    promptEvent.prompt();
    promptEvent.userChoice.then(function(choice){
      if (choice && choice.outcome === "accepted"){ promptEvent = null; }
    }).catch(function(){});
  });

  if ("serviceWorker" in navigator){
    navigator.serviceWorker.register("/sw.js").catch(function(){});
  }
})();

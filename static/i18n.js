/* Nabd i18n — Arabic (default, RTL) / English (LTR) language toggle.
 *
 * The Arabic UI strings in the pages, app.js and API responses are the source
 * text. When English is selected this module translates text nodes and
 * user-visible attributes in place (including content added later, via a
 * MutationObserver), flips lang/dir, and remembers the choice in
 * localStorage ("nabd.lang"). Switching back restores the original Arabic
 * text without a reload. A "?lang=en" / "?lang=ar" query parameter wins over
 * the saved choice and is then saved.
 */
(function () {
  "use strict";
  var STORAGE_KEY = "nabd.lang";
  var ARABIC_RE = /[\u0600-\u06FF]/;
  var DICT = window.NabdI18nDict || {};
  var KEYS = [];
  var BY_WORD = Object.create(null);
  var dictReady = false;
  var dictLoading = false;
  var dictCallbacks = [];
  var SCRIPT_SRC = (document.currentScript && document.currentScript.src) || "";
  function indexDict() {
    KEYS = Object.keys(DICT).sort(function (a, b) { return b.length - a.length; });
    BY_WORD = Object.create(null);
    KEYS.forEach(function (key) {
      var words = key.match(/[\u0621-\u064A\u066E-\u06DC\u06DF-\u06FC\u06FF]+/g);
      if (!words) return;
      var w = words[0];
      (BY_WORD[w] = BY_WORD[w] || []).push(key);
    });
    dictReady = KEYS.length > 0;
  }
  function loadDict(done) {
    if (dictReady) { if (done) done(); return; }
    if (done) dictCallbacks.push(done);
    if (dictLoading) return;
    dictLoading = true;
    var src = SCRIPT_SRC
      ? SCRIPT_SRC.replace(/i18n\.js(\?|$)/, "i18n-dict.js$1")
      : "/static/i18n-dict.js";
    var script = document.createElement("script");
    script.src = src;
    script.onload = script.onerror = function () {
      dictLoading = false;
      DICT = window.NabdI18nDict || {};
      indexDict();
      var callbacks = dictCallbacks;
      dictCallbacks = [];
      callbacks.forEach(function (cb) { cb(); });
    };
    document.head.appendChild(script);
  }
  indexDict();
  var cache = new Map();

  function normalizeDigits(s) {
    return s.replace(/[\u0660-\u0669]/g, function (c) {
      return String(c.charCodeAt(0) - 0x0660);
    }).replace(/[\u06F0-\u06F9]/g, function (c) {
      return String(c.charCodeAt(0) - 0x06F0);
    });
  }

  function translateText(input) {
    if (!input || !ARABIC_RE.test(input)) return input;
    var hit = cache.get(input);
    if (hit !== undefined) return hit;
    var out = input;
    var trimmed = input.trim();
    if (Object.prototype.hasOwnProperty.call(DICT, trimmed)) {
      out = input.replace(trimmed, DICT[trimmed]);
    } else {
      var words = trimmed.match(/[\u0621-\u064A\u066E-\u06DC\u06DF-\u06FC\u06FF]+/g) || [];
      var seen = Object.create(null), candidates = [];
      words.forEach(function (w) {
        (BY_WORD[w] || []).forEach(function (k) {
          if (!seen[k]) { seen[k] = 1; candidates.push(k); }
        });
      });
      candidates.sort(function (a, b) { return b.length - a.length; });
      candidates.forEach(function (key) {
        if (key.length < 2) return; // single letters only via exact match
        if (out.indexOf(key) !== -1) out = out.split(key).join(DICT[key]);
      });
      // Arabic punctuation that remains after translation.
      out = out.replace(/،/g, ",").replace(/؛/g, ";").replace(/؟/g, "?")
               .replace(/«/g, "\u201C").replace(/»/g, "\u201D");
    }
    out = normalizeDigits(out);
    if (cache.size > 4000) cache.clear();
    cache.set(input, out);
    return out;
  }

  function savedLang() {
    try {
      var q = new URLSearchParams(location.search).get("lang");
      if (q === "en" || q === "ar") {
        try { localStorage.setItem(STORAGE_KEY, q); } catch (e) {}
        return q;
      }
    } catch (e) {}
    try {
      var v = localStorage.getItem(STORAGE_KEY);
      if (v === "en" || v === "ar") return v;
    } catch (e) {}
    return "ar";
  }

  var lang = savedLang();
  var originals = new WeakMap();      // text node -> original Arabic value
  var attrOriginals = new WeakMap();  // element -> {attr: original value}
  var ATTRS = ["title", "placeholder", "aria-label", "alt"];
  var observer = null;
  var applying = false;

  function translateNode(node) {
    if (node.nodeType === 3) {
      var parent = node.parentElement;
      if (!parent || parent.closest("script,style,code,pre,[data-i18n-skip]")) return;
      if (!originals.has(node)) {
        if (!ARABIC_RE.test(node.nodeValue)) return;
        originals.set(node, node.nodeValue);
      }
      var next = translateText(originals.get(node));
      if (node.nodeValue !== next) node.nodeValue = next;
      return;
    }
    if (node.nodeType !== 1) return;
    if (node.id === "nabd-lang-toggle") return;
    ATTRS.forEach(function (attr) {
      var val = node.getAttribute && node.getAttribute(attr);
      if (!val || !ARABIC_RE.test(val)) return;
      var store = attrOriginals.get(node) || {};
      if (!(attr in store)) { store[attr] = val; attrOriginals.set(node, store); }
      var next = translateText(store[attr]);
      if (val !== next) node.setAttribute(attr, next);
    });
    if ((node.tagName === "INPUT" || node.tagName === "BUTTON") &&
        (node.type === "button" || node.type === "submit") && node.value &&
        ARABIC_RE.test(node.value)) {
      var store2 = attrOriginals.get(node) || {};
      if (!("value" in store2)) { store2.value = node.value; attrOriginals.set(node, store2); }
      node.value = translateText(store2.value);
    }
    node.childNodes.forEach(translateNode);
  }

  function restoreNode(node) {
    if (node.nodeType === 3) {
      if (originals.has(node) && node.nodeValue !== originals.get(node)) {
        node.nodeValue = originals.get(node);
      }
      return;
    }
    if (node.nodeType !== 1) return;
    var store = attrOriginals.get(node);
    if (store) {
      Object.keys(store).forEach(function (attr) {
        if (attr === "value") node.value = store[attr];
        else node.setAttribute(attr, store[attr]);
      });
    }
    node.childNodes.forEach(restoreNode);
  }

  var originalTitle = null;
  function applyTitle() {
    if (originalTitle === null) originalTitle = document.title;
    // app.js rewrites the title with a down-count prefix; translate whatever
    // Arabic is currently there, keeping the numeric prefix.
    if (lang === "en" && ARABIC_RE.test(document.title)) {
      document.title = translateText(document.title);
    } else if (lang === "ar" && !ARABIC_RE.test(document.title) &&
               ARABIC_RE.test(originalTitle)) {
      var m = document.title.match(/^\(\d+\)\s*/);
      document.title = (m ? m[0] : "") + originalTitle.replace(/^\(\d+\)\s*/, "");
    }
  }

  function ensureToggle() {
    var btn = document.getElementById("nabd-lang-toggle");
    if (!btn) {
      btn = document.createElement("button");
      btn.id = "nabd-lang-toggle";
      btn.type = "button";
      btn.setAttribute("data-i18n-skip", "1");
      btn.addEventListener("click", function () {
        setLang(lang === "en" ? "ar" : "en");
      });
      // Prefer a natural home in the page chrome; fall back to a floating pill.
      var host = document.querySelector(".head-actions") ||
                 document.querySelector(".nav-actions") ||
                 document.querySelector("header") ||
                 document.querySelector("nav");
      if (host) {
        btn.className = host.classList.contains("head-actions") ? "btn ghost" : "btn";
        host.appendChild(btn);
      } else {
        btn.className = "nabd-lang-floating";
        document.body.appendChild(btn);
      }
    }
    btn.textContent = lang === "en" ? "العربية" : "English";
    btn.title = lang === "en" ? "التبديل إلى العربية" : "Switch to English";
    btn.setAttribute("aria-label", btn.title);
    btn.lang = lang === "en" ? "ar" : "en";
  }

  function ensureStyle() {
    if (document.getElementById("nabd-i18n-style")) return;
    var style = document.createElement("style");
    style.id = "nabd-i18n-style";
    style.textContent =
      "#nabd-lang-toggle{font-weight:700;white-space:nowrap}" +
      ".nabd-lang-floating{position:fixed;inset-inline-end:16px;bottom:16px;z-index:2000;" +
      "min-height:42px;padding:9px 16px;border-radius:999px;border:1px solid rgba(127,150,180,.45);" +
      "background:#162235;color:#edf3fb;cursor:pointer;box-shadow:0 10px 28px rgba(0,0,0,.3);font:inherit}" +
      "[dir='ltr'] .snmp-table th,[dir='ltr'] .topdown th,[dir='ltr'] .topdown td," +
      "[dir='ltr'] .client dd{text-align:left}" +
      "@media (max-width:900px){[dir='ltr'] .sidebar{left:0;right:auto;border-right:1px solid var(--line);border-left:0}}";
    document.head.appendChild(style);
  }

  function apply() {
    applying = true;
    try {
      document.documentElement.lang = lang;
      document.documentElement.dir = lang === "en" ? "ltr" : "rtl";
      ensureStyle();
      ensureToggle();
      if (lang === "en") translateNode(document.body);
      else restoreNode(document.body);
      applyTitle();
      document.querySelectorAll("meta[name='description'],meta[property='og:description']")
        .forEach(function (meta) {
          var store = attrOriginals.get(meta) || {};
          if (!("content" in store)) { store.content = meta.content; attrOriginals.set(meta, store); }
          meta.content = lang === "en" ? translateText(store.content) : store.content;
        });
    } finally { applying = false; }
  }

  function setLang(next) {
    lang = next === "en" ? "en" : "ar";
    try { localStorage.setItem(STORAGE_KEY, lang); } catch (e) {}
    if (lang === "en" && !dictReady) {
      apply();
      loadDict(function () { if (lang === "en") apply(); });
    } else {
      apply();
    }
    try {
      document.dispatchEvent(new CustomEvent("nabd:langchange", { detail: { lang: lang } }));
    } catch (e) {}
  }

  // Native dialogs and notifications are not DOM text; translate them too.
  ["confirm", "alert", "prompt"].forEach(function (name) {
    var nativeFn = window[name];
    if (typeof nativeFn !== "function") return;
    window[name] = function (message) {
      var args = Array.prototype.slice.call(arguments);
      if (lang === "en" && typeof message === "string") args[0] = translateText(message);
      return nativeFn.apply(window, args);
    };
  });
  if (typeof window.Notification === "function") {
    var NativeNotification = window.Notification;
    var Wrapped = function (title, options) {
      if (lang === "en") {
        title = translateText(String(title || ""));
        if (options && options.body) {
          options = Object.assign({}, options, { body: translateText(String(options.body)) });
        }
      }
      return new NativeNotification(title, options);
    };
    Wrapped.permission = NativeNotification.permission;
    Wrapped.requestPermission = NativeNotification.requestPermission.bind(NativeNotification);
    try { window.Notification = Wrapped; } catch (e) {}
  }

  function start() {
    if (lang === "en" && !dictReady) loadDict(function () { if (lang === "en") apply(); });
    apply();
    if (observer) observer.disconnect();
    observer = new MutationObserver(function (mutations) {
      if (applying) return;
      applying = true;
      try {
        mutations.forEach(function (m) {
          if (lang !== "en") return;
          if (m.type === "characterData") {
            // Fresh Arabic text from app.js replaces our translation.
            if (ARABIC_RE.test(m.target.nodeValue)) {
              originals.set(m.target, m.target.nodeValue);
              translateNode(m.target);
            }
          } else if (m.type === "attributes") {
            var val = m.target.getAttribute(m.attributeName);
            if (val && ARABIC_RE.test(val)) {
              var store = attrOriginals.get(m.target) || {};
              store[m.attributeName] = val;
              attrOriginals.set(m.target, store);
              translateNode(m.target);
            }
          } else {
            m.addedNodes.forEach(translateNode);
          }
        });
        applyTitle();
      } finally { applying = false; }
    });
    observer.observe(document.documentElement, {
      childList: true, subtree: true, characterData: true,
      attributes: true, attributeFilter: ATTRS
    });
  }

  window.NabdI18n = {
    get lang() { return lang; },
    setLang: setLang,
    toggle: function () { setLang(lang === "en" ? "ar" : "en"); },
    locale: function () { return lang === "en" ? "en-GB" : "ar-SY"; },
    t: function (text) { return lang === "en" ? translateText(String(text)) : text; }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();

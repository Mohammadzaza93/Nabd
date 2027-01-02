/* Nabd boot: runs synchronously in <head> before first paint.
 * Restores saved language (lang/dir) and theme, and when English is
 * selected loads the translation dictionary immediately so the page
 * renders translated without a flash. Arabic visitors never download
 * the dictionary. Also wires [data-reload] / [data-print] buttons so
 * pages need no inline event handlers (strict CSP). */
(function () {
  "use strict";
  var lang = "ar";
  try {
    lang = new URLSearchParams(location.search).get("lang")
      || localStorage.getItem("nabd.lang") || "ar";
  } catch (e) {}
  if (lang === "en") {
    document.documentElement.lang = "en";
    document.documentElement.dir = "ltr";
    var src = (document.currentScript && document.currentScript.src) || "";
    var query = src.indexOf("?") >= 0 ? src.slice(src.indexOf("?")) : "";
    document.write('<script src="/static/i18n-dict.js' + query + '"><\/script>');
  }
  try {
    var theme = localStorage.getItem("nabd.theme")
      || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    document.documentElement.dataset.theme = theme;
    var accent = localStorage.getItem("nabd.accent");
    if (accent) document.documentElement.dataset.accent = accent;
  } catch (e) {}
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-reload]").forEach(function (el) {
      el.addEventListener("click", function () { location.reload(); });
    });
    document.querySelectorAll("[data-print]").forEach(function (el) {
      el.addEventListener("click", function () { window.print(); });
    });
  });
})();

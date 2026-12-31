# -*- coding: utf-8 -*-
"""مسارات PWA: تثبيت التطبيق على الجوال مباشرة من الموقع (بدون متاجر).

- /manifest.webmanifest : بيان التثبيت (أيقونات PNG + اختصارات).
- /app                   : صفحة عامة لتحميل/تثبيت نسخة الجوال مع الشرح.
- /offline               : صفحة بديلة عند انقطاع الاتصال (يخزّنها عامل الخدمة).
- /sw.js                 : عامل الخدمة (كاش الأصول + work offline).
- /icon-*.png            : أيقونات PNG مولّدة داخلياً (192/512/maskable/apple).

الأيقونات تُرسم برمجياً بلا أي اعتماديات خارجية (zlib + struct فقط)،
وتُخزَّن مؤقتاً في الذاكرة بعد أول توليد.
"""
from __future__ import annotations

import copy
import json
import math
import os
import struct
import zlib
from functools import lru_cache

from flask import Blueprint, Response, request

from backend.i18n import normalize_language, request_language, translate

pwa = Blueprint("pwa", __name__)

_language_provider = None


def set_language_provider(provider):
    """Inject the server-language getter (config) from the composition root."""
    global _language_provider
    _language_provider = provider


def manifest_for_language(language):
    """Install manifest localized to the server/request language."""
    lang = normalize_language(language)
    manifest = copy.deepcopy(MANIFEST)
    if lang == "en":
        for key in ("name", "short_name", "description"):
            manifest[key] = translate(manifest[key], lang)
        for shortcut in manifest.get("shortcuts") or []:
            for key in ("name", "short_name"):
                shortcut[key] = translate(shortcut[key], lang)
    manifest["lang"] = lang
    manifest["dir"] = "ltr" if lang == "en" else "rtl"
    return manifest

_VERSION = "4"

MANIFEST = {
    "id": "/",
    "name": "نبض — مراقبة الشبكة",
    "short_name": "نبض",
    "description": "مراقبة الشبكة والتنبيهات — تطبيق جوال يُثبَّت مباشرة من الموقع.",
    "lang": "ar",
    "dir": "rtl",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "display_override": ["standalone", "minimal-ui", "browser"],
    "orientation": "any",
    "background_color": "#0c1118",
    "theme_color": "#0c1118",
    "categories": ["utilities", "productivity"],
    "prefer_related_applications": False,
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
        {"src": "/icon-maskable-512.png", "sizes": "512x512", "type": "image/png",
         "purpose": "maskable"},
        {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
    ],
    "shortcuts": [
        {"name": "التنبيهات", "short_name": "التنبيهات", "url": "/?view=alerts",
         "icons": [{"src": "/icon-192.png", "sizes": "192x192"}]},
        {"name": "الأجهزة", "short_name": "الأجهزة", "url": "/?view=devices",
         "icons": [{"src": "/icon-192.png", "sizes": "192x192"}]},
        {"name": "الخريطة", "short_name": "الخريطة", "url": "/?view=map",
         "icons": [{"src": "/icon-192.png", "sizes": "192x192"}]},
        {"name": "التقارير", "short_name": "التقارير", "url": "/?view=reports",
         "icons": [{"src": "/icon-192.png", "sizes": "192x192"}]},
    ],
}

ICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
    '<rect width="512" height="512" rx="96" fill="#0c1118"/>'
    '<rect x="96" y="96" width="320" height="320" rx="64" fill="#3d82f6"/>'
    '<polyline points="140,270 210,270 240,200 280,330 310,270 372,270" fill="none" '
    'stroke="#fff" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)

ICON_MASKABLE = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
    '<rect width="512" height="512" fill="#3d82f6"/>'
    '<polyline points="140,270 210,270 240,200 280,330 310,270 372,270" fill="none" '
    'stroke="#fff" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)

# --------------------------------------------------------------------------
# توليد أيقونات PNG بدون مكتبات خارجية
# --------------------------------------------------------------------------
_DARK = (12, 17, 24)
_BLUE = (61, 130, 246)
_WHITE = (255, 255, 255)
# نقاط النبض في فضاء 512×512 (نفس شكل أيقونة SVG)
_PULSE = [(140.0, 270.0), (210.0, 270.0), (240.0, 200.0),
          (280.0, 330.0), (310.0, 270.0), (372.0, 270.0)]
_SEGS = [(_PULSE[i][0], _PULSE[i][1], _PULSE[i + 1][0], _PULSE[i + 1][1])
         for i in range(len(_PULSE) - 1)]


def _clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def _mix(a: int, b: int, t: float) -> int:
    return int(a + (b - a) * t + 0.5)


def _sd_round_rect(px, py, x0, y0, x1, y1, r):
    cx, cy = (x0 + x1) * 0.5, (y0 + y1) * 0.5
    hx, hy = (x1 - x0) * 0.5 - r, (y1 - y0) * 0.5 - r
    dx, dy = abs(px - cx) - hx, abs(py - cy) - hy
    ax = dx if dx > 0 else 0.0
    ay = dy if dy > 0 else 0.0
    return math.hypot(ax, ay) + min(max(dx, dy), 0.0) - r


def _dist_seg(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    d2 = dx * dx + dy * dy
    if d2:
        t = ((px - ax) * dx + (py - ay) * dy) / d2
        if t < 0.0:
            t = 0.0
        elif t > 1.0:
            t = 1.0
        qx, qy = ax + t * dx, ay + t * dy
    else:
        qx, qy = ax, ay
    return math.hypot(px - qx, py - qy)


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


@lru_cache(maxsize=8)
def _icon_png(size: int, maskable: bool = False) -> bytes:
    """ارسم أيقونة نبض مربعة بحجم size وإرجاعها كـ PNG (RGBA)."""
    size = int(size)
    scale = 512.0 / size
    aa = scale  # عرض التنعيم بوحدات 512
    stroke_half = 13.0
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # filter type None
        sy = (y + 0.5) * scale
        row = bytearray()
        for x in range(size):
            sx = (x + 0.5) * scale
            if maskable:
                r, g, b = _BLUE
            else:
                cov = _clamp01(0.5 - _sd_round_rect(sx, sy, 96, 96, 416, 416, 64) / aa)
                r = _mix(_DARK[0], _BLUE[0], cov)
                g = _mix(_DARK[1], _BLUE[1], cov)
                b = _mix(_DARK[2], _BLUE[2], cov)
            # خط النبض الأبيض (داخل مربع الإحاطة فقط لتسريع الرسم)
            if 100.0 <= sx <= 400.0 and 160.0 <= sy <= 360.0:
                d = min(_dist_seg(sx, sy, x1, y1, x2, y2)
                        for x1, y1, x2, y2 in _SEGS)
                pc = _clamp01(0.5 + (stroke_half - d) / aa)
                if pc > 0.0:
                    r = _mix(r, _WHITE[0], pc)
                    g = _mix(g, _WHITE[1], pc)
                    b = _mix(b, _WHITE[2], pc)
            row += bytes((r, g, b, 255))
        raw += row
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 9))
            + _png_chunk(b"IEND", b""))


def _png_response(payload: bytes) -> Response:
    return Response(payload, mimetype="image/png", headers={
        "Cache-Control": "public, max-age=604800",
        "X-Content-Type-Options": "nosniff",
    })


# --------------------------------------------------------------------------
# عامل الخدمة
# --------------------------------------------------------------------------
SW_JS = """
const CACHE = "nabd-v__VER__";
const SHELL = [
  "/offline",
  "/icon-192.png",
  "/icon-512.png",
  "/icon-maskable-512.png",
  "/static/app.css",
  "/static/app.js",
  "/static/i18n.js",
];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(CACHE)
      .then((c) => Promise.allSettled(SHELL.map((u) => c.add(u))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((k) => k.startsWith("nabd-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("message", (e) => {
  if (e.data && e.data.type === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({type: "window", includeUncontrolled: true}).then((list) => {
      for (const c of list) { if ("focus" in c) return c.focus(); }
      return self.clients.openWindow("/");
    })
  );
});

function isStatic(url) {
  return url.pathname.startsWith("/static/") ||
         url.pathname.startsWith("/icon-") ||
         url.pathname === "/favicon.svg" ||
         url.pathname === "/manifest.webmanifest";
}

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname === "/sw.js") return;

  // تنقّل: الشبكة أولاً، وعند الانقطاع صفحة «غير متصل»
  if (req.mode === "navigate") {
    e.respondWith(
      fetch(req).catch(() => caches.match("/offline").then((r) => r || Response.error()))
    );
    return;
  }

  // أصول ثابتة: من الكاش فوراً مع تحديث في الخلفية (stale-while-revalidate)
  if (isStatic(url)) {
    e.respondWith(
      caches.open(CACHE).then((c) => c.match(req).then((hit) => {
        const net = fetch(req).then((r) => {
          if (r && r.ok) c.put(req, r.clone());
          return r;
        }).catch(() => hit);
        return hit || net;
      }))
    );
  }
});
"""
SW_JS = SW_JS.replace("__VER__", _VERSION)

# --------------------------------------------------------------------------
# صفحة «تطبيق الجوال» العامة
# --------------------------------------------------------------------------
APP_PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8">
<script>try{var l=new URLSearchParams(location.search).get("lang")||localStorage.getItem("nabd.lang");if(l==="en"){document.documentElement.lang="en";document.documentElement.dir="ltr"}}catch(e){}</script>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#0c1118">
<title>تطبيق نبض على الجوال — تثبيت مباشر بدون متجر</title>
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="نبض">
<style>
:root{color-scheme:dark;--bg:#0c1118;--surface:#131a23;--surface2:#19222e;--line:#243041;
  --tx:#e8eef6;--mut:#97a6ba;--accent:#3d82f6;--ok:#3ecf72}
@media (prefers-color-scheme: light){:root{color-scheme:light;--bg:#f3f5f9;--surface:#fff;
  --surface2:#f6f8fb;--line:#e2e7ef;--tx:#151d29;--mut:#55657a;--accent:#2563d9;--ok:#137a3d}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--tx);
  font-family:system-ui,"Segoe UI","Noto Sans Arabic",Tahoma,Arial,sans-serif;padding:20px}
.wrap{max-width:640px;margin:0 auto;display:grid;gap:16px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:20px}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:52px;height:52px;border-radius:14px;overflow:hidden;flex:0 0 auto;
  background:var(--accent);display:grid;place-items:center}
.logo svg{width:100%;height:100%}
h1{margin:0;font-size:21px}
p{margin:6px 0 0;color:var(--mut);font-size:13.5px;line-height:1.7}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:46px;
  padding:10px 18px;border:0;border-radius:11px;font:inherit;font-weight:700;
  background:var(--accent);color:#fff;cursor:pointer;text-decoration:none}
.btn.ghost{background:var(--surface2);color:var(--tx);border:1px solid var(--line);font-weight:600}
.btn:disabled{opacity:.5;cursor:default}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:16px}
.status{margin-top:14px;padding:10px 12px;border-radius:10px;background:var(--surface2);
  color:var(--mut);font-size:13px}
.status.ok{color:var(--ok)}
.urlrow{display:flex;gap:8px;align-items:center;margin-top:14px;flex-wrap:wrap}
.urlrow code{flex:1 1 220px;direction:ltr;text-align:left;background:var(--surface2);
  border:1px solid var(--line);border-radius:9px;padding:10px 12px;font-size:13px;
  overflow:auto;white-space:nowrap}
.steps{display:grid;gap:12px;grid-template-columns:1fr 1fr;margin-top:8px}
@media (max-width:560px){.steps{grid-template-columns:1fr}}
.step{background:var(--surface2);border:1px solid var(--line);border-radius:12px;padding:14px}
.step b{display:block;margin-bottom:6px;font-size:14px}
.step span{color:var(--mut);font-size:12.5px;line-height:1.7;display:block}
.note{color:var(--mut);font-size:12px;text-align:center;margin-top:4px}
.note a{color:var(--accent)}
</style></head><body>
<div class="wrap">
  <div class="card">
    <div class="brand">
      <span class="logo" aria-hidden="true">
        <svg viewBox="0 0 512 512"><rect width="512" height="512" fill="#3d82f6"/>
        <polyline points="140,270 210,270 240,200 280,330 310,270 372,270" fill="none"
          stroke="#fff" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/></svg>
      </span>
      <div><h1>تطبيق نبض على الجوال</h1><p>ثبّت نبض كتطبيق على جوالك مباشرة من الموقع — بدون متجر Play أو App Store.</p></div>
    </div>
    <div id="status" class="status">جارٍ فحص إمكانية التثبيت…</div>
    <div class="actions">
      <button id="install" class="btn" type="button">📲 تثبيت التطبيق الآن</button>
      <a class="btn ghost" href="/">فتح لوحة التحكم</a>
    </div>
    <div class="urlrow">
      <code id="url" dir="ltr">—</code>
      <button id="copy" class="btn ghost" type="button">نسخ الرابط</button>
    </div>
    <p class="note">افتح هذا الرابط على جوالك ثم اتبع خطوات التثبيت أدناه.</p>
  </div>

  <div class="card">
    <h1 style="font-size:16px">خطوات التثبيت</h1>
    <div class="steps">
      <div class="step"><b>أندرويد — Chrome</b><span>افتح الرابط ← قائمة ⋮ أعلى المتصفح ← «تثبيت التطبيق» أو «إضافة إلى الشاشة الرئيسية» ثم تأكيد.</span></div>
      <div class="step"><b>آيفون — Safari</b><span>افتح الرابط في Safari ← زر المشاركة ⬆️ ← «إضافة إلى الشاشة الرئيسية» ← إضافة.</span></div>
    </div>
    <p class="note">بعد التثبيت يعمل التطبيق بملء الشاشة مثل أي تطبيق عادي، ويحتفظ بالجلسة والكاش للأصول.</p>
  </div>
</div>
<script>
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
</script><script src="/static/i18n.js" defer></script></body></html>"""

OFFLINE_PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8">
<script>try{var l=new URLSearchParams(location.search).get("lang")||localStorage.getItem("nabd.lang");if(l==="en"){document.documentElement.lang="en";document.documentElement.dir="ltr"}}catch(e){}</script>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#0c1118">
<title>غير متصل — نبض</title>
<style>
:root{color-scheme:dark;--bg:#0c1118;--surface:#131a23;--line:#243041;--tx:#e8eef6;
  --mut:#97a6ba;--accent:#3d82f6}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:var(--bg);
  color:var(--tx);font-family:system-ui,"Segoe UI","Noto Sans Arabic",Tahoma,Arial,sans-serif}
.card{width:min(420px,100%);text-align:center;background:var(--surface);border:1px solid var(--line);
  border-radius:16px;padding:28px}
.logo{width:64px;height:64px;margin:0 auto 14px;border-radius:16px;background:var(--accent);
  display:grid;place-items:center}
h1{margin:0;font-size:19px}
p{color:var(--mut);font-size:13.5px;line-height:1.7}
button{margin-top:14px;min-height:44px;padding:10px 20px;border:0;border-radius:10px;
  background:var(--accent);color:#fff;font:inherit;font-weight:700;cursor:pointer}
</style></head><body>
<div class="card">
  <div class="logo" aria-hidden="true">
    <svg viewBox="0 0 512 512" width="64" height="64"><rect width="512" height="512" fill="#3d82f6"/>
    <polyline points="140,270 210,270 240,200 280,330 310,270 372,270" fill="none"
      stroke="#fff" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/></svg>
  </div>
  <h1>لا يوجد اتصال بالشبكة</h1>
  <p>تعذّر الوصول إلى خادم نبض. تحقّق من اتصال جهازك بالشبكة ثم أعد المحاولة.</p>
  <button onclick="location.reload()" type="button">إعادة المحاولة</button>
</div>
<script src="/static/i18n.js" defer></script></body></html>"""


# --------------------------------------------------------------------------
# المسارات
# --------------------------------------------------------------------------
@pwa.route("/manifest.webmanifest")
def manifest():
    default = "ar"
    if callable(_language_provider):
        try:
            default = _language_provider()
        except Exception:
            default = "ar"
    elif os.environ.get("NABD_LANGUAGE"):
        default = os.environ["NABD_LANGUAGE"]
    lang = request_language(request.args, request.headers, default=default)
    return Response(json.dumps(manifest_for_language(lang), ensure_ascii=False),
                    mimetype="application/manifest+json",
                    headers={"Cache-Control": "public, max-age=3600"})


@pwa.route("/sw.js")
def service_worker():
    return Response(SW_JS, mimetype="text/javascript",
                    headers={"Cache-Control": "no-cache",
                             "Service-Worker-Allowed": "/"})


@pwa.route("/icon.svg")
def icon():
    return Response(ICON, mimetype="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=604800"})


@pwa.route("/icon-maskable.svg")
def icon_maskable():
    return Response(ICON_MASKABLE, mimetype="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=604800"})


@pwa.route("/icon-192.png")
def icon_192():
    return _png_response(_icon_png(192, False))


@pwa.route("/icon-512.png")
def icon_512():
    return _png_response(_icon_png(512, False))


@pwa.route("/icon-maskable-512.png")
def icon_maskable_512():
    return _png_response(_icon_png(512, True))


@pwa.route("/apple-touch-icon.png")
def apple_touch_icon():
    return _png_response(_icon_png(180, True))


@pwa.route("/apple-touch-icon-precomposed.png")
def apple_touch_icon_precomposed():
    return _png_response(_icon_png(180, True))


@pwa.route("/app")
def app_page():
    """صفحة عامة (بلا تسجيل دخول) لتحميل/تثبيت نسخة الجوال."""
    return Response(APP_PAGE, mimetype="text/html",
                    headers={"Cache-Control": "no-store, max-age=0"})


@pwa.route("/offline")
def offline():
    return Response(OFFLINE_PAGE, mimetype="text/html",
                    headers={"Cache-Control": "public, max-age=3600"})

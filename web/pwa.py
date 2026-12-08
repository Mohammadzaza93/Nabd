# -*- coding: utf-8 -*-
"""مسارات PWA: بيان التثبيت، عامل الخدمة، والأيقونات.

مفصولة عن nabd.py كـ Blueprint حتى يبقى الملف الرئيسي أصغر وأسهل للصيانة،
وهو أول خطوة في تقسيم التطبيق إلى وحدات.
"""
from __future__ import annotations

import json

from flask import Blueprint, Response

pwa = Blueprint("pwa", __name__)

MANIFEST = {
    "name": "نبض — مراقبة الشبكة",
    "short_name": "نبض",
    "description": "مراقبة الشبكة والتنبيهات",
    "lang": "ar",
    "dir": "rtl",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "orientation": "any",
    "background_color": "#0c1118",
    "theme_color": "#0c1118",
    "icons": [
        {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
        {"src": "/icon-maskable.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "maskable"},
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

SW_JS = """
const CACHE = "nabd-v2";
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(
  caches.keys()
    .then((keys) => Promise.all(
      keys.filter((k) => k.startsWith("nabd-") && k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim())
));
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({type: "window", includeUncontrolled: true}).then((list) => {
      for (const c of list) { if ("focus" in c) return c.focus(); }
      return self.clients.openWindow("/");
    })
  );
});
self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname === "/sw.js") return;
  e.respondWith(
    fetch(req)
      .then((r) => {
        if (r.ok) {
          const copy = r.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
        }
        return r;
      })
      .catch(() => caches.match(req))
  );
});
"""


@pwa.route("/manifest.webmanifest")
def manifest():
    return Response(json.dumps(MANIFEST, ensure_ascii=False),
                    mimetype="application/manifest+json")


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

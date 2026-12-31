# -*- coding: utf-8 -*-
"""فحص التحديثات وتوثيق API (OpenAPI) مولّد من المسارات الفعلية."""
from __future__ import annotations

import os
import re
import time

import requests
from flask import Blueprint, Response, current_app, jsonify

_CACHE = {"at": 0.0, "data": None}
_CACHE_TTL = 6 * 3600


def _version_tuple(text):
    parts = re.findall(r"\d+", str(text or ""))
    return tuple(int(p) for p in parts[:3]) or (0,)


def check_update(current_version, repo=None, session=None, now=None):
    """Compare current version with the latest GitHub release/tag."""
    repo = repo or os.environ.get("NABD_UPDATE_REPO",
                                  "Mohammadzaza93/Nabd")
    now = time.time() if now is None else now
    if _CACHE["data"] and now - _CACHE["at"] < _CACHE_TTL:
        return _CACHE["data"]
    http = session or requests
    latest, url, error = None, f"https://github.com/{repo}/releases", None
    try:
        resp = http.get(
            f"https://api.github.com/repos/{repo}/releases/latest",
            timeout=10, headers={"Accept": "application/vnd.github+json"})
        if resp.status_code == 200:
            data = resp.json()
            latest = (data.get("tag_name") or "").lstrip("vV") or None
            url = data.get("html_url") or url
        if not latest:  # no releases yet: fall back to tags
            resp = http.get(
                f"https://api.github.com/repos/{repo}/tags",
                timeout=10,
                headers={"Accept": "application/vnd.github+json"})
            if resp.status_code == 200 and resp.json():
                latest = (resp.json()[0].get("name") or "").lstrip("vV")
    except Exception as exc:
        error = str(exc)
    result = {
        "current": current_version,
        "latest": latest,
        "update_available": bool(
            latest and _version_tuple(latest)
            > _version_tuple(current_version)),
        "url": url,
        "error": error,
    }
    if not error and latest:  # لا نخزّن نتيجة فارغة (حدّ معدل مؤقت مثلاً)
        _CACHE.update(at=now, data=result)
    return result


def openapi_spec(app, version):
    paths = {}
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        if rule.endpoint == "static" or not rule.rule.startswith("/api/"):
            continue
        path = re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", rule.rule)
        params = [{"name": name, "in": "path", "required": True,
                   "schema": {"type": "string"}}
                  for name in sorted(rule.arguments)]
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            op = {"operationId": rule.endpoint,
                  "responses": {"200": {"description": "OK"}}}
            if params:
                op["parameters"] = params
            paths.setdefault(path, {})[method.lower()] = op
    return {
        "openapi": "3.0.3",
        "info": {"title": "Nabd API", "version": str(version),
                 "description": "Network monitoring dashboard API. "
                                "Session cookie or API token auth."},
        "paths": paths,
    }


_DOCS_PAGE = """<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><script src="/static/boot.js"></script>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>توثيق API — نبض</title>
<link rel="stylesheet" href="/static/docs.css">
</head><body>
<header><h1>توثيق API</h1>
<p>كل مسارات <code>/api/</code> الفعلية. المواصفة الكاملة بصيغة OpenAPI:
<a href="/api/openapi.json">/api/openapi.json</a></p>
<input id="docs-q" type="search" placeholder="ابحث عن مسار…" aria-label="بحث المسارات">
</header>
<main id="docs-list">__ROWS__</main>
<script src="/static/i18n.js" defer></script>
<script src="/static/docs.js" defer></script>
</body></html>"""


def register(app, *, get_version):
    bp = Blueprint("meta", __name__)

    @bp.route("/api/update-check")
    def api_update_check():
        return jsonify(check_update(get_version()))

    @bp.route("/api/openapi.json")
    def api_openapi():
        return jsonify(openapi_spec(current_app, get_version()))

    @bp.route("/api/docs")
    def api_docs():
        spec = openapi_spec(current_app, get_version())
        rows = []
        for path, ops in spec["paths"].items():
            for method in ops:
                rows.append(
                    f'<div class="row" data-text="{method} {path}">'
                    f'<span class="method {method}">{method.upper()}</span>'
                    f'<code>{path}</code></div>')
        html = _DOCS_PAGE.replace("__ROWS__", "\n".join(rows))
        return Response(html, mimetype="text/html")

    app.register_blueprint(bp)
    return bp

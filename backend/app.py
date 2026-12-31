# -*- coding: utf-8 -*-
"""Flask app factory لنبض — 2.8 PR-3 (partial).

`create_app(runtime, register_blueprints=None)`:
- create Flask app
- preserve current `app.json.ensure_ascii = False`
- attach runtime
- register PWA blueprint
- optionally let caller register additional Blueprints

لا تقرأ config/db، ولا تبدأ monitoring، ولا تنقل routes.
PR-3 هنا تؤسس factory فقط؛ تسجيل Blueprints الحالية يظل في `nabd.py`
حتى تُنقل تدريجياً بحقن الاعتماديات.
"""
from __future__ import annotations

import gzip

from flask import Flask, request

from web.pwa import pwa as pwa_bp

def create_app(runtime=None, register_blueprints=None, app_name="nabd") -> Flask:
    """Return Flask app. `register_blueprints(app, runtime)` optional hook.

    No config/db reads; no background tasks; no API/route changes.
    """
    app = Flask(app_name)
    try:
        app.json.ensure_ascii = False
    except Exception:
        pass

    app.config["runtime"] = runtime
    app.config["JSON_AS_ASCII"] = False

    app.register_blueprint(pwa_bp)

    @app.after_request
    def _gzip_response(resp):
        """Compress text/JSON/static responses when the client accepts gzip.

        The dashboard bundles (app.js, i18n dictionary, CSS) and API JSON
        shrink by roughly 75%; SSE streams and already-encoded or tiny
        responses are left untouched.
        """
        if ("Content-Encoding" in resp.headers
                or "gzip" not in request.headers.get("Accept-Encoding", "")):
            return resp
        if resp.direct_passthrough:
            # Static files: materialize small text assets so they can be
            # compressed; leave large downloads streaming untouched.
            if (resp.content_length or 0) > 5_000_000:
                return resp
            resp.direct_passthrough = False
        elif resp.is_streamed:
            return resp
        mimetype = resp.mimetype or ""
        if not (mimetype.startswith("text/")
                or mimetype in ("application/json", "application/javascript",
                                "application/manifest+json",
                                "image/svg+xml")):
            return resp
        if mimetype == "text/event-stream":
            return resp
        data = resp.get_data()
        if len(data) < 512:
            return resp
        resp.set_data(gzip.compress(data, compresslevel=6))
        resp.headers["Content-Encoding"] = "gzip"
        resp.headers["Vary"] = "Accept-Encoding"
        etag = resp.headers.get("ETag")
        if etag and etag.endswith('"'):
            resp.headers["ETag"] = etag[:-1] + '-gzip"'
        resp.headers.pop("Content-Length", None)
        return resp

    if register_blueprints is not None:
        register_blueprints(app, runtime)

    return app
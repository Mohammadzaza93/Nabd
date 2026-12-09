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

from flask import Flask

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

    if register_blueprints is not None:
        register_blueprints(app, runtime)

    return app
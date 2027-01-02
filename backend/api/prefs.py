# -*- coding: utf-8 -*-
"""تفضيلات لكل دور (لغة/ثيم) محفوظة على الخادم فتتبع المستخدم عبر الأجهزة."""
from __future__ import annotations

import json
import os
import threading

from flask import Blueprint, g, jsonify, request

_LOCK = threading.Lock()
_LANGUAGES = ("ar", "en")
_THEMES = ("dark", "light")
_ACCENTS = ("blue", "teal", "violet", "amber", "rose")


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def get_prefs(path, role):
    prefs = _load(path).get(role) or {}
    return {
        "language": prefs.get("language") if prefs.get("language")
        in _LANGUAGES else None,
        "theme": prefs.get("theme") if prefs.get("theme")
        in _THEMES else None,
        "accent": prefs.get("accent") if prefs.get("accent")
        in _ACCENTS else None,
    }


def set_prefs(path, role, updates):
    with _LOCK:
        data = _load(path)
        current = get_prefs(path, role)
        for key, allowed in (("language", _LANGUAGES), ("theme", _THEMES), ("accent", _ACCENTS)):
            if updates.get(key) in allowed:
                current[key] = updates[key]
        data[role] = {k: v for k, v in current.items() if v}
        _save(path, data)
        return current


def register(app, *, _write_guard, prefs_path):
    bp = Blueprint("prefs", __name__)

    def _demo():
        # زوار الديمو العام يتشاركون دور viewer: لا تُحفظ تفضيلاتهم على
        # الخادم حتى لا يغيّر زائر لغة/ثيم كل الزوار بعده (localStorage يكفي)
        return (os.environ.get("NABD_DEMO") == "1"
                or request.cookies.get("nabd_demo") == "1")

    @bp.route("/api/prefs")
    def api_prefs_get():
        role = getattr(g, "user", None) or getattr(g, "role", "admin") or "admin"
        if _demo():
            return jsonify({"role": role, "language": None,
                            "theme": None, "accent": None})
        return jsonify({"role": role, **get_prefs(prefs_path, role)})

    @bp.route("/api/prefs", methods=["PUT"])
    def api_prefs_put():
        guard = _write_guard()
        if guard:
            return guard
        role = getattr(g, "user", None) or getattr(g, "role", "admin") or "admin"
        updates = request.get_json(silent=True) or {}
        if _demo():
            return jsonify({"role": role, "language": None,
                            "theme": None, "accent": None})
        return jsonify({"role": role,
                        **set_prefs(prefs_path, role, updates)})

    app.register_blueprint(bp)
    return bp

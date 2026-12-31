# -*- coding: utf-8 -*-
"""Per-role server-side preferences (language/theme)."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.api.prefs import get_prefs, set_prefs  # noqa: E402


def test_prefs_round_trip_and_validation(tmp_path):
    path = str(tmp_path / "prefs.json")
    assert get_prefs(path, "admin") == {"language": None, "theme": None}
    set_prefs(path, "admin", {"language": "en", "theme": "light"})
    set_prefs(path, "viewer", {"language": "ar"})
    assert get_prefs(path, "admin") == {"language": "en", "theme": "light"}
    assert get_prefs(path, "viewer") == {"language": "ar", "theme": None}
    # invalid values are ignored, existing values kept
    set_prefs(path, "admin", {"language": "fr", "theme": "blue"})
    assert get_prefs(path, "admin") == {"language": "en", "theme": "light"}
    assert oct(os.stat(path).st_mode)[-3:] == "600"


def test_prefs_api_uses_session_role(tmp_path):
    from flask import g

    from backend.app import create_app
    from backend.api.prefs import register
    app = create_app(app_name="nabd-prefs-test")

    @app.before_request
    def _role():
        g.role = "operator"

    register(app, _write_guard=lambda: None,
             prefs_path=str(tmp_path / "prefs.json"))
    client = app.test_client()
    assert client.get("/api/prefs").get_json()["role"] == "operator"
    resp = client.put("/api/prefs", json={"language": "en"})
    assert resp.get_json() == {"role": "operator", "language": "en",
                               "theme": None}

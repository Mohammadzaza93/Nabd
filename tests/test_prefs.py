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
    assert get_prefs(path, "admin") == {"language": None, "theme": None, "accent": None}
    set_prefs(path, "admin", {"language": "en", "theme": "light", "accent": None})
    set_prefs(path, "viewer", {"language": "ar"})
    assert get_prefs(path, "admin") == {"language": "en", "theme": "light", "accent": None}
    assert get_prefs(path, "viewer") == {"language": "ar", "theme": None, "accent": None}
    # invalid values are ignored, existing values kept
    set_prefs(path, "admin", {"language": "fr", "theme": "blue"})
    assert get_prefs(path, "admin") == {"language": "en", "theme": "light", "accent": None}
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
                               "theme": None, "accent": None}


def test_accent_pref_roundtrip(tmp_path):
    from backend.api.prefs import get_prefs, set_prefs

    path = str(tmp_path / "prefs.json")
    assert get_prefs(path, "admin")["accent"] is None
    set_prefs(path, "admin", {"accent": "teal"})
    assert get_prefs(path, "admin")["accent"] == "teal"
    set_prefs(path, "admin", {"accent": "not-a-color"})
    assert get_prefs(path, "admin")["accent"] == "teal"  # invalid ignored
    set_prefs(path, "admin", {"accent": "blue"})
    assert get_prefs(path, "admin")["accent"] == "blue"


def test_demo_prefs_not_shared(tmp_path, monkeypatch):
    from flask import Flask

    from backend.api.prefs import register

    monkeypatch.setenv("NABD_DEMO", "1")
    app = Flask(__name__)
    register(app, _write_guard=lambda: None,
             prefs_path=str(tmp_path / "prefs.json"))
    client = app.test_client()
    client.put("/api/prefs", json={"language": "en", "theme": "light"})
    got = client.get("/api/prefs").get_json()
    assert got["language"] is None and got["theme"] is None

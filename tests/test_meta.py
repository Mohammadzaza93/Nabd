# -*- coding: utf-8 -*-
"""Update checker + OpenAPI generation."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.api import meta  # noqa: E402


class _Resp:
    def __init__(self, code, data):
        self.status_code = code
        self._data = data

    def json(self):
        return self._data


class _Session:
    def __init__(self, release):
        self.release = release

    def get(self, url, timeout=None, headers=None):
        if url.endswith("/releases/latest"):
            return _Resp(200, self.release)
        return _Resp(404, {})


def test_update_available():
    meta._CACHE.update(at=0.0, data=None)
    session = _Session({"tag_name": "v2.8.0",
                        "html_url": "https://example.com/r"})
    result = meta.check_update("2.7", session=session, now=1000.0)
    assert result["latest"] == "2.8.0"
    assert result["update_available"] is True
    # cached: a second call does not need the network
    assert meta.check_update("2.7", session=None, now=1001.0) == result


def test_no_update_and_version_compare():
    meta._CACHE.update(at=0.0, data=None)
    session = _Session({"tag_name": "v2.7"})
    result = meta.check_update("2.7", session=session, now=2000.0)
    assert result["update_available"] is False
    assert meta._version_tuple("v10.2") > meta._version_tuple("2.9")


def test_openapi_from_routes():
    from backend.app import create_app
    from backend.api.meta import register
    app = create_app(app_name="nabd-meta-test")
    register(app, get_version=lambda: "2.7")
    client = app.test_client()
    spec = client.get("/api/openapi.json").get_json()
    assert spec["openapi"] == "3.0.3"
    assert "/api/openapi.json" in spec["paths"]
    assert "/api/update-check" in spec["paths"]
    docs = client.get("/api/docs")
    assert docs.status_code == 200
    assert b"/api/openapi.json" in docs.data

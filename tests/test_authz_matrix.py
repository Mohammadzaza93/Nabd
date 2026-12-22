#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Authorization matrix: admin / operator / viewer / agent on sensitive APIs.

Complements ``test_auth.py`` with an explicit endpoint-by-endpoint matrix so a
future route cannot quietly escape the role checks in ``backend/core/auth.py``.
"""
import importlib.util
import os
import pathlib
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-authz-"))
os.environ["NABD_HOME"] = str(TMP)
for key in ("NABD_DASH_PASSWORD", "NABD_VIEWER_PASSWORD", "NABD_OPERATOR_PASSWORD"):
    os.environ.pop(key, None)
sys.path.insert(0, str(ROOT))

ADMIN, VIEWER, OPERATOR = "admin-A1", "viewer-V1", "operator-O1"
cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "a.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"].update(password=ADMIN, viewer_password=VIEWER,
                        operator_password=OPERATOR, auth_max_fails=50)
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text("name,ip,kind\nR1,192.0.2.1,router\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_authz_matrix", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_authz_matrix"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()
nabd.DEVS.update(nabd.load_devices())

# Read-only endpoints that are admin/operator only.
ADMIN_GETS = (
    "/api/settings",
    "/api/db/status",
    "/api/db/backups",
    "/api/db/health",
    "/api/tokens",
    "/api/mfa/status",
    "/api/config-backups",
    "/api/config-backups/status",
    "/api/agents/status",
)
# Write endpoints that even an operator must not reach.
ADMIN_WRITES = (
    ("POST", "/api/db/backup"),
    ("POST", "/api/db/migrate"),
    ("POST", "/api/mfa/enroll"),
    ("POST", "/api/config-backups/run"),
    ("POST", "/api/agents/config-template"),
)
# Read-only endpoints shared by viewer + operator.
SAFE_GETS = ("/api/status", "/api/clients", "/api/events", "/api/incidents")


def login(password, ip):
    client = nabd.app.test_client()
    resp = client.post("/api/login", json={"password": password},
                       environ_base={"REMOTE_ADDR": ip})
    if resp.status_code == 200:
        csrf = client.get_cookie(nabd._csrf_cookie())
        assert csrf and csrf.value
        client.environ_base["HTTP_X_CSRF_TOKEN"] = csrf.value
    return client, resp


def test_viewer_is_denied_every_sensitive_endpoint():
    viewer, resp = login(VIEWER, "10.10.0.1")
    assert resp.status_code == 200 and resp.get_json()["role"] == "viewer"
    for path in ADMIN_GETS:
        assert viewer.get(path).status_code == 403, path
    for method, path in ADMIN_WRITES:
        assert viewer.open(path, method=method, json={}).status_code == 403, (method, path)
    for path in SAFE_GETS:
        assert viewer.get(path).status_code == 200, path


def test_operator_can_operate_but_not_touch_admin_surfaces():
    oper, resp = login(OPERATOR, "10.10.0.2")
    assert resp.status_code == 200 and resp.get_json()["role"] == "operator"
    for path in ADMIN_GETS:
        assert oper.get(path).status_code == 403, path
    for method, path in ADMIN_WRITES:
        assert oper.open(path, method=method, json={}).status_code == 403, (method, path)
    for path in SAFE_GETS:
        assert oper.get(path).status_code == 200, path
    # An operation route is allowed (result may be a validation error, not 403).
    assert oper.post("/api/alerts/ack", json={"key": "device:none", "ack": False}).status_code != 403
    # Writing settings is explicitly denied.
    assert oper.put("/api/settings", json={"dashboard": {}}).status_code == 403


def test_admin_reaches_every_sensitive_surface():
    admin, resp = login(ADMIN, "10.10.0.3")
    assert resp.status_code == 200 and resp.get_json()["role"] == "admin"
    for path in ADMIN_GETS:
        assert admin.get(path).status_code != 403, path
    for method, path in ADMIN_WRITES:
        # Validation/availability may differ; authorization must not block admin.
        assert admin.open(path, method=method, json={}).status_code != 403, (method, path)


def test_agent_token_cannot_access_dashboard_apis():
    client = nabd.app.test_client()
    headers = {"X-Agent-Token": "some-agent-token"}
    for path in ("/api/status", "/api/settings", "/api/agents/status"):
        assert client.get(path, headers=headers).status_code == 401, path
    assert client.post("/api/db/backup", json={}, headers=headers).status_code == 401


def test_anonymous_cannot_reach_sensitive_surfaces():
    client = nabd.app.test_client()
    for path in ADMIN_GETS:
        assert client.get(path).status_code == 401, path
    for method, path in ADMIN_WRITES:
        assert client.open(path, method=method, json={}).status_code == 401, (method, path)
    # Health check stays public.
    assert client.get("/healthz").status_code == 200

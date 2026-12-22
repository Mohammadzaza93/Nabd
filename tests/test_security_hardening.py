# -*- coding: utf-8 -*-
"""اختبارات تقوية أمنية: أسماء المستشعرات (XSS)، عدّاد رمز OTP، ودور /api/agents/status."""
import importlib.util
import os
import pathlib
import sys
import tempfile

import yaml
from flask import g

ROOT = pathlib.Path(__file__).resolve().parent.parent

ADMIN, VIEWER, OPERATOR = "admin-h1", "viewer-h1", "operator-h1"


def _load():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="nabd-hardening-"))
    os.environ["NABD_HOME"] = str(tmp)
    cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    cfg["database"] = {"driver": "sqlite", "sqlite_path": "h.db",
                       "backup": {"dir": "backups", "enabled": False}}
    cfg["snmp"]["enabled"] = False
    cfg["metrics"]["enabled"] = False
    cfg["dashboard"].update(password=ADMIN, viewer_password=VIEWER,
                            operator_password=OPERATOR, auth_max_fails=50)
    (tmp / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    (tmp / "devices.csv").write_text("name,ip,kind\nR1,192.0.2.1,router\n", encoding="utf-8")
    name = "nabd_hardening_" + tmp.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "nabd.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    mod.bootstrap()
    mod.init_db()
    mod.DEVS.update(mod.load_devices())
    return mod


def _login(nabd, password, ip):
    client = nabd.app.test_client()
    resp = client.post("/api/login", json={"password": password},
                       environ_base={"REMOTE_ADDR": ip})
    assert resp.status_code == 200, resp.get_json()
    csrf = client.get_cookie(nabd._csrf_cookie())
    assert csrf and csrf.value
    client.environ_base["HTTP_X_CSRF_TOKEN"] = csrf.value
    return client


def _mfa_post(client, path, ip, code):
    return client.post(path, json={"code": code}, environ_base={"REMOTE_ADDR": ip})


def test_sensor_name_rejects_html_and_control_chars():
    nabd = _load()
    oid = "1.3.6.1.2.1"
    payloads = ('<img src=x onerror=alert(1)>', '" onmouseover="alert(1)',
                "O'Brien <b>x</b>", "A&B", "line\nbreak")
    for payload in payloads:
        assert nabd.parse_sensors([{"name": payload, "oid": oid}]) == [], payload
    for payload in payloads:
        try:
            nabd.parse_sensors([{"name": payload, "oid": oid}], strict=True)
        except ValueError as exc:
            assert "HTML" in str(exc), exc
        else:
            raise AssertionError("strict mode accepted unsafe name: %r" % payload)


def test_sensor_names_allow_normal_text():
    nabd = _load()
    good = [
        {"name": "حرارة الغرفة (مئوية)", "oid": "1.3.6.1.2.1", "unit": "°C"},
        {"name": "CPU / Temp %", "oid": "1.3.6.1.2.2"},
        {"name": "جهد -12V", "oid": "1.3.6.1.2.3"},
    ]
    out = nabd.parse_sensors(good, strict=True)
    assert [s["name"] for s in out] == [s["name"] for s in good]


def test_mfa_code_bruteforce_is_blocked():
    nabd = _load()
    ip = "10.44.0.10"
    client = _login(nabd, ADMIN, ip)
    resp = client.post("/api/mfa/enroll", json={}, environ_base={"REMOTE_ADDR": ip})
    assert resp.status_code == 200, resp.get_json()
    secret = resp.get_json()["secret"]

    statuses = [_mfa_post(client, "/api/mfa/verify", ip, "000000").status_code for _ in range(5)]
    assert statuses[:4] == [401, 401, 401, 401], statuses
    assert statuses[4] == 429, statuses

    # حتى الرمز الصحيح مرفوض أثناء الحظر
    blocked = _mfa_post(client, "/api/mfa/verify", ip, nabd.totp_code(secret))
    assert blocked.status_code == 429, blocked.get_json()
    assert int(blocked.headers.get("Retry-After", "0")) > 0
    assert not nabd.MFA_SECRET


def test_mfa_success_resets_failure_counter():
    nabd = _load()
    ip = "10.44.0.11"
    client = _login(nabd, ADMIN, ip)
    secret = client.post("/api/mfa/enroll", json={}, environ_base={"REMOTE_ADDR": ip}
                         ).get_json()["secret"]

    for _ in range(4):
        assert _mfa_post(client, "/api/mfa/verify", ip, "000000").status_code == 401
    ok = _mfa_post(client, "/api/mfa/verify", ip, nabd.totp_code(secret))
    assert ok.status_code == 200, ok.get_json()
    assert nabd.MFA_SECRET == secret

    # لو لم يُصفَّر العدّاد لكانت أول محاولة هنا هي الخامسة وتُحظر (429).
    for _ in range(4):
        assert _mfa_post(client, "/api/mfa/disable", ip, "000000").status_code == 401
    off = _mfa_post(client, "/api/mfa/disable", ip, nabd.totp_code(nabd.MFA_SECRET))
    assert off.status_code == 200, off.get_json()
    assert not nabd.MFA_SECRET


def test_agents_status_enforces_admin_role():
    nabd = _load()
    admin = _login(nabd, ADMIN, "10.44.0.20")
    assert admin.get("/api/agents/status").status_code == 200
    for password, ip in ((OPERATOR, "10.44.0.21"), (VIEWER, "10.44.0.22")):
        client = _login(nabd, password, ip)
        assert client.get("/api/agents/status").status_code == 403

    # الحارس داخل المسار مستقل عن الحارس العام (دفاع في العمق).
    view = nabd.app.view_functions["agents_ingest.api_agents_status"]
    with nabd.app.test_request_context("/api/agents/status"):
        g.role = OPERATOR
        res = view()
        assert isinstance(res, tuple) and res[1] == 403, res
    with nabd.app.test_request_context("/api/agents/status"):
        g.role = "admin"
        res = view()
        assert getattr(res, "status_code", None) == 200, res

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار تسجيل الدخول وصلاحيات المدير والمشاهد وحظر التخمين."""
import base64
import importlib.util
import os
import pathlib
import re
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-auth-"))
os.environ["NABD_HOME"] = str(TMP)
for key in ("NABD_DASH_PASSWORD", "NABD_VIEWER_PASSWORD", "NABD_OPERATOR_PASSWORD"):
    os.environ.pop(key, None)
sys.path.insert(0, str(ROOT))

ADMIN, VIEWER, OPERATOR = "مدير-123", "viewer-456", "operator-789"   # العربية يجب أن تعمل
cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "a.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"].update(password=ADMIN, viewer_password=VIEWER,
                       operator_password=OPERATOR, auth_max_fails=4)
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text("name,ip,kind\nR1,192.0.2.1,router\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_auth_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_auth_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()
nabd.DEVS.update(nabd.load_devices())

ADMIN_GETS = ("/api/settings", "/api/db/status", "/api/db/backups")


def login(password, ip="10.0.0.1"):
    c = nabd.app.test_client()
    r = c.post("/api/login", json={"password": password},
               environ_base={"REMOTE_ADDR": ip})
    if r.status_code == 200:
        csrf = c.get_cookie(nabd._csrf_cookie())
        assert csrf and csrf.value, "لم يصدر الخادم Cookie CSRF بعد الدخول"
        c.environ_base["HTTP_X_CSRF_TOKEN"] = csrf.value
    return c, r


def check_anonymous():
    c = nabd.app.test_client()
    r = c.get("/")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login"), r
    assert "كلمة المرور" in c.get("/login").get_data(as_text=True)
    assert c.get("/healthz").status_code == 200
    # طلبات بلا كلمة مرور لا تُحسب تخميناً
    for _ in range(10):
        assert c.get("/api/status").status_code == 401
    assert c.post("/api/devices", json={"name": "x", "ip": "192.0.2.9"}).status_code == 401
    assert "x" not in nabd.DEVS


def check_page_script():
    # دالتان بالاسم نفسه تلغي إحداهما الأخرى بصمت (حدث ذلك مع فلتر المجموعات)
    sources = [nabd.PAGE]
    static_js = ROOT / "static" / "app.js"
    if static_js.exists():
        sources.append(static_js.read_text(encoding="utf-8"))
        assert "X-CSRF-Token" in sources[-1]
    names = []
    for src in sources:
        names += re.findall(r"^(?:async )?function (\w+)\(", src, re.M)
    assert len(names) > 50 and len(names) == len(set(names)), \
        sorted(n for n in set(names) if names.count(n) > 1)


def check_roles():
    admin, r = login(ADMIN)
    assert r.status_code == 200 and r.get_json()["role"] == "admin", r.get_json()
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie, cookie
    csrf = admin.get_cookie(nabd._csrf_cookie())
    assert csrf and csrf.value, "Cookie CSRF غير موجودة في العميل"
    assert admin.get("/api/status").get_json()["role"] == "admin"
    for path in ADMIN_GETS:
        assert admin.get(path).status_code == 200, path
    assert admin.post("/api/alerts/ack", json={"key": "csrf-test", "ack": False},
                      headers={"X-CSRF-Token": "invalid"}).status_code == 403
    assert admin.post("/api/alerts/ack", json={"key": "csrf-test", "ack": False}).status_code == 200

    viewer, r = login(VIEWER)
    assert r.get_json()["role"] == "viewer"
    for path in ("/", "/api/status", "/api/clients", "/api/incidents", "/api/events"):
        assert viewer.get(path).status_code == 200, path
    for path in ADMIN_GETS + ("/api/db/backups/x.db/download",):
        assert viewer.get(path).status_code == 403, path
    writes = [r for r in nabd.app.url_map.iter_rules()
              if r.rule not in ("/api/login", "/api/logout", "/api/prefs",
                                "/api/passkeys/login/options",
                                "/api/passkeys/login/verify")
              and r.methods & {"POST", "PUT", "DELETE"}]
    assert len(writes) > 15
    for rule in writes:
        path = rule.rule.replace("<name>", "R1")
        for method in rule.methods & {"POST", "PUT", "DELETE"}:
            got = viewer.open(path, method=method, json={}).status_code
            assert got == 403, (method, path, got)
    assert "R1" in nabd.DEVS

    # تسجيل الخروج يلغي الجلسة على الخادم لا في المتصفح فقط
    name = nabd._session_cookie()
    token = viewer.get_cookie(name).value
    assert viewer.post("/api/logout", json={}).status_code == 200
    thief = nabd.app.test_client()
    thief.set_cookie(name, token)
    assert thief.get("/api/status").status_code == 401
    thief.set_cookie(name, "forged")
    assert thief.get("/api/status").status_code == 401


def check_basic_and_origin():
    c = nabd.app.test_client()

    def basic(pw):
        return {"Authorization": "Basic " + base64.b64encode(f"u:{pw}".encode()).decode()}

    assert c.get("/api/status", headers=basic("viewer-456")).status_code == 200
    assert c.get("/api/settings", headers=basic("viewer-456")).status_code == 403
    r = c.post("/api/login", json={"password": ADMIN},
               headers={"Origin": "http://evil.example"})
    assert r.status_code == 403, r.status_code
    assert c.post("/api/login", data="password=x").status_code == 415


def check_bruteforce():
    codes = [login("wrong", ip="10.9.9.9")[1].status_code for _ in range(5)]
    assert codes[:3] == [401, 401, 401] and codes[3] == 429 and codes[4] == 429, codes
    assert login(ADMIN, ip="10.9.9.9")[1].status_code == 429
    assert login(ADMIN, ip="10.0.0.2")[1].status_code == 200


def check_operator():
    # المشغّل: يقرأ ويعمل العمليات، لكن لا يلمس الإعدادات/النسخ/الرموز
    oper, r = login(OPERATOR, ip="10.0.0.5")
    assert r.status_code == 200 and r.get_json()["role"] == "operator", r.get_json()
    for path in ("/api/status", "/api/clients", "/api/events"):
        assert oper.get(path).status_code == 200, path
    for path in ("/api/settings", "/api/db/status", "/api/tokens", "/api/audit"):
        assert oper.get(path).status_code == 403, path
    assert oper.get("/api/db/backups/nabd-20200101-000000-x.db.gz/download").status_code == 403
    r = oper.put("/api/settings", json={"dashboard": {"viewer_password": "x"}})
    assert r.status_code == 403, r.status_code
    # عمليات مسموحة للمشغّل (JSON صالح حتى لا يصطدم بحارس الكتابة)
    r = oper.post("/api/alerts/ack", json={"key": "device:none", "ack": False})
    assert r.status_code == 200, r.status_code
    # المشاهد لا يكتب شيئاً حتى لو كان التنبيه موجوداً
    viewer, _ = login(VIEWER, ip="10.0.0.6")
    assert viewer.post("/api/alerts/ack", json={"key": "device:none", "ack": False}).status_code == 403


def check_hashed_config():
    # بعد أول دخول لكل دور يجب أن تُرحَّل كلماته في config.yaml إلى تجزئة
    cfg = yaml.safe_load((TMP / "config.yaml").read_text(encoding="utf-8"))
    dash = cfg["dashboard"]
    for key in ("password", "viewer_password", "operator_password"):
        assert str(dash[key]).startswith("pbkdf2_sha256$"), (key, dash[key])
        assert dash[key] not in (ADMIN, VIEWER, OPERATOR), key
    # الكلمات الأصلية ما زالت تعمل بعد الترحيل
    assert login(ADMIN, ip="10.0.0.10")[1].status_code == 200
    assert login(VIEWER, ip="10.0.0.10")[1].status_code == 200
    assert login(OPERATOR, ip="10.0.0.10")[1].status_code == 200


def check_api_tokens():
    admin, _ = login(ADMIN, ip="10.0.0.7")
    r = admin.post("/api/tokens", json={"name": "t1", "role": "viewer", "days": 1})
    assert r.status_code == 200, r.get_json()
    token = r.get_json()["token"]
    hdr = {"Authorization": "Bearer " + token}
    c = nabd.app.test_client()
    assert c.get("/api/status", headers=hdr).status_code == 200
    assert c.get("/api/settings", headers=hdr).status_code == 403   # viewer token
    assert c.post("/api/alerts/ack", json={"key": "x", "ack": False},
                  headers=hdr).status_code == 403
    # رمز معطوب يُرفض
    assert c.get("/api/status", headers={"Authorization": "Bearer nabd_bogus"}).status_code == 401
    # الإلغاء يوقف الرمز فوراً
    assert admin.delete("/api/tokens/t1").status_code == 200
    assert c.get("/api/status", headers=hdr).status_code == 401


def check_mfa():
    admin, _ = login(ADMIN, ip="10.0.0.8")
    r = admin.post("/api/mfa/enroll", json={})
    assert r.status_code == 200, r.get_json()
    secret = r.get_json()["secret"]
    code = nabd.totp_code(secret)
    assert not nabd.MFA_SECRET   # لم يُفعّل بعد التأكيد
    assert admin.post("/api/mfa/verify", json={"code": "000000"}
                      ).status_code == 401
    r = admin.post("/api/mfa/verify", json={"code": code})
    assert r.status_code == 200 and r.get_json()["enabled"], r.get_json()
    # الدخول بكلمة المرور وحدها مرفوض، ومع الرمز ينجح
    r = login(ADMIN, ip="10.0.0.8")[1]
    assert r.status_code == 401 and r.get_json().get("mfa_required"), r.get_json()
    c = nabd.app.test_client()
    r = c.post("/api/login", json={"password": ADMIN, "code": nabd.totp_code(nabd.MFA_SECRET)},
               environ_base={"REMOTE_ADDR": "10.0.0.8"})
    assert r.status_code == 200, r.get_json()
    # الإيقاف يتطلب رمزاً صحيحاً
    assert admin.post("/api/mfa/disable", json={"code": "000000"}).status_code == 401
    assert admin.post("/api/mfa/disable", json={"code": nabd.totp_code(nabd.MFA_SECRET)}).status_code == 200
    assert not nabd.MFA_SECRET


def check_basic_auth_toggle():
    c = nabd.app.test_client()

    def basic(pw):
        return {"Authorization": "Basic " + base64.b64encode(f"u:{pw}".encode()).decode()}

    # مفعّل افتراضياً (توافق خلفي)
    assert c.get("/api/status", headers=basic(ADMIN)).status_code == 200

    cfg = nabd._normalize_config(nabd.CFG)
    cfg["dashboard"]["basic_auth_enabled"] = False
    nabd.apply_runtime_config(cfg)

    # تعطيل Basic Auth يرفض ترويسة Authorization القديمة
    assert c.get("/api/status", headers=basic(ADMIN)).status_code == 401
    # لكن جلسة الدخول ورمز API يظلان يعملان
    admin, r = login(ADMIN, ip="10.0.0.30")
    assert r.status_code == 200
    assert admin.get("/api/status").status_code == 200
    token_resp = admin.post("/api/tokens", json={"name": "t-basic", "role": "viewer", "days": 1})
    assert token_resp.status_code == 200
    token = token_resp.get_json()["token"]
    assert c.get("/api/status", headers={"Authorization": "Bearer " + token}).status_code == 200
    assert admin.delete("/api/tokens/t-basic").status_code == 200

    # تحذير عند التفعيل بدون TLS
    cfg = nabd._normalize_config(nabd.CFG)
    cfg["dashboard"]["basic_auth_enabled"] = True
    cfg["dashboard"]["tls_cert"] = ""
    cfg["dashboard"]["tls_key"] = ""
    nabd.apply_runtime_config(cfg)
    status = c.get("/api/status", headers=basic(ADMIN)).get_json()
    codes = [w.get("code") for w in status.get("warnings") or []]
    assert "basic_auth_without_tls" in codes, status.get("warnings")


def check_config_roundtrip():
    # حفظ الإعدادات يجب ألا يُسقط مفاتيح اللوحة من config.yaml
    cfg = nabd._normalize_config(nabd.CFG)
    cfg["dashboard"].update(viewer_password="v-pass", tls_cert="/c.pem", tls_key="/k.pem")
    saved = yaml.safe_load(nabd.render_config(cfg))["dashboard"]
    assert (saved["viewer_password"], saved["tls_cert"], saved["tls_key"]) == ("v-pass", "/c.pem", "/k.pem"), saved
    assert saved.get("basic_auth_enabled") is True


def check_password_change():
    admin, _ = login(ADMIN, ip="10.0.0.3")
    r = admin.put("/api/settings", json={"dashboard": {"viewer_password": ADMIN}})
    assert r.status_code == 400, r.get_json()
    r = admin.put("/api/settings", json={"dashboard": {"viewer_password": "new-viewer"}})
    assert r.status_code == 200 and r.get_json()["password_changed"], r.get_json()
    saved = yaml.safe_load((TMP / "config.yaml").read_text(encoding="utf-8"))["dashboard"]
    assert str(saved["viewer_password"]).startswith("pbkdf2_sha256$")
    assert saved["viewer_password"] != "new-viewer"
    assert admin.get("/api/status").status_code == 401      # كل الجلسات انتهت
    assert login(VIEWER, ip="10.0.0.4")[1].status_code == 401
    assert login("new-viewer", ip="10.0.0.4")[1].get_json()["role"] == "viewer"
    admin, _ = login(ADMIN, ip="10.0.0.3")
    r = admin.put("/api/settings", json={"dashboard": {"clear_password": True}})
    assert r.status_code == 200, r.get_json()
    # بلا كلمة مرور للمدير تبقى اللوحة مفتوحة كما كانت سابقاً ولا يبقى حساب مشاهد
    open_client = nabd.app.test_client()
    assert open_client.get("/api/status").get_json()["role"] == "admin"
    assert nabd.VIEWER_PW == ""


if __name__ == "__main__":
    check_page_script()
    check_anonymous()
    check_roles()
    check_operator()
    check_hashed_config()
    check_api_tokens()
    check_mfa()
    check_basic_and_origin()
    check_basic_auth_toggle()
    check_bruteforce()
    check_config_roundtrip()
    check_password_change()
    print("OK")

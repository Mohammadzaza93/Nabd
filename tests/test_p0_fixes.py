#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات إصلاحات P0: الإعدادات، الربط، تيليجرام، SLA، Outbox، الاستعادة."""
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import nabd  # noqa: E402
from backend.config import _normalize_config  # noqa: E402


# ---------------------------------------------------------- 1) render_config

def test_render_config_round_trip_preserves_example_sections():
    cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    cfg["unifi"] = {"enabled": True, "url": "https://unifi.example:8443",
                    "api_key": "test-key", "sync_minutes": 5}
    cfg["my_custom_section"] = {"nested": {"values": [1, 2, 3]}}
    cfg["snmp"]["require_v3"] = True
    cfg["snmp"]["v3"] = {"enabled": True, "user": "monitor",
                         "auth_password": "test-auth", "priv_password": "test-priv"}
    cfg["agents"] = {"enabled": True, "tokens": ["test-agent-token"]}
    cfg["sms"] = {"enabled": True, "url": "https://sms.example/send",
                  "token": "test-sms-token", "to": ["+10000000000"]}

    back = yaml.safe_load(nabd.render_config(cfg))

    for key in cfg:
        assert key in back, f"section lost on save: {key}"
    assert back["unifi"]["api_key"] == "test-key"
    assert back["my_custom_section"] == {"nested": {"values": [1, 2, 3]}}
    assert back["snmp"]["require_v3"] is True
    assert back["snmp"]["v3"]["user"] == "monitor"
    assert back["agents"]["tokens"] == ["test-agent-token"]
    assert back["sms"]["enabled"] is True

    # القيم بعد التطبيع متطابقة، وإعادة الحفظ مستقرة (idempotent).
    before = _normalize_config(cfg)
    after = _normalize_config(back)
    for key in before:
        if not key.startswith("_"):
            assert after[key] == before[key], key
    assert nabd.render_config(back) == nabd.render_config(cfg)


def test_render_config_does_not_materialize_absent_sections():
    back = yaml.safe_load(nabd.render_config({"dashboard": {"host": "127.0.0.1"}}))
    for absent in ("unifi", "agents", "auto_remediation", "sms",
                   "passive_monitoring", "service_monitor"):
        assert absent not in back


def test_render_config_preserves_unknown_subkeys():
    cfg = {"dashboard": {"host": "127.0.0.1", "custom_flag": True},
           "snmp": {"custom_oid": "1.3.6.1.4.1.9999"},
           "database": {"postgres": {"log_file": "/tmp/pg.log"}}}
    back = yaml.safe_load(nabd.render_config(cfg))
    assert back["dashboard"]["custom_flag"] is True
    assert back["snmp"]["custom_oid"] == "1.3.6.1.4.1.9999"
    assert back["database"]["postgres"]["log_file"] == "/tmp/pg.log"


# ------------------------------------------------- 4) ربط اللوحة بلا كلمة مرور

@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "10.0.0.5",
                                  "example.local", ""])
def test_non_loopback_binding_without_password_rejected(host):
    with pytest.raises(RuntimeError, match="dashboard.password"):
        nabd._validate_dashboard_binding(host, "")


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.53", "::1", "[::1]",
                                  "localhost"])
def test_loopback_binding_without_password_allowed(host):
    nabd._validate_dashboard_binding(host, "")


def test_non_loopback_binding_with_password_allowed():
    nabd._validate_dashboard_binding("192.168.1.10", "test-password")


def test_save_config_file_validates_before_writing(tmp_path, monkeypatch):
    target = tmp_path / "config.yaml"
    target.write_text("dashboard:\n  host: 127.0.0.1\n", encoding="utf-8")
    monkeypatch.setattr(nabd, "CONFIG_PATH", str(target))
    monkeypatch.delenv("NABD_DASH_PASSWORD", raising=False)
    monkeypatch.delenv("NABD_DASH_PASSWORD_HASH", raising=False)
    cfg = {"dashboard": {"host": "192.168.1.10", "password": ""}}
    with pytest.raises(RuntimeError, match="dashboard.password"):
        nabd.save_config_file(cfg)
    # الملف الأصلي لم يُلمس.
    assert "127.0.0.1" in target.read_text(encoding="utf-8")


def test_save_config_file_allows_env_password(tmp_path, monkeypatch):
    target = tmp_path / "config.yaml"
    monkeypatch.setattr(nabd, "CONFIG_PATH", str(target))
    monkeypatch.setenv("NABD_DASH_PASSWORD", "test-env-password")
    nabd.save_config_file({"dashboard": {"host": "192.168.1.10", "password": ""}})
    assert target.exists()


# ---------------------------------------------------------- 5) أوامر تيليجرام

def test_telegram_commands_closed_when_chat_ids_empty(monkeypatch):
    monkeypatch.setitem(nabd.__dict__, "CFG",
                        {"telegram": {"token": "t", "chat_ids": []}})
    assert nabd._tg_command_allowed("12345") is False


def test_telegram_commands_only_for_listed_chats(monkeypatch):
    monkeypatch.setitem(
        nabd.__dict__, "CFG",
        {"telegram": {"token": "t", "chat_ids": ["111", "PUT_chat_id"]}})
    assert nabd._tg_command_allowed("111") is True
    assert nabd._tg_command_allowed("222") is False
    assert nabd._tg_command_allowed("PUT_chat_id") is False


def test_telegram_ping_limited_to_inventory(monkeypatch):
    sent = []
    pinged = []
    monkeypatch.setattr(nabd, "_tg_send_chat",
                        lambda chat_id, text: sent.append(text))
    monkeypatch.setattr(nabd, "ping",
                        lambda ip: pinged.append(ip) or (True, 1.0, 0, 1, 1, 1, 0))
    monkeypatch.setitem(nabd.__dict__, "DEVS",
                        {"Switch": {"name": "Switch", "ip": "192.168.1.2"}})

    nabd._handle_tg_command("111", "/ping 8.8.8.8")
    assert pinged == []  # هدف حر خارج الجرد لا يُفحص
    assert "الجرد" in sent[-1]

    nabd._handle_tg_command("111", "/ping Switch")
    assert pinged == ["192.168.1.2"]


# ------------------------------------------------------------------ 2) SLA

def _sla_db(tmp_path):
    import sqlite3
    conn = sqlite3.connect(tmp_path / "sla.db")
    conn.executescript(
        "CREATE TABLE samples(ts REAL, name TEXT, rtt REAL, cpu REAL, mem REAL,"
        " in_bps REAL, out_bps REAL, ports_up INTEGER, ports_total INTEGER);"
        "CREATE TABLE sample_hourly(ts REAL, name TEXT, rtt REAL, cpu REAL,"
        " mem REAL, in_bps REAL, out_bps REAL, ports_up INTEGER,"
        " ports_total INTEGER, samples INTEGER, up_samples INTEGER);"
        "CREATE TABLE maintenance_log(name TEXT, started REAL, ended REAL);")
    return conn


def test_sla_weights_hourly_samples_and_reports_coverage(tmp_path):
    import threading
    import time as _time

    from backend.services.reports import sla_report

    conn = _sla_db(tmp_path)
    now = _time.time()
    hour_ts = now - 10 * 86400  # أقدم من نافذة التفاصيل (7 أيام)
    # ساعة مختلطة: 30 ناجحة من 60 — كانت تُحسب «up» كاملة قبل الإصلاح.
    conn.execute("INSERT INTO sample_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 (hour_ts, "Mixed", 10.0, 50, 50, 0, 0, 1, 1, 60, 30))
    # صف ساعي قديم مجهول النتيجة: لا يدخل في النسبة ويظهر منفصلاً.
    conn.execute("INSERT INTO sample_hourly VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 (hour_ts, "Legacy", 10.0, 50, 50, 0, 0, 1, 1, 60, None))
    conn.commit()
    devs = {n: {"name": n, "ip": "192.168.1.2", "kind": "switch",
                "group": "g", "eff": "up"} for n in ("Mixed", "Legacy")}
    rep = sla_report("30d", db_exec=lambda sql, args=(): conn.execute(sql, args).fetchall(),
                     metrics_keep_days=7, metrics_step=60,
                     lock=threading.Lock(), devs=devs,
                     maintenance_seconds=lambda *a: 0)
    by_name = {d["name"]: d for d in rep["devices"]}
    assert by_name["Mixed"]["pct"] == 50.0
    assert by_name["Mixed"]["samples"] == 60
    assert by_name["Mixed"]["downtime"] == 1800  # نصف ساعة معروفة
    # تغطية ناقصة ظاهرة: ساعة واحدة من 30 يوماً.
    assert by_name["Mixed"]["coverage_pct"] < 1
    assert by_name["Legacy"]["pct"] is None
    assert by_name["Legacy"]["legacy_unknown_samples"] == 60
    assert rep["summary"]["legacy_unknown_samples"] == 60
    assert rep["summary"]["coverage_pct"] < 1


def test_retention_rollup_counts_up_samples(tmp_path):
    import time as _time

    from backend.storage.retention import RetentionPolicy
    from db import Database

    database = Database(str(tmp_path), {"driver": "sqlite",
                                        "sqlite_path": "nabd.db"})
    database.init_schema()
    now = _time.time()
    old = now - 10 * 86400
    hour = int(old // 3600) * 3600
    for i in range(4):
        database.execute(
            "INSERT INTO samples(ts,name,rtt) VALUES (?,?,?)",
            (hour + i * 60, "Dev", 5.0 if i < 3 else None))
    RetentionPolicy(7, 90).compact(database, now=now)
    rows = database.query(
        "SELECT samples, up_samples FROM sample_hourly WHERE name='Dev'")
    assert rows == [(4, 3)]


# ------------------------------------------------------------------ 3) Outbox

def _outbox_service(tmp_path, session, **overrides):
    import queue as _queue

    from backend.services.notifications import NotificationService
    from backend.services.outbox import NotificationOutbox
    from db import Database

    database = Database(str(tmp_path), {"driver": "sqlite",
                                        "sqlite_path": "nabd.db"})
    database.init_schema()
    outbox = NotificationOutbox(lambda: database, caps={"webhook": 2})
    deps = dict(
        log=lambda msg: None,
        now_str=lambda: "2026-01-01 00:00:00",
        to_int=lambda value, default=0: int(value) if value else default,
        notif_on=lambda kind: True,
        get_version=lambda: "test",
        get_email=lambda: {},
        get_webhook=lambda: {"enabled": True,
                             "url": "https://example.test/hook", "kinds": []},
        get_policies=lambda: {"default": {"retries": 2, "interval_minutes": 10,
                                         "fallback_kind": "info"}},
        get_templates=lambda: {"default": ("{first}", "{text}")},
        get_escalation_state=lambda: {},
        escalation_lock=None,
        get_tg_on=lambda: False,
        get_token=lambda: "",
        get_chats=lambda: [],
        emailq=_queue.Queue(), hookq=_queue.Queue(), outq=_queue.Queue(),
        email_max_queue=10, hook_max_queue=10,
        tg_max_queue=10, tg_max_pending=10,
        tg_session=None, hook_session=session, outbox=outbox,
    )
    deps.update(overrides)
    return NotificationService(**deps), database, outbox


class _FakeResponse:
    def __init__(self, status_code, headers=None, payload=None):
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.headers = headers or {}
        self.text = ""
        self._payload = payload or {}

    def json(self):
        return self._payload


class _FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


def test_outbox_survives_restart_and_sends_with_idempotency_key(tmp_path, monkeypatch):
    import backend.services.notifications as notif_mod
    monkeypatch.setattr(notif_mod.NotificationService, "_unsafe_webhook_url",
                        lambda self, url: None)
    session = _FakeSession([_FakeResponse(200)])
    service, database, outbox = _outbox_service(tmp_path, session)
    service.notify("device down", "device_down", event_id="evt-1")
    # إعادة نفس الحدث لا تكرر التسليمة.
    service.notify("device down", "device_down", event_id="evt-1")
    rows = database.query("SELECT status FROM notification_outbox")
    assert rows == [("pending",)]

    # «إعادة تشغيل»: خدمة جديدة على نفس قاعدة البيانات تصرّف المنتظر.
    service2, _db, _ob = _outbox_service(tmp_path, session)
    due = outbox.claim_due(("webhook",))
    assert len(due) == 1
    service2._deliver_outbox(due[0])
    assert database.query("SELECT status FROM notification_outbox") == [("sent",)]
    headers = session.calls[0][1]["headers"]
    assert headers["Idempotency-Key"] == due[0]["id"]
    assert headers["X-Nabd-Event-Id"] == "evt-1"


def test_outbox_retry_after_and_permanent_failure(tmp_path, monkeypatch):
    import time as _time

    import backend.services.notifications as notif_mod
    monkeypatch.setattr(notif_mod.NotificationService, "_unsafe_webhook_url",
                        lambda self, url: None)
    session = _FakeSession([
        _FakeResponse(429, headers={"Retry-After": "600"}),
        _FakeResponse(401),
    ])
    service, database, outbox = _outbox_service(tmp_path, session)
    service.notify("rate limited", "device_down", event_id="evt-429")
    due = outbox.claim_due(("webhook",))
    before = _time.time()
    service._deliver_outbox(due[0])
    status, next_at, attempts = database.query(
        "SELECT status, next_attempt_at, attempts FROM notification_outbox")[0]
    assert status == "pending" and attempts == 1
    assert next_at >= before + 590  # احترم Retry-After

    service.notify("bad token", "device_down", event_id="evt-401")
    due = outbox.claim_due(("webhook",))
    assert len(due) == 1  # الأولى مؤجلة فلا تحجب الثانية
    service._deliver_outbox(due[0])
    assert database.query(
        "SELECT status FROM notification_outbox WHERE event_id='evt-401'"
    ) == [("dead",)]


def test_outbox_overflow_marks_oldest_dropped_not_silent(tmp_path, monkeypatch):
    import backend.services.notifications as notif_mod
    monkeypatch.setattr(notif_mod.NotificationService, "_unsafe_webhook_url",
                        lambda self, url: None)
    service, database, _outbox = _outbox_service(tmp_path, _FakeSession([]))
    for i in range(3):  # السقف 2 في _outbox_service
        service.notify(f"msg {i}", "device_down", event_id=f"evt-{i}")
    rows = database.query(
        "SELECT event_id, status, last_error FROM notification_outbox "
        "ORDER BY created_at")
    assert rows[0][1] == "dropped" and rows[0][2] == "overflow_oldest"
    assert [r[1] for r in rows[1:]] == ["pending", "pending"]
    assert service.outbox_stats()["webhook"]["dropped"] == 1


def test_telegram_401_is_permanent_not_endless_retry(tmp_path):
    session = _FakeSession([_FakeResponse(401)])
    service, _db, _ob = _outbox_service(
        tmp_path, session, tg_session=session, get_token=lambda: "bad-token")
    assert service.tg_send("111", "hi") == "drop"


# ---------------------------------------------------------- 6) استعادة DB

def _backup_key_env(monkeypatch):
    import base64
    monkeypatch.setenv("NABD_BACKUP_ENCRYPTION_KEY",
                       base64.urlsafe_b64encode(b"k" * 32).decode())


def test_sqlite_restore_round_trip_and_safety_backup(tmp_path, monkeypatch):
    from db import Database

    _backup_key_env(monkeypatch)
    database = Database(str(tmp_path), {"driver": "sqlite",
                                        "sqlite_path": "nabd.db",
                                        "backup": {"dir": "backups"}})
    database.init_schema()
    database.execute("INSERT INTO events(ts,name,ip,etype) VALUES (1,'A','1.1.1.1','down')")
    backup = database.create_backup("manual")
    database.execute("DELETE FROM events")
    assert database.query("SELECT COUNT(*) FROM events") == [(0,)]

    result = database.restore(backup["name"])
    assert result["ok"] and result["safety_backup"]
    assert database.query("SELECT name FROM events") == [("A",)]


def test_sqlite_restore_corrupt_backup_leaves_live_db_untouched(tmp_path, monkeypatch):
    import gzip
    import hashlib

    from db import Database

    _backup_key_env(monkeypatch)
    database = Database(str(tmp_path), {"driver": "sqlite",
                                        "sqlite_path": "nabd.db",
                                        "backup": {"dir": "backups"}})
    database.init_schema()
    database.execute("INSERT INTO events(ts,name,ip,etype) VALUES (1,'A','1.1.1.1','down')")
    # نسخة «صالحة الشكل» لكن محتواها ليس قاعدة بيانات.
    name = "nabd-20260101-000000-manual.db.gz"
    path = tmp_path / "backups" / name
    path.parent.mkdir(exist_ok=True)
    with gzip.open(path, "wb") as f:
        f.write(b"not a sqlite database")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    (tmp_path / "backups" / (name + ".sha256")).write_text(
        f"{digest}  {name}  {path.stat().st_size}\n", encoding="ascii")

    with pytest.raises(RuntimeError):
        database.restore(name)
    assert database.query("SELECT name FROM events") == [("A",)]


def test_postgres_restore_is_single_transaction(tmp_path, monkeypatch):
    import gzip

    import db as db_mod
    from db import Database

    database = Database(str(tmp_path), {"driver": "postgres",
                                        "backup": {"dir": "backups"}})
    name = "nabd-20260101-000000-manual.sql.gz"
    path = tmp_path / "backups" / name
    path.parent.mkdir(exist_ok=True)
    with gzip.open(path, "wb") as f:
        f.write(b"CREATE TABLE public.events(ts double precision);\n")
    monkeypatch.setattr(database, "create_backup",
                        lambda reason="manual": {"name": "safety"})
    monkeypatch.setattr(database, "init_schema", lambda: None)
    monkeypatch.setattr(db_mod, "_pg_bin", lambda tool: "/usr/bin/psql")
    calls = []

    class _Result:
        returncode = 1
        stderr = b"boom"
        stdout = b""

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return _Result()

    monkeypatch.setattr(db_mod.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="تُراجع"):
        database.restore(name)
    assert len(calls) == 1  # الحذف والاستيراد في استدعاء/معاملة واحدة
    cmd = calls[0]
    assert "--single-transaction" in cmd
    assert any("DROP SCHEMA public CASCADE" in part for part in cmd)
    assert "-f" in cmd


def test_restore_gate_blocks_concurrent_operations(tmp_path):
    import threading

    from db import Database

    database = Database(str(tmp_path), {"driver": "sqlite",
                                        "sqlite_path": "nabd.db"})
    database.init_schema()
    done = []
    with database._gate:
        database._restore_owner = 999999  # خيط استعادة آخر
    worker = threading.Thread(
        target=lambda: done.append(database.query("SELECT 1")), daemon=True)
    worker.start()
    worker.join(timeout=0.5)
    assert done == []  # العملية تنتظر انتهاء الاستعادة
    with database._gate:
        database._restore_owner = None
        database._gate.notify_all()
    worker.join(timeout=5)
    assert done == [[(1,)]]


def test_restore_rejects_wrong_extension_for_engine(tmp_path):
    from db import Database
    db = Database(str(tmp_path), {"driver": "sqlite", "sqlite_path": "nabd.db"})
    with pytest.raises(RuntimeError, match="لا يطابق محرك"):
        db.restore("nabd-20261229-120000-manual.sql.gz")

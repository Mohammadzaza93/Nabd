# -*- coding: utf-8 -*-
"""اختبارات جولة موثوقية المراقبة (P1): SNMP deadline/backoff، منع
التذبذب، وصحة مصادر UniFi/RouterOS."""
import pathlib
import sys
import threading
import time
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import discover  # noqa: E402
from backend.core.alerts import FailureTracker  # noqa: E402
from backend.core.problems import build_problems  # noqa: E402
from backend.services import orchestrator  # noqa: E402
from backend.services import snmp as snmp_svc  # noqa: E402
from db import Database  # noqa: E402


# ------------------------------------------------------------ منع التذبذب
def test_recovery_needs_two_successes_and_down_at_is_first_failure():
    tracker = FailureTracker(threshold=3)
    t0 = 1000.0
    assert tracker.record("A", False, now=t0).state == "unknown"
    assert tracker.record("A", False, now=t0 + 10).state == "unknown"
    down = tracker.record("A", False, now=t0 + 20)
    assert down.state == "down" and down.just_failed
    assert down.down_at == t0  # أول فشل، لا وقت الإعلان
    pending = tracker.record("A", True, now=t0 + 30)
    assert pending.state == "down" and not pending.just_recovered
    # فشل بعد نجاح وحيد: يبقى ساقطاً وdown_at الأصلي محفوظ
    again = tracker.record("A", False, now=t0 + 40)
    assert again.state == "down" and again.down_at == t0
    assert tracker.record("A", True, now=t0 + 50).state == "down"
    up = tracker.record("A", True, now=t0 + 60)
    assert up.state == "up" and up.just_recovered and up.down_at is None


def test_tracker_persists_successes_and_down_at(tmp_path):
    db = Database(str(tmp_path), {"driver": "sqlite",
                                   "sqlite_path": str(tmp_path / "a.db")})
    db.init_schema()
    first = FailureTracker(threshold=2, database=db)
    first.record("R", False, now=100.0)
    first.record("R", False, now=110.0)
    first.record("R", True, now=120.0)  # نجاح أول: عودة معلّقة محفوظة
    second = FailureTracker(threshold=2, database=db)
    snap = second.snapshot("R")
    assert snap["state"] == "down" and snap["successes"] == 1
    assert snap["down_at"] == 100.0
    up = second.record("R", True, now=130.0)
    assert up.state == "up" and up.just_recovered


# ------------------------------------------------------------ orchestrator
class _Result:
    def __init__(self, ok):
        self.ok = ok
        self.latency_ms = 1.0 if ok else None


def _cycle_harness():
    devs = {"A": {"name": "A", "ip": "10.0.0.1", "kind": "switch",
                  "group": "g", "parent": "", "raw": "unknown",
                  "eff": "unknown", "since": 0.0, "down_at": None,
                  "fails": 0, "rtt": None, "last_ok": None,
                  "alerted": False, "down_suppressed": False,
                  "up_pending": False}}
    state = {"ok": True, "maint": {}, "sent": []}
    tracker = FailureTracker(threshold=2)

    class Scheduler:
        def __init__(self, *a, **k):
            pass

        def run(self, targets):
            return [(name, _Result(state["ok"])) for name, _ip in targets]

    def send_group(items, icon, title, tail, kind=None):
        for d in items:
            state["sent"].append((kind, d["name"]))

    kwargs = dict(
        lock=threading.RLock(), devs=devs, as_targets=lambda x: x,
        ProbeScheduler=Scheduler, PingProbe=lambda timeout=None: None,
        probe_timeout=1, workers=1,
        publisher=types.SimpleNamespace(publish_many=lambda r: None),
        ping_tracker_get=lambda: tracker, threshold=2,
        chain_has_down=lambda d: False, log_event=lambda *a: None,
        open_incident=lambda *a: None, update_incident=lambda *a, **k: None,
        close_incidents=lambda *a: None, affected_by=lambda n: 0,
        maintenance_map=lambda: dict(state["maint"]), net={"state": "up"},
        now_str=lambda: "now", fmt_dur=lambda s: f"{int(s)}s",
        notify=lambda *a: None, diagnose_down=lambda x: None,
        poll_recovered=lambda x: None, snmp_on_get=lambda: False,
        send_group_fn=send_group)
    return devs, state, lambda: orchestrator.cycle(**kwargs)


def test_cycle_pending_recovery_and_maintenance_pair():
    devs, state, run = _cycle_harness()
    run()  # up
    assert devs["A"]["eff"] == "up"
    # سقوط أثناء الصيانة: لا تنبيه، ولا عودة يتيمة بعدها
    state["maint"] = {"A": time.time() + 3600}
    state["ok"] = False
    run(); run()
    assert devs["A"]["eff"] == "down" and state["sent"] == []
    state["maint"] = {}
    state["ok"] = True
    run()  # نجاح أول: ما زال ساقطاً رسمياً
    assert devs["A"]["eff"] == "down"
    run()  # نجاح ثانٍ: عودة صامتة (السقوط لم يُعلن)
    assert devs["A"]["eff"] == "up" and state["sent"] == []

    # سقوط مستمر بعد انتهاء الصيانة يُعلن تعويضياً
    state["maint"] = {"A": time.time() + 3600}
    state["ok"] = False
    run(); run()
    assert state["sent"] == []
    state["maint"] = {}
    run()  # ما زال ساقطاً وصيانته انتهت
    assert state["sent"] == [("device_down", "A")]
    # عودة أثناء صيانة بعد إعلان: تُرسل بعد انتهائها لا تضيع
    state["maint"] = {"A": time.time() + 3600}
    state["ok"] = True
    run(); run()
    assert state["sent"] == [("device_down", "A")]
    state["maint"] = {}
    run()
    assert state["sent"] == [("device_down", "A"), ("device_up", "A")]


# ------------------------------------------------------------ SNMP
def _snmp_setup(monkeypatch, cfg=None):
    runtime = types.SimpleNamespace(
        snmp_state={}, snmp_prev={}, snmp_history={}, snmp_alerts={},
        snmp_backoff={}, snmp_lock=threading.RLock(),
        snmp_poll_lock=threading.Lock(),
        snmp_poll_state={"running": False})
    devs = {"SW": {"name": "SW", "ip": "10.0.0.2", "kind": "switch",
                   "group": "g", "rtt": 1.0, "limits": {}}}
    snmp_svc.configure(
        LOCK=threading.RLock(), DEVS=devs, RUNTIME=runtime,
        SNMP=dict(cfg or {}), suppressed=lambda n: False,
        _as_int=lambda v, d, m=0: max(m, int(v)),
        _as_range=lambda v, d, lo, hi: min(hi, max(lo, float(v))),
        _as_bool=lambda v, d=False: bool(v),
        log=lambda *a: None, log_event=lambda *a: None,
        notify=lambda *a: None, now_str=lambda: "now",
        db_exec=lambda *a: [], db_execmany=lambda *a: None,
        bump_status=lambda: None, fmt_dur=lambda s: str(s),
        parse_sensors=lambda x: [], track_snmp_changes=lambda *a: None,
        SNMPError=Exception, SNMPTimeout=TimeoutError,
        _get_snmp_on=lambda: True)
    return runtime, devs


class _SlowClient:
    timeout = 5.0

    def get(self, oids):
        return {oid: "x" for oid in oids}

    def get_one(self, oid, default=None):
        return None

    def walk(self, base, max_rows=4000):
        time.sleep(0.25)
        return {}

    def close(self):
        pass


def test_snmp_deadline_cuts_slow_device(monkeypatch):
    runtime, _devs = _snmp_setup(monkeypatch, {
        "device_deadline_seconds": 0.1, "failure_backoff_seconds": 60,
        "failure_backoff_max_seconds": 900})
    monkeypatch.setattr(snmp_svc, "_make_snmp_client",
                        lambda dev: _SlowClient())
    started = time.time()
    result = snmp_svc.poll_device("SW")
    assert result["ok"] is False
    assert "المهلة الإجمالية" in result["error"]
    assert time.time() - started < 2
    # الفشل سجّل تراجعاً
    assert snmp_svc._backoff_remaining("SW") > 0


def test_snmp_backoff_skips_poll_all_and_force_bypasses(monkeypatch):
    runtime, _devs = _snmp_setup(monkeypatch, {"workers": 2})
    calls = []
    monkeypatch.setattr(snmp_svc, "poll_device",
                        lambda name, force=False: calls.append(name)
                        or {"ok": True})
    snmp_svc._record_poll_result("SW", False)
    out = snmp_svc.poll_all()
    assert out["total"] == 0 and out["skipped_backoff"] == 1 and calls == []
    assert runtime.snmp_poll_state["running"] is False
    out = snmp_svc.poll_all(force=True)
    assert out["total"] == 1 and calls == ["SW"]
    # نجاح يصفّر التراجع
    snmp_svc._record_poll_result("SW", True)
    assert snmp_svc._backoff_remaining("SW") == 0


def test_poll_all_isolates_exception_and_resets_running(monkeypatch):
    runtime, devs = _snmp_setup(monkeypatch, {"workers": 2})
    devs["SW2"] = dict(devs["SW"], name="SW2", ip="10.0.0.3")

    def boom(name, force=False):
        if name == "SW":
            raise RuntimeError("boom")
        return {"ok": True}

    monkeypatch.setattr(snmp_svc, "poll_device", boom)
    out = snmp_svc.poll_all(force=True)
    assert out["total"] == 2 and out["responded"] == 1
    assert runtime.snmp_poll_state["running"] is False
    assert runtime.snmp_poll_state["done"] == 2


# ------------------------------------------------------------ مصادر العملاء
def test_unifi_failure_distinguished_from_empty(monkeypatch):
    import requests

    class Resp:
        status_code = 401

        def json(self):
            return {}

    class Session:
        verify = True
        headers = {}

        def post(self, *a, **k):
            return Resp()

        def get(self, *a, **k):
            return Resp()

        def close(self):
            pass

    monkeypatch.setattr(requests, "Session", Session)
    cfg = {"unifi": {"enabled": True, "url": "https://ctrl.local",
                     "user": "u", "password": "p"}}
    result = discover.fetch_unifi_clients_result(cfg)
    assert result["ok"] is False and result["error_code"] == "unifi_login"
    assert discover.fetch_unifi_clients(cfg) == []  # توافق خلفي
    disabled = discover.fetch_unifi_clients_result({})
    assert disabled["ok"] is True and disabled["disabled"] is True


def test_routeros_partial_and_failure(monkeypatch):
    import librouteros

    class Api:
        def path(self, *path):
            if "wireless" in path:
                raise RuntimeError("no package")
            return [{"mac-address": "AA:BB:CC:DD:EE:FF",
                     "interface": "wifi1", "signal": "-60"}]

        def close(self):
            pass

    monkeypatch.setattr(librouteros, "connect", lambda **k: Api())
    cfg = {"router": {"host": "10.0.0.1", "user": "u", "password": "p"}}
    result = discover.fetch_wifi_clients_result(cfg)
    assert result["ok"] is True and result["partial"] is True
    assert len(result["clients"]) == 1

    def refuse(**k):
        raise OSError("refused")

    monkeypatch.setattr(librouteros, "connect", refuse)
    result = discover.fetch_wifi_clients_result(cfg)
    assert result["ok"] is False
    assert result["error_code"] == "routeros_connect"


def test_source_down_problem_card():
    out = build_problems(
        {"alerts": [], "maintenance": []}, {},
        source_health={"unifi": {"ok": False, "error": "فشل الدخول",
                                 "consecutive_failures": 3,
                                 "since": time.time() - 600,
                                 "last_attempt": time.time()}})
    assert out["healthy"] is False
    card = out["problems"][0]
    assert card["type"] == "source_down"
    assert card["steps"] and card["verify"]
    assert "قديمة" in card["title"]

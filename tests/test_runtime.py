#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PR-2: اختبارات backend.runtime.AppRuntime."""
import queue
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.runtime import AppRuntime  # noqa: E402


def test_constructor_sets_fields_and_does_not_init_db(tmp_path):
    rt = AppRuntime(tmp_path, {"database": {"driver": "sqlite"}}, paths=None)
    assert rt.base == tmp_path
    assert rt.cfg == {"database": {"driver": "sqlite"}}
    assert rt.db is None
    assert rt.sample_store is None
    assert rt.collector_service is None
    assert rt.ping_tracker is None
    assert isinstance(rt.collector_publisher, object)


def test_locks_and_queues_are_per_instance(tmp_path):
    a = AppRuntime(tmp_path, {})
    b = AppRuntime(tmp_path, {})

    # mutable state not shared
    assert a.auth_fails is not b.auth_fails
    assert a.snmp_state is not b.snmp_state
    assert a.snmp_history is not b.snmp_history
    assert a.snmp_prev is not b.snmp_prev
    assert a.snmp_alerts is not b.snmp_alerts
    assert a.scan_state is not b.scan_state
    assert a.escalation_state is not b.escalation_state

    # nested lists not shared
    a.scan_state["results"].append("x")
    assert b.scan_state["results"] == []

    # locks not shared
    for lock_name in (
        "cfg_lock", "auth_fail_lock", "escalation_lock", "discover_lock",
        "scan_lock", "snmp_lock", "snmp_poll_lock", "maintenance_lock",
    ):
        assert getattr(a, lock_name) is not getattr(b, lock_name)

    # queues not shared
    assert a.email_queue is not b.email_queue
    assert a.webhook_queue is not b.webhook_queue
    a.email_queue.put("x")
    assert b.email_queue.empty()
    assert isinstance(a.email_queue, queue.Queue)
    assert isinstance(a.webhook_queue, queue.Queue)


def test_default_scan_and_snmp_poll_state_matches_current_nabd(tmp_path):
    rt = AppRuntime(tmp_path, {})
    assert rt.scan_state == {
        "running": False, "started": 0.0, "finished": 0.0, "total": 0,
        "done": 0, "alive": 0, "results": [], "error": "", "subnets": [],
    }
    assert rt.snmp_poll_state == {
        "running": False, "started": 0.0, "finished": 0.0,
        "done": 0, "total": 0, "ok": 0, "error": "",
    }
    assert rt.email_queue.maxsize == 200
    assert rt.webhook_queue.maxsize == 200


def test_init_db_uses_database_and_sample_store(monkeypatch, tmp_path):
    created = {}

    class FakeDB:
        def __init__(self, base, cfg=None):
            created["base"] = base
            created["cfg"] = cfg
            self.cfg = cfg

    class FakeSampleStore:
        def __init__(self, db):
            created["sample_db"] = db

    monkeypatch.setattr("backend.runtime.Database", FakeDB)
    monkeypatch.setattr("backend.runtime.SampleStore", FakeSampleStore)

    rt = AppRuntime(tmp_path, {"database": {"driver": "sqlite"}})
    returned = rt.init_db()

    assert isinstance(returned, FakeDB)
    assert rt.db is returned
    assert isinstance(rt.sample_store, FakeSampleStore)
    assert created["base"] == str(tmp_path)
    assert created["cfg"] == {"driver": "sqlite"}
    assert created["sample_db"] is returned


def test_init_ping_tracker(monkeypatch, tmp_path):
    class FakeFailureTracker:
        def __init__(self, threshold, database=None):
            self.threshold = threshold
            self.database = database

    monkeypatch.setattr("backend.runtime.FailureTracker", FakeFailureTracker)
    rt = AppRuntime(tmp_path, {})
    tracker = rt.init_ping_tracker(7)
    assert isinstance(tracker, FakeFailureTracker)
    assert tracker.threshold == 7
    assert rt.ping_tracker is tracker


def test_close_calls_db_close_when_available(tmp_path):
    class Closable:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    rt = AppRuntime(tmp_path, {})
    db = Closable()
    rt.db = db
    rt.close()
    assert db.closed is True


def test_close_without_db_or_close_is_noop(tmp_path):
    rt = AppRuntime(tmp_path, {})
    rt.close()  # no db
    rt.db = object()  # no close
    rt.close()


def test_bind_core_state_and_accessors(tmp_path):
    rt = AppRuntime(tmp_path, {"a": 1})
    cfg = {"b": 2}
    devs = {"x": {"name": "x"}}
    esc = {"down": {"count": 1}}
    notif = {"device_down": True}
    policies = {"down": {"retries": 1}}
    templates = {"down": ("t", "b")}
    lock = object()
    csv_lock = object()
    last_cycle = {"at": 1.0, "duration": 2.0}
    out = rt.bind_core_state(cfg=cfg, devs=devs, escalation_state=esc,
                             notif=notif, escalation_policies=policies,
                             notif_templates=templates, lock=lock,
                             csv_lock=csv_lock, last_cycle=last_cycle)
    assert out is rt
    assert rt.get_cfg() is cfg
    assert rt.get_devs() is devs
    assert rt.escalation_state is esc
    assert rt.notif is notif
    assert rt.escalation_policies is policies
    assert rt.notif_templates is templates
    assert rt.lock is lock
    assert rt.csv_lock is csv_lock
    assert rt.last_cycle is last_cycle
    # partial bind keeps existing
    rt.bind_core_state(devs={"y": {}})
    assert rt.get_cfg() is cfg
    assert rt.get_devs() == {"y": {}}
    assert rt.notif is notif

    outq = object(); status_cond = object(); incident_lock = object()
    net = {"state": "up"}; maint_sched_done = {"a": 1}; mfa_pending = {"t": 1}
    token_roles = {"tok": "admin"}; last_ros_wifi = {"at": 2.0}
    rt.bind_core_state(outq=outq, status_cond=status_cond, incident_lock=incident_lock,
                       net=net, maint_sched_done=maint_sched_done, mfa_pending=mfa_pending,
                       token_roles=token_roles, last_ros_wifi=last_ros_wifi)
    assert rt.outq is outq
    assert rt.status_cond is status_cond
    assert rt.incident_lock is incident_lock
    assert rt.net is net
    assert rt.maint_sched_done is maint_sched_done
    assert rt.mfa_pending is mfa_pending
    assert rt.token_roles is token_roles
    assert rt.last_ros_wifi is last_ros_wifi


def test_sync_scalars_mirrors_selected_values(tmp_path):
    rt = AppRuntime(tmp_path, {})
    out = rt.sync_scalars(interval=30, thresh=5, workers=10, probe_timeout=2.5,
                          tg_on=True, token="t", chats=["1"], snmp_on=False,
                          dash_host="0.0.0.0", dash_port=9090, basic_auth_enabled=False,
                          events_keep_days=14, hb_hour=9, metrics_on=False,
                          metrics_step=30, metrics_keep_days=3,
                          live_seconds=7, ping_samples=5, ping_interval=0.2,
                          ping_timeout=2.0, metrics_rollup_on=False,
                          metrics_rollup_keep_days=45)
    assert out is rt
    assert rt.get_interval() == 30
    assert rt.get_thresh() == 5
    assert rt.get_workers() == 10
    assert rt.get_probe_timeout() == 2.5
    assert rt.get_tg_on() is True
    assert rt.token == "t"
    assert rt.chats == ["1"]
    assert rt.get_snmp_on() is False
    assert rt.get_dash_host() == "0.0.0.0"
    assert rt.get_dash_port() == 9090
    assert rt.get_basic_auth_enabled() is False
    assert rt.get_events_keep_days() == 14
    assert rt.get_hb_hour() == 9
    assert rt.get_metrics_on() is False
    assert rt.get_metrics_step() == 30
    assert rt.get_metrics_keep_days() == 3
    assert rt.get_live_seconds() == 7
    assert rt.get_ping_samples() == 5
    assert rt.get_ping_interval() == 0.2
    assert rt.get_ping_timeout() == 2.0
    assert rt.get_metrics_rollup_on() is False
    assert rt.get_metrics_rollup_keep_days() == 45
    rt.sync_scalars(disc_on=True, auth_max_fails=9, auth_block_seconds=120,
                    dash_pw="x", viewer_pw="y", operator_pw="z",
                    mfa_secret="m", tls_cert="c", tls_key="k")
    assert rt.get_disc_on() is True
    assert rt.get_auth_max_fails() == 9
    assert rt.get_auth_block_seconds() == 120
    assert rt.get_dash_pw() == "x"
    assert rt.get_viewer_pw() == "y"
    assert rt.get_operator_pw() == "z"
    assert rt.get_mfa_secret() == "m"
    assert rt.get_tls_active() is True
    # unknown keys ignored by hasattr guard
    rt.sync_scalars(does_not_exist=123)
    assert not hasattr(rt, "does_not_exist") or rt.get_interval() == 30


if __name__ == "__main__":
    print("Run with: python -m pytest tests/test_runtime.py")
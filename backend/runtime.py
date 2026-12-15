# -*- coding: utf-8 -*-
"""حاوية حالة واعتماديات نبض — 2.8 PR-2 (AppRuntime).

مبدأ هذا الـ PR: إنشاء `AppRuntime` كحاوية واضحة للحالة والاعتماديات، مع
**عدم إضافة logic داخله**. الهدف في المراحل اللاحقة هو نقل globals إليه، لكن هذا
الـ PR لا يعيد توصيل `nabd.py` ولا يغيّر الواجهة الخارجية.

القيم الافتراضية تطابق الحالة الحالية في `nabd.py`.
"""
from __future__ import annotations

import queue
import threading
from pathlib import Path

from backend.core import auth
from backend.core.alerts import FailureTracker
from backend.storage.time_series import SampleStore
from collector.publisher import ResultPublisher
from db import Database


def _scan_state() -> dict:
    return {
        "running": False,
        "started": 0.0,
        "finished": 0.0,
        "total": 0,
        "done": 0,
        "alive": 0,
        "results": [],
        "error": "",
        "subnets": [],
    }


def _snmp_poll_state() -> dict:
    return {
        "running": False,
        "started": 0.0,
        "finished": 0.0,
        "done": 0,
        "total": 0,
        "ok": 0,
        "error": "",
    }


class AppRuntime:
    """حاوية حالة + اعتماديات. لا تحتوي logic، فقط تهيئة ومساعدات lifecycle بسيطة."""

    def __init__(self, base, cfg, paths=None):
        self.base = Path(base) if base is not None else Path(".")
        self.cfg = cfg or {}
        self.paths = paths
        self.devs = {}

        # DB / metrics
        self.db = None
        self.sample_store = None

        # Collector / notifications
        self.collector_publisher = ResultPublisher()
        self.collector_service = None
        self.ping_tracker = None

        # Core shared mutable state (batch 3)
        self.lock = threading.Lock()
        self.csv_lock = threading.RLock()
        self.last_cycle = {"at": 0.0, "duration": 0.0}
        self.notif = {}
        self.escalation_policies = {}
        self.notif_templates = {}

        # Core shared mutable state (batch 4)
        self.outq = queue.Queue()
        self.status_cond = threading.Condition()
        self.incident_lock = threading.RLock()
        self.net = {"state": "unknown", "since": 0.0, "down_at": None, "probes": 0, "probes_up": 0, "ready": False}
        self.maint_sched_done = {}
        self.mfa_pending = {}
        self.token_roles = {}
        self.last_ros_wifi = {"at": 0.0}

        # Rebound scalar config state (batch 5/6 mirror; globals remain for compat)
        self.interval = 10
        self.thresh = 3
        self.workers = 100
        self.probe_timeout = 3.0
        self.tg_on = False
        self.token = ""
        self.chats = []
        self.snmp_on = True
        self.dash_host = "127.0.0.1"
        self.dash_port = 8080
        self.basic_auth_enabled = True
        self.events_keep_days = 30
        self.hb_hour = 8
        self.metrics_on = True
        self.metrics_step = 60
        self.metrics_keep_days = 7
        self.live_seconds = 5
        self.ping_samples = 3
        self.ping_interval = 0.5
        self.ping_timeout = 1.0
        self.metrics_rollup_on = True
        self.metrics_rollup_keep_days = 90
        # Sensitive/private config mirror (batch 15; in-memory only)
        self.disc_on = False
        self.auth_max_fails = 6
        self.auth_block_seconds = 300
        self.dash_pw = ""
        self.viewer_pw = ""
        self.operator_pw = ""
        self.mfa_secret = ""
        self.tls_cert = ""
        self.tls_key = ""

        # Sessions / auth
        self.sessions = auth.Sessions()
        self.auth_fails = {}

        # SNMP state
        self.snmp_state = {}
        self.snmp_history = {}
        self.snmp_prev = {}
        self.snmp_alerts = {}
        self.snmp_poll_state = _snmp_poll_state()

        # Scan state
        self.scan_state = _scan_state()

        # Escalation
        self.escalation_state = {}

        # Notification queues
        self.email_queue = queue.Queue(maxsize=200)
        self.webhook_queue = queue.Queue(maxsize=200)
        self.sms_queue = queue.Queue(maxsize=200)

        # Locks / synchronization
        self.cfg_lock = threading.RLock()
        self.auth_fail_lock = threading.Lock()
        self.escalation_lock = threading.Lock()
        self.discover_lock = threading.Lock()
        self.scan_lock = threading.Lock()
        self.snmp_lock = threading.RLock()
        self.snmp_poll_lock = threading.Lock()
        self.maintenance_lock = threading.RLock()

    def init_db(self):
        """يهيّئ DB + SampleStore. لا يُستدعى تلقائياً عند الاستيراد."""
        self.db = Database(str(self.base), self.cfg.get("database") or {})
        self.sample_store = SampleStore(self.db)
        return self.db

    def init_ping_tracker(self, threshold):
        """يهيّئ FailureTracker مع قاعدة البيانات لحفظ الحالة بين التشغيلات."""
        self.ping_tracker = FailureTracker(threshold, self.db)
        return self.ping_tracker

    def get_cfg(self):
        return self.cfg

    def get_devs(self):
        return self.devs

    def sync_scalars(self, **kwargs):
        """Mirror rebound scalar globals into runtime (batch 5)."""
        for k, v in kwargs.items():
            if hasattr(self, k):
                setattr(self, k, v)
        return self

    def get_interval(self):
        return self.interval

    def get_thresh(self):
        return self.thresh

    def get_workers(self):
        return self.workers

    def get_probe_timeout(self):
        return self.probe_timeout

    def get_tg_on(self):
        return self.tg_on

    def get_snmp_on(self):
        return self.snmp_on

    def get_dash_host(self):
        return self.dash_host

    def get_dash_port(self):
        return self.dash_port

    def get_basic_auth_enabled(self):
        return self.basic_auth_enabled

    def get_events_keep_days(self):
        return self.events_keep_days

    def get_hb_hour(self):
        return self.hb_hour

    def get_metrics_on(self):
        return self.metrics_on

    def get_metrics_step(self):
        return self.metrics_step

    def get_metrics_keep_days(self):
        return self.metrics_keep_days

    def get_live_seconds(self):
        return self.live_seconds

    def get_ping_samples(self):
        return self.ping_samples

    def get_ping_interval(self):
        return self.ping_interval

    def get_ping_timeout(self):
        return self.ping_timeout

    def get_metrics_rollup_on(self):
        return self.metrics_rollup_on

    def get_metrics_rollup_keep_days(self):
        return self.metrics_rollup_keep_days

    def get_disc_on(self):
        return self.disc_on

    def get_auth_max_fails(self):
        return self.auth_max_fails

    def get_auth_block_seconds(self):
        return self.auth_block_seconds

    def get_dash_pw(self):
        return self.dash_pw

    def get_viewer_pw(self):
        return self.viewer_pw

    def get_operator_pw(self):
        return self.operator_pw

    def get_mfa_secret(self):
        return self.mfa_secret

    def get_tls_active(self):
        return bool(self.tls_cert and self.tls_key)

    def bind_core_state(self, *, cfg=None, devs=None, escalation_state=None,
                        notif=None, escalation_policies=None, notif_templates=None,
                        lock=None, csv_lock=None, last_cycle=None,
                        outq=None, status_cond=None, incident_lock=None, net=None,
                        maint_sched_done=None, mfa_pending=None, token_roles=None,
                        last_ros_wifi=None):
        """Bind core mutable state objects (batch 2/3/4 coupling reduction)."""
        if cfg is not None:
            self.cfg = cfg
        if devs is not None:
            self.devs = devs
        if escalation_state is not None:
            self.escalation_state = escalation_state
        if notif is not None:
            self.notif = notif
        if escalation_policies is not None:
            self.escalation_policies = escalation_policies
        if notif_templates is not None:
            self.notif_templates = notif_templates
        if lock is not None:
            self.lock = lock
        if csv_lock is not None:
            self.csv_lock = csv_lock
        if last_cycle is not None:
            self.last_cycle = last_cycle
        if outq is not None:
            self.outq = outq
        if status_cond is not None:
            self.status_cond = status_cond
        if incident_lock is not None:
            self.incident_lock = incident_lock
        if net is not None:
            self.net = net
        if maint_sched_done is not None:
            self.maint_sched_done = maint_sched_done
        if mfa_pending is not None:
            self.mfa_pending = mfa_pending
        if token_roles is not None:
            self.token_roles = token_roles
        if last_ros_wifi is not None:
            self.last_ros_wifi = last_ros_wifi
        return self

    def close(self):
        """يغلق DB إن دعم close()."""
        if self.db and hasattr(self.db, "close"):
            self.db.close()

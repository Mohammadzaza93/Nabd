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

    def bind_core_state(self, *, cfg=None, devs=None, escalation_state=None,
                        notif=None, escalation_policies=None, notif_templates=None,
                        lock=None, csv_lock=None, last_cycle=None):
        """Bind core mutable state objects (batch 2/3 coupling reduction)."""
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
        return self

    def close(self):
        """يغلق DB إن دعم close()."""
        if self.db and hasattr(self.db, "close"):
            self.db.close()

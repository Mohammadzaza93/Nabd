#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""نبض — طبقة قاعدة بيانات موحّدة.

تدعم محركين مجانيين بالكامل:
  * sqlite   — وضع الملف الواحد (افتراضي، بلا تثبيت)
  * postgres — خادم PostgreSQL (GPL/مفتوح المصدر) عبر psycopg 3

كل استعلامات المشروع تُكتب بـ `?` وتُترجم تلقائياً إلى `%s` في PostgreSQL،
وتُترجم تعابير SQLite الخاصة (INSERT OR REPLACE / rowid / CAST … AS INTEGER).

النسخ الاحتياطي محلي بالكامل ومجاني:
  * SQLite  — عبر sqlite3.Connection.backup() (نسخة متسقة أثناء الكتابة)
  * Postgres— عبر pg_dump الرسمي
  * ضغط gzip + SHA-256 + تدوير يومي/أسبوعي/شهري، واستعادة مع نسخة أمان.
"""
import glob
import base64
import gzip
import hashlib
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from datetime import datetime

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    import psycopg
except ImportError:  # يُترك الاستيراد هنا حتى يعمل وضع SQLite بدون psycopg
    psycopg = None

IS_WIN = os.name == "nt"
STAMP_RE = re.compile(r"nabd-(\d{8})-(\d{6})-([a-z]+)\.(db|sql)\.gz$")
_BACKUP_ENCRYPTION_MAGIC = b"NABDENC1"
_BACKUP_NONCE_SIZE = 12
_BACKUP_TAG_SIZE = 16
_BACKUP_KEY_SIZE = 32


def _to_int(value, default, minimum=0):
    try:
        return max(minimum, int(value))
    except (TypeError, ValueError):
        return default

TABLE_COLUMNS = {
    "events": ["ts", "name", "ip", "etype"],
    "incidents": ["uid", "name", "ip", "kind", "item", "started", "ended", "cause", "details", "resolution", "resolved_at", "resolved_by"],
    "wifi_clients": ["ap", "mac", "ip", "name", "first_seen", "since",
                     "last_seen", "missed", "details"],
    "known_macs": ["mac", "label", "known", "first_seen"],
    "samples": ["ts", "name", "rtt", "cpu", "mem", "in_bps",
                "out_bps", "ports_up", "ports_total"],
    "sample_hourly": ["ts", "name", "rtt", "cpu", "mem", "in_bps",
                      "out_bps", "ports_up", "ports_total", "samples",
                      "up_samples"],
    "sensor_samples": ["ts", "name", "sensor", "value", "state"],
    "alert_acks": ["key", "name", "at"],
    "alert_state": ["name", "state", "failures", "changed_at", "updated_at",
                    "successes", "down_at"],
    "maintenance": ["name", "until"],
    "maintenance_log": ["name", "started", "ended", "schedule_id"],
    "audit_log": ["ts", "role", "ip", "action", "target", "details"],
    "api_tokens": ["token_hash", "name", "role", "created_at", "last_used", "expires"],
    "maintenance_schedule": ["scope", "weekday", "start_min", "duration_min", "enabled",
                             "starts_at", "ends_at", "reason", "created_at", "created_by"],
    "service_quality": ["ts", "target", "kind", "ok", "latency_ms", "loss_pct", "jitter_ms", "status_code", "detail"],
    "diagnosis_feedback": ["uid", "name", "verdict", "at"],
    "notification_outbox": ["id", "event_id", "channel", "destination", "kind",
                            "text", "status", "attempts", "next_attempt_at",
                            "lease_until", "created_at", "updated_at", "sent_at",
                            "last_status", "last_error"],
    "agent_host_metrics": ["ts", "agent", "hostname", "ip", "cpu_pct", "mem_pct",
                           "mem_used_mb", "mem_total_mb", "disk_pct", "disk_used_gb",
                           "disk_total_gb", "uptime_sec", "load1", "details"],
}


def _pg_bin(name):
    """يجد أداة PostgreSQL (pg_dump/psql) دون الحاجة إلى PATH أو صلاحيات admin."""
    found = shutil.which(name)
    if found:
        return found
    exe = name + (".exe" if IS_WIN else "")
    patterns = [
        os.environ.get("NABD_PG_BIN", ""),
        "C:/Program Files/PostgreSQL/*/bin/" + exe,
        "C:/Program Files (x86)/PostgreSQL/*/bin/" + exe,
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "pgsql", "bin", exe),
        os.path.join(os.path.expanduser("~"), "AppData", "Local", "nabd-pg", "bin", exe),
        "/usr/lib/postgresql/*/bin/" + name,
        "/usr/local/bin/" + name,
    ]
    for pat in patterns:
        if not pat:
            continue
        if os.path.isfile(pat):
            return pat
        for hit in sorted(glob.glob(pat), reverse=True):
            if os.path.isfile(hit):
                return hit
    return ""


class Database:
    """واجهة موحّدة: query / executemany / init_schema / backups."""

    def __init__(self, base, cfg=None):
        self.base = base
        cfg = cfg or {}
        driver = str(cfg.get("driver") or "sqlite").lower()
        self.driver = "postgres" if driver in ("postgres", "postgresql", "pg") else "sqlite"
        self.sqlite_path = str(cfg.get("sqlite_path") or "nabd.db")
        if not os.path.isabs(self.sqlite_path):
            self.sqlite_path = os.path.join(base, self.sqlite_path)
        pg = cfg.get("postgres") or {}
        self.pg = {
            "host": str(os.environ.get("NABD_PG_HOST") or pg.get("host") or "127.0.0.1"),
            "port": int(os.environ.get("NABD_PG_PORT") or pg.get("port") or 5432),
            "dbname": str(os.environ.get("NABD_PG_DATABASE") or pg.get("dbname") or "nabd"),
            "user": str(os.environ.get("NABD_PG_USER") or pg.get("user") or "nabd"),
            "password": str(os.environ.get("NABD_PG_PASSWORD") or pg.get("password") or ""),
            "sslmode": str(pg.get("sslmode") or "prefer"),
            "bin_dir": str(pg.get("bin_dir") or ""),
        }
        bk = cfg.get("backup") or {}
        self.backup_dir = str(bk.get("dir") or os.path.join(base, "backups"))
        if not os.path.isabs(self.backup_dir):
            self.backup_dir = os.path.join(base, self.backup_dir)
        self.backup_cfg = {
            "dir": os.path.basename(self.backup_dir.rstrip("/\\")) or "backups",
            "enabled": bool(bk.get("enabled", True)),
            "interval_hours": max(1, int(bk.get("interval_hours") or 6)),
            "keep_daily": max(1, int(bk.get("keep_daily") or 7)),
            "keep_weekly": max(0, int(bk.get("keep_weekly") or 4)),
            "keep_monthly": max(0, int(bk.get("keep_monthly") or 3)),
            "external_keep": max(0, int(bk.get("external_keep") or 30)),
            "encryption": "aes-256-gcm",
        }
        # مجلد خارجي (مجلد شبكة/SMB/مزامنة سحابية) لنسخ الاحتياطي المزدوج
        self.external_dir = str(bk.get("external") or "")
        self._last_backup = 0.0
        self._schema_ready = False
        self._schema_error = ""

        # مراقب PostgreSQL: يعيد تشغيل الخادم تلقائياً إذا توقف أثناء العمل
        wd = pg.get("watchdog")
        if isinstance(wd, dict):
            wd_enabled = bool(wd.get("enabled", True))
            wd_interval = wd.get("interval_seconds")
            wd_data = wd.get("data_dir")
            wd_log = wd.get("log_file")
        else:
            wd_enabled = wd is None or bool(wd)
            wd_interval, wd_data, wd_log = None, None, None
        self.watchdog = {
            "enabled": wd_enabled,
            "interval": _to_int(wd_interval or pg.get("watchdog_seconds"), 15, 5),
            "data_dir": str(wd_data or pg.get("data_dir") or
                            os.environ.get("NABD_PG_DATA") or ""),
            "log_file": str(wd_log or pg.get("log_file") or ""),
        }
        self._wd_lock = threading.Lock()
        self._wd_next = 0.0
        self._wd_fails = 0
        self._wd_restarts = 0
        self._wd_last = ""
        self._wd_last_at = 0.0
        self.on_event = None

        # تجمع اتصالات صغير: يقلّل إنشاء backends في PostgreSQL ويخفّف
        # أخطاء حجز الذاكرة المشتركة على Windows عند كثرة الاستعلامات.
        self.pool_size = _to_int(pg.get("pool_size"), 8, 1)
        self._pool = []
        self._pool_lock = threading.Lock()
        # بوابة استعادة: أثناء الاستعادة تنتظر العمليات الجديدة بدل الكتابة
        # على ملف/مخطط يُستبدل تحتها، وتُستنزف العمليات الجارية أولاً.
        self._gate = threading.Condition()
        self._active_ops = 0
        self._restore_owner = None
        self._restore_lock = threading.Lock()
        self.pool_stats = {"created": 0, "reused": 0, "closed": 0, "retries": 0}

    # ------------------------------------------------------------- الاتصال
    def _connect(self):
        if self.driver == "sqlite":
            c = sqlite3.connect(self.sqlite_path, timeout=15)
            c.execute("PRAGMA busy_timeout=8000")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            return c
        if psycopg is None:
            raise RuntimeError("psycopg غير مثبّت — ثبّت: pip install 'psycopg[binary]'")
        if self._pool:
            with self._pool_lock:
                if self._pool:
                    self.pool_stats["reused"] += 1
                    return self._pool.pop()
        p = self.pg
        kw = dict(host=p["host"], port=p["port"], dbname=p["dbname"],
                  user=p["user"], password=p["password"],
                  sslmode=p["sslmode"], autocommit=True, connect_timeout=5)
        c = psycopg.connect(**kw)
        self.pool_stats["created"] += 1
        return c

    def _release(self, c):
        if c is None:
            return
        if self.driver == "postgres":
            keep = False
            try:
                keep = not getattr(c, "closed", 1)
            except Exception:
                keep = False
            if keep:
                with self._pool_lock:
                    if len(self._pool) < self.pool_size:
                        self._pool.append(c)
                        return
            try:
                c.close()
            except Exception:
                pass
            self.pool_stats["closed"] += 1
            return
        c.close()

    def _discard(self, c):
        try:
            if c is not None:
                c.close()
        except Exception:
            pass
        if self.driver == "postgres":
            self.pool_stats["closed"] += 1

    def _gate_enter(self):
        ident = threading.get_ident()
        with self._gate:
            while self._restore_owner is not None and self._restore_owner != ident:
                self._gate.wait(timeout=30)
            self._active_ops += 1

    def _gate_exit(self):
        with self._gate:
            self._active_ops -= 1
            self._gate.notify_all()

    def _run(self, fn):
        """ينفّذ عملية على اتصال من التجمع، مع إعادة محاولة واحدة عند فشل PostgreSQL."""
        self._gate_enter()
        try:
            return self._run_gated(fn)
        finally:
            self._gate_exit()

    def _run_gated(self, fn):
        attempts = 2 if self.driver == "postgres" else 1
        for attempt in range(attempts):
            c = None
            try:
                c = self._connect()
                return fn(c)
            except Exception:
                self._discard(c)   # لا نُعيد اتصالاً فاسداً إلى التجمع
                c = None
                if attempt + 1 >= attempts:
                    raise
                self.pool_stats["retries"] += 1
            finally:
                if c is not None:
                    self._release(c)
        return None

    def set_pool_size(self, n):
        """ضبط حجم التجمع أثناء التشغيل مع إغلاق الاتصالات الزائدة."""
        self.pool_size = _to_int(n, self.pool_size, 1)
        with self._pool_lock:
            extra = self._pool[self.pool_size:]
            self._pool = self._pool[:self.pool_size]
        for c in extra:
            try:
                c.close()
            except Exception:
                pass
        self.pool_stats["closed"] += len(extra)

    def pool_status(self):
        with self._pool_lock:
            idle = len(self._pool)
        return {"driver": self.driver, "idle": idle, "max": self.pool_size,
                **dict(self.pool_stats)}

    def _translate(self, sql, args):
        """يُرجع (SQL, args) بالصيغة المناسبة للمحرك الحالي."""
        if self.driver == "sqlite":
            return sql, tuple(args or ())
        s = sql.strip()
        # أوامر خاصة بـ SQLite لا معنى لها في PostgreSQL
        if s.upper().startswith("PRAGMA "):
            return "", tuple()
        s = s.replace("SELECT rowid,", "SELECT id,")
        s = s.replace("WHERE rowid=?", "WHERE id=?")
        # CAST العبارة تُقرّب في PostgreSQL بينما SQLite يقتطع — نستخدم FLOOR
        s = re.sub(r"CAST\s*\(\s*ts\s*/\s*\?\s+AS\s+INTEGER\s*\)\s*\*\s*\?",
                   "FLOOR(ts / ?) * ?", s, flags=re.I)
        s = s.replace("CAST((? - s.ts)/86400 AS INTEGER) d", "FLOOR((? - s.ts)/86400) d")
        # جدول الصيانة يستخدم id بدل rowid (معرّف صريح في كلا المحركين)
        s = s.replace("SELECT rowid, started, ended", "SELECT id, started, ended")
        s = s.replace("UPDATE maintenance_log SET ended=? WHERE rowid=?",
                      "UPDATE maintenance_log SET ended=? WHERE id=?")
        s = s.replace("?", "%s")
        return s, tuple(args or ())

    def query(self, sql, args=()):
        sql, args = self._translate(sql, args)
        if not sql:
            return []

        def _do(c):
            cur = c.execute(sql, args)
            if cur.description is None:  # CREATE / INSERT / UPDATE / DELETE
                if self.driver == "sqlite":
                    c.commit()
                return []
            return [tuple(r) for r in cur.fetchall()]

        return self._run(_do)

    def execute(self, sql, args=()):
        """ينفّذ INSERT/UPDATE/DELETE ويعيد عدد الصفوف المتأثرة.

        لا تستخدم هذه الدالة للاستعلامات التي تعيد صفوفاً؛ استخدم query().
        """
        sql, args = self._translate(sql, args)
        if not sql:
            return 0

        def _do(c):
            cur = c.execute(sql, args)
            affected = cur.rowcount
            if self.driver == "sqlite":
                c.commit()
            return max(0, int(affected or 0))

        return self._run(_do)

    def upsert(self, table, values, conflict, update=None):
        """يدرج صفاً أو يحدّثه عند التعارض (SQLite/PG بنفس الاستدعاء)."""
        if not values:
            return 0
        cols = list(values.keys())
        conflict_cols = [conflict] if isinstance(conflict, str) else list(conflict)
        update_cols = list(update) if update is not None else [c for c in cols if c not in conflict_cols]
        col_list = ",".join(cols)
        marks = ",".join(["?"] * len(cols))
        if not update_cols:
            sql = (f"INSERT INTO {table}({col_list}) VALUES ({marks}) "
                   f"ON CONFLICT({','.join(conflict_cols)}) DO NOTHING")
        else:
            set_clause = ",".join(f"{c}=excluded.{c}" for c in update_cols)
            sql = (f"INSERT INTO {table}({col_list}) VALUES ({marks}) "
                   f"ON CONFLICT({','.join(conflict_cols)}) DO UPDATE SET {set_clause}")
        return self.execute(sql, tuple(values[c] for c in cols))

    def executemany(self, sql, rows):
        rows = [tuple(r) for r in (rows or [])]
        if not rows:
            return 0
        sql, _ = self._translate(sql, ())
        if not sql:
            return 0

        def _do(c):
            cur = c.cursor()
            try:
                cur.executemany(sql, rows)
            finally:
                cur.close()
            if self.driver == "sqlite":
                c.commit()
            return len(rows)

        return self._run(_do)

    # ------------------------------------------------------------- المخطط
    def init_schema(self):
        if self.driver == "sqlite":
            stmts = [
                "CREATE TABLE IF NOT EXISTS events(ts REAL, name TEXT, ip TEXT, etype TEXT)",
                "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)",
                "CREATE INDEX IF NOT EXISTS idx_events_etype_ts ON events(etype, ts DESC)",
                "CREATE INDEX IF NOT EXISTS idx_events_name_ts ON events(name, ts DESC)",
                """CREATE TABLE IF NOT EXISTS incidents(
                    uid TEXT PRIMARY KEY, name TEXT, ip TEXT, kind TEXT, item TEXT,
                    started REAL, ended REAL, cause TEXT, details TEXT,
                    resolution TEXT, resolved_at REAL, resolved_by TEXT)""",
                "CREATE INDEX IF NOT EXISTS idx_incidents_started ON incidents(started)",
                """CREATE TABLE IF NOT EXISTS known_macs(
                    mac TEXT PRIMARY KEY, label TEXT, known INTEGER, first_seen REAL)""",
                """CREATE TABLE IF NOT EXISTS wifi_clients(
                    ap TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT, name TEXT,
                    first_seen REAL, since REAL, last_seen REAL, missed INTEGER, details TEXT,
                    PRIMARY KEY (ap, mac))""",
                """CREATE TABLE IF NOT EXISTS samples(
                    ts REAL NOT NULL, name TEXT NOT NULL, rtt REAL, cpu REAL, mem REAL,
                    in_bps REAL, out_bps REAL, ports_up INTEGER, ports_total INTEGER)""",
                "CREATE INDEX IF NOT EXISTS idx_samples_name_ts ON samples(name, ts)",
                "CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts)",
                """CREATE TABLE IF NOT EXISTS sample_hourly(
                    ts REAL NOT NULL, name TEXT NOT NULL, rtt REAL, cpu REAL, mem REAL,
                    in_bps REAL, out_bps REAL, ports_up INTEGER, ports_total INTEGER,
                    samples INTEGER, up_samples INTEGER)""",
                "CREATE INDEX IF NOT EXISTS idx_sample_hourly_name_ts ON sample_hourly(name, ts)",
                "CREATE INDEX IF NOT EXISTS idx_sample_hourly_ts ON sample_hourly(ts)",
                """CREATE TABLE IF NOT EXISTS sensor_samples(
                    ts REAL NOT NULL, name TEXT NOT NULL, sensor TEXT NOT NULL,
                    value REAL, state TEXT)""",
                "CREATE INDEX IF NOT EXISTS idx_sensor_name_ts ON sensor_samples(name, sensor, ts)",
                "CREATE INDEX IF NOT EXISTS idx_sensor_samples_ts ON sensor_samples(ts)",
                """CREATE TABLE IF NOT EXISTS sensor_samples_hourly(
                    ts REAL NOT NULL, name TEXT NOT NULL, sensor TEXT NOT NULL,
                    value REAL, state TEXT, samples INTEGER)""",
                "CREATE INDEX IF NOT EXISTS idx_sensor_hourly_name_ts ON sensor_samples_hourly(name, sensor, ts)",
                "CREATE INDEX IF NOT EXISTS idx_sensor_hourly_ts ON sensor_samples_hourly(ts)",
                """CREATE TABLE IF NOT EXISTS service_quality(
                    ts REAL NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
                    ok INTEGER, latency_ms REAL, loss_pct REAL, jitter_ms REAL,
                    status_code INTEGER, detail TEXT)""",
                "CREATE INDEX IF NOT EXISTS idx_service_quality_ts ON service_quality(ts)",
                """CREATE TABLE IF NOT EXISTS alert_acks(
                    key TEXT PRIMARY KEY, name TEXT, status TEXT, note TEXT,
                    at REAL, updated_at REAL)""",
                """CREATE TABLE IF NOT EXISTS alert_state(
                    name TEXT PRIMARY KEY, state TEXT NOT NULL,
                    failures INTEGER NOT NULL DEFAULT 0,
                    changed_at REAL NOT NULL, updated_at REAL NOT NULL,
                    successes INTEGER NOT NULL DEFAULT 0, down_at REAL)""",
                "CREATE TABLE IF NOT EXISTS maintenance(name TEXT PRIMARY KEY, until REAL)",
                """CREATE TABLE IF NOT EXISTS maintenance_log(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT,
                    started REAL, ended REAL, schedule_id INTEGER)""",
                "CREATE INDEX IF NOT EXISTS idx_maint_log ON maintenance_log(name, started)",
                """CREATE TABLE IF NOT EXISTS audit_log(
                    ts REAL, role TEXT, ip TEXT, action TEXT, target TEXT, details TEXT)""",
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)",
                """CREATE TABLE IF NOT EXISTS api_tokens(
                    token_hash TEXT PRIMARY KEY, name TEXT, role TEXT,
                    created_at REAL, last_used REAL, expires REAL)""",
                """CREATE TABLE IF NOT EXISTS maintenance_schedule(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT, weekday INTEGER,
                    start_min INTEGER, duration_min INTEGER, enabled INTEGER,
                    starts_at REAL, ends_at REAL, reason TEXT, created_at REAL,
                    created_by TEXT)""",
                """CREATE TABLE IF NOT EXISTS diagnosis_feedback(
                    uid TEXT PRIMARY KEY, name TEXT, verdict TEXT, at REAL)""",
                """CREATE TABLE IF NOT EXISTS device_notes(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL, name TEXT, ip TEXT, kind TEXT, note TEXT, author TEXT)""",
                """CREATE TABLE IF NOT EXISTS agent_host_metrics(
                    ts REAL NOT NULL, agent TEXT NOT NULL, hostname TEXT, ip TEXT,
                    cpu_pct REAL, mem_pct REAL, mem_used_mb REAL, mem_total_mb REAL,
                    disk_pct REAL, disk_used_gb REAL, disk_total_gb REAL,
                    uptime_sec REAL, load1 REAL, details TEXT)""",
                "CREATE INDEX IF NOT EXISTS idx_agent_host_metrics_ts ON agent_host_metrics(agent, ts DESC)",
                "CREATE INDEX IF NOT EXISTS idx_agent_host_metrics_host_ts ON agent_host_metrics(hostname, ts DESC)",
                """CREATE TABLE IF NOT EXISTS notification_outbox(
                    id TEXT PRIMARY KEY, event_id TEXT NOT NULL, channel TEXT NOT NULL,
                    destination TEXT NOT NULL DEFAULT '', kind TEXT, text TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL, lease_until REAL,
                    created_at REAL NOT NULL, updated_at REAL NOT NULL, sent_at REAL,
                    last_status INTEGER, last_error TEXT,
                    UNIQUE(event_id, channel, destination))""",
                "CREATE INDEX IF NOT EXISTS idx_outbox_due ON notification_outbox(channel, status, next_attempt_at, created_at)",
                "CREATE TABLE IF NOT EXISTS nabd_meta(key TEXT PRIMARY KEY, value TEXT)",
            ]
            for sql in stmts:
                self.query(sql)
            # ترقية قاعدة بيانات قديمة بلا عمود id
            cols = {r[1] for r in self.query("PRAGMA table_info(maintenance_log)")}
            if "id" not in cols:
                self.query("ALTER TABLE maintenance_log ADD COLUMN id INTEGER")
                self.query("UPDATE maintenance_log SET id=rowid WHERE id IS NULL")
            if "schedule_id" not in cols:
                self.query("ALTER TABLE maintenance_log ADD COLUMN schedule_id INTEGER")
            # ترقية جدول الصيانة لدعم النوافذ المحددة بنطاق ووقت مطلق
            scols = {r[1] for r in self.query("PRAGMA table_info(maintenance_schedule)")}
            for col, typ in (("starts_at", "REAL"), ("ends_at", "REAL"),
                             ("reason", "TEXT"), ("created_at", "REAL"),
                             ("created_by", "TEXT")):
                if scols and col not in scols:
                    self.query(f"ALTER TABLE maintenance_schedule ADD COLUMN {col} {typ}")
            # ترقية incidents لدعم الملاحظات/الحلول
            icols = {r[1] for r in self.query("PRAGMA table_info(incidents)")}
            for col, typ in (("resolution", "TEXT"), ("resolved_at", "REAL"), ("resolved_by", "TEXT")):
                if icols and col not in icols:
                    self.query(f"ALTER TABLE incidents ADD COLUMN {col} {typ}")
            # ترقية alert_acks لدعم حالة ACK/ملاحظة/وقت
            acols = {r[1] for r in self.query("PRAGMA table_info(alert_acks)")}
            for col, ddl in (("status", "ALTER TABLE alert_acks ADD COLUMN status TEXT"),
                             ("note", "ALTER TABLE alert_acks ADD COLUMN note TEXT"),
                             ("updated_at", "ALTER TABLE alert_acks ADD COLUMN updated_at REAL")):
                if acols and col not in acols:
                    self.query(ddl)
            if acols and "status" not in acols:
                self.query("UPDATE alert_acks SET status='acknowledged', updated_at=at WHERE status IS NULL")
            # up_samples: عدد العيّنات الناجحة داخل الصف الساعي (لوزن SLA).
            # الصفوف القديمة تبقى NULL = غير معروفة، ولا تُخترع لها دقة.
            hcols = {r[1] for r in self.query("PRAGMA table_info(sample_hourly)")}
            if hcols and "up_samples" not in hcols:
                self.query("ALTER TABLE sample_hourly ADD COLUMN up_samples INTEGER")
            # successes/down_at: عودة بنجاحين ووقت أول فشل (منع التذبذب).
            ascols = {r[1] for r in self.query("PRAGMA table_info(alert_state)")}
            for col, typ in (("successes", "INTEGER NOT NULL DEFAULT 0"),
                             ("down_at", "REAL")):
                if ascols and col not in ascols:
                    self.query(f"ALTER TABLE alert_state ADD COLUMN {col} {typ}")
            return
        stmts = [
            """CREATE TABLE IF NOT EXISTS events(
                ts DOUBLE PRECISION, name TEXT, ip TEXT, etype TEXT)""",
            "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)",
            "CREATE INDEX IF NOT EXISTS idx_events_etype_ts ON events(etype, ts DESC)",
            "CREATE INDEX IF NOT EXISTS idx_events_name_ts ON events(name, ts DESC)",
            """CREATE TABLE IF NOT EXISTS incidents(
                uid TEXT PRIMARY KEY, name TEXT, ip TEXT, kind TEXT, item TEXT,
                started DOUBLE PRECISION, ended DOUBLE PRECISION, cause TEXT, details TEXT,
                resolution TEXT, resolved_at DOUBLE PRECISION, resolved_by TEXT)""",
            "CREATE INDEX IF NOT EXISTS idx_incidents_started ON incidents(started)",
            """CREATE TABLE IF NOT EXISTS known_macs(
                    mac TEXT PRIMARY KEY, label TEXT, known INTEGER, first_seen DOUBLE PRECISION)""",
            """CREATE TABLE IF NOT EXISTS wifi_clients(
                    ap TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT, name TEXT,
                    first_seen DOUBLE PRECISION, since DOUBLE PRECISION, last_seen DOUBLE PRECISION, missed INTEGER, details TEXT,
                    PRIMARY KEY (ap, mac))""",
            """CREATE TABLE IF NOT EXISTS samples(
                ts DOUBLE PRECISION NOT NULL, name TEXT NOT NULL, rtt DOUBLE PRECISION,
                cpu DOUBLE PRECISION, mem DOUBLE PRECISION, in_bps DOUBLE PRECISION,
                out_bps DOUBLE PRECISION, ports_up INTEGER, ports_total INTEGER)""",
            "CREATE INDEX IF NOT EXISTS idx_samples_name_ts ON samples(name, ts)",
            "CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts)",
            """CREATE TABLE IF NOT EXISTS sample_hourly(
                ts DOUBLE PRECISION NOT NULL, name TEXT NOT NULL, rtt DOUBLE PRECISION,
                cpu DOUBLE PRECISION, mem DOUBLE PRECISION, in_bps DOUBLE PRECISION,
                out_bps DOUBLE PRECISION, ports_up INTEGER, ports_total INTEGER,
                samples INTEGER, up_samples INTEGER)""",
            "CREATE INDEX IF NOT EXISTS idx_sample_hourly_name_ts ON sample_hourly(name, ts)",
            "CREATE INDEX IF NOT EXISTS idx_sample_hourly_ts ON sample_hourly(ts)",
            """CREATE TABLE IF NOT EXISTS sensor_samples(
                ts DOUBLE PRECISION NOT NULL, name TEXT NOT NULL, sensor TEXT NOT NULL,
                value DOUBLE PRECISION, state TEXT)""",
            "CREATE INDEX IF NOT EXISTS idx_sensor_name_ts ON sensor_samples(name, sensor, ts)",
            "CREATE INDEX IF NOT EXISTS idx_sensor_samples_ts ON sensor_samples(ts)",
            """CREATE TABLE IF NOT EXISTS sensor_samples_hourly(
                ts DOUBLE PRECISION NOT NULL, name TEXT NOT NULL, sensor TEXT NOT NULL,
                value DOUBLE PRECISION, state TEXT, samples INTEGER)""",
            "CREATE INDEX IF NOT EXISTS idx_sensor_hourly_name_ts ON sensor_samples_hourly(name, sensor, ts)",
            "CREATE INDEX IF NOT EXISTS idx_sensor_hourly_ts ON sensor_samples_hourly(ts)",
            """CREATE TABLE IF NOT EXISTS service_quality(
                ts DOUBLE PRECISION NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
                ok INTEGER, latency_ms DOUBLE PRECISION, loss_pct DOUBLE PRECISION,
                jitter_ms DOUBLE PRECISION, status_code INTEGER, detail TEXT)""",
            "CREATE INDEX IF NOT EXISTS idx_service_quality_ts ON service_quality(ts)",
            """CREATE TABLE IF NOT EXISTS alert_acks(
                key TEXT PRIMARY KEY, name TEXT, status TEXT, note TEXT,
                at DOUBLE PRECISION, updated_at DOUBLE PRECISION)""",
            """CREATE TABLE IF NOT EXISTS alert_state(
                name TEXT PRIMARY KEY, state TEXT NOT NULL,
                failures INTEGER NOT NULL DEFAULT 0,
                changed_at DOUBLE PRECISION NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL,
                successes INTEGER NOT NULL DEFAULT 0,
                down_at DOUBLE PRECISION)""",
            "CREATE TABLE IF NOT EXISTS maintenance(name TEXT PRIMARY KEY, until DOUBLE PRECISION)",
            """CREATE TABLE IF NOT EXISTS maintenance_log(
                id BIGSERIAL PRIMARY KEY, name TEXT, started DOUBLE PRECISION,
                ended DOUBLE PRECISION, schedule_id INTEGER)""",
            "CREATE INDEX IF NOT EXISTS idx_maint_log ON maintenance_log(name, started)",
            """CREATE TABLE IF NOT EXISTS audit_log(
                ts DOUBLE PRECISION, role TEXT, ip TEXT, action TEXT, target TEXT, details TEXT)""",
            "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)",
            """CREATE TABLE IF NOT EXISTS api_tokens(
                token_hash TEXT PRIMARY KEY, name TEXT, role TEXT,
                created_at DOUBLE PRECISION, last_used DOUBLE PRECISION,
                expires DOUBLE PRECISION)""",
            """CREATE TABLE IF NOT EXISTS maintenance_schedule(
                id BIGSERIAL PRIMARY KEY, scope TEXT, weekday INTEGER,
                start_min INTEGER, duration_min INTEGER, enabled INTEGER,
                starts_at DOUBLE PRECISION, ends_at DOUBLE PRECISION, reason TEXT,
                created_at DOUBLE PRECISION, created_by TEXT)""",
            """CREATE TABLE IF NOT EXISTS diagnosis_feedback(
                uid TEXT PRIMARY KEY, name TEXT, verdict TEXT, at DOUBLE PRECISION)""",
            """CREATE TABLE IF NOT EXISTS device_notes(
                id BIGSERIAL PRIMARY KEY,
                ts DOUBLE PRECISION, name TEXT, ip TEXT, kind TEXT, note TEXT, author TEXT)""",
            """CREATE TABLE IF NOT EXISTS agent_host_metrics(
                ts DOUBLE PRECISION NOT NULL, agent TEXT NOT NULL, hostname TEXT, ip TEXT,
                cpu_pct DOUBLE PRECISION, mem_pct DOUBLE PRECISION, mem_used_mb DOUBLE PRECISION, mem_total_mb DOUBLE PRECISION,
                disk_pct DOUBLE PRECISION, disk_used_gb DOUBLE PRECISION, disk_total_gb DOUBLE PRECISION,
                uptime_sec DOUBLE PRECISION, load1 DOUBLE PRECISION, details TEXT)""",
            "CREATE INDEX IF NOT EXISTS idx_agent_host_metrics_ts ON agent_host_metrics(agent, ts DESC)",
            "CREATE INDEX IF NOT EXISTS idx_agent_host_metrics_host_ts ON agent_host_metrics(hostname, ts DESC)",
            """CREATE TABLE IF NOT EXISTS notification_outbox(
                id TEXT PRIMARY KEY, event_id TEXT NOT NULL, channel TEXT NOT NULL,
                destination TEXT NOT NULL DEFAULT '', kind TEXT, text TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at DOUBLE PRECISION NOT NULL, lease_until DOUBLE PRECISION,
                created_at DOUBLE PRECISION NOT NULL, updated_at DOUBLE PRECISION NOT NULL,
                sent_at DOUBLE PRECISION,
                last_status INTEGER, last_error TEXT,
                UNIQUE(event_id, channel, destination))""",
            "CREATE INDEX IF NOT EXISTS idx_outbox_due ON notification_outbox(channel, status, next_attempt_at, created_at)",
            "CREATE TABLE IF NOT EXISTS nabd_meta(key TEXT PRIMARY KEY, value TEXT)",
        ]
        for sql in stmts:
            self.query(sql)
        # ترقية incidents لدعم الملاحظات/الحلول (PostgreSQL)
        for stmt in (
            "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolution TEXT",
            "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolved_at DOUBLE PRECISION",
            "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolved_by TEXT",
        ):
            try:
                self.query(stmt)
            except Exception:
                pass
        # ترقية alert_acks لدعم حالة ACK/ملاحظة/وقت (PostgreSQL)
        for col, typ in (("status", "TEXT"), ("note", "TEXT"), ("updated_at", "DOUBLE PRECISION")):
            try:
                self.query(f"ALTER TABLE alert_acks ADD COLUMN {col} {typ}")
            except Exception:
                pass
        # ترقية جداول الصيانة للنوافذ المحددة (PostgreSQL)
        for stmt in (
            "ALTER TABLE maintenance_log ADD COLUMN IF NOT EXISTS schedule_id INTEGER",
            "ALTER TABLE maintenance_schedule ADD COLUMN IF NOT EXISTS starts_at DOUBLE PRECISION",
            "ALTER TABLE maintenance_schedule ADD COLUMN IF NOT EXISTS ends_at DOUBLE PRECISION",
            "ALTER TABLE maintenance_schedule ADD COLUMN IF NOT EXISTS reason TEXT",
            "ALTER TABLE maintenance_schedule ADD COLUMN IF NOT EXISTS created_at DOUBLE PRECISION",
            "ALTER TABLE maintenance_schedule ADD COLUMN IF NOT EXISTS created_by TEXT",
        ):
            try:
                self.query(stmt)
            except Exception:
                pass
        try:
            self.query("UPDATE alert_acks SET status='acknowledged', updated_at=at WHERE status IS NULL AND at IS NOT NULL")
        except Exception:
            pass
        try:
            self.query("ALTER TABLE sample_hourly ADD COLUMN IF NOT EXISTS up_samples INTEGER")
        except Exception:
            pass
        for stmt in (
            "ALTER TABLE alert_state ADD COLUMN IF NOT EXISTS successes INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE alert_state ADD COLUMN IF NOT EXISTS down_at DOUBLE PRECISION",
        ):
            try:
                self.query(stmt)
            except Exception:
                pass

    def ensure_schema(self):
        """ينشئ الجداول مرة واحدة عند جاهزية المحرك، ويعيد المحاولة بعد تعافيه.

        عند بدء التشغيل مع PostgreSQL متوقفاً قد تفشل init_schema؛ وجود هذه
        الدالة يسمح لمراقب قاعدة البيانات بإكمال الترقية فور عودة الاتصال،
        بدل أن تظل الجداول الجديدة (مثل sensor_samples) ناقصة.
        """
        if self._schema_ready:
            return True
        try:
            self.init_schema()
        except Exception as e:
            self._schema_error = str(e)[:300]
            return False
        self._schema_ready = True
        self._schema_error = ""
        return True

    # ------------------------------------------------------------- مراقب PostgreSQL
    def _notify(self, text):
        cb = getattr(self, "on_event", None)
        if callable(cb):
            try:
                cb(text)
            except Exception:
                pass

    @staticmethod
    def _no_window():
        flag = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return {"creationflags": flag} if IS_WIN and flag else {}

    def _backoff(self):
        """فترة انتظار متصاعدة حتى لا نُغرق الخادم بمحاولات إعادة تشغيل."""
        return min(300, self.watchdog["interval"] * (2 ** min(self._wd_fails, 5)))

    def _pg_ping(self, timeout=2):
        if psycopg is None:
            return False
        try:
            p = self.pg
            c = psycopg.connect(host=p["host"], port=p["port"], dbname=p["dbname"],
                                user=p["user"], password=p["password"],
                                sslmode=p["sslmode"], autocommit=True,
                                connect_timeout=timeout)
            try:
                c.execute("SELECT 1")
            finally:
                c.close()
            return True
        except Exception:
            return False

    def _pg_ctl_paths(self):
        """يُرجع (pg_ctl, مجلد البيانات, ملف السجل) أو None عند تعذّر الكشف."""
        bindir = self.pg.get("bin_dir") or ""
        ctl = ""
        if bindir:
            cand = os.path.join(bindir, "pg_ctl.exe" if IS_WIN else "pg_ctl")
            if os.path.isfile(cand):
                ctl = cand
        if not ctl:
            ctl = _pg_bin("pg_ctl")
        if not ctl:
            return None

        candidates = []
        if self.watchdog["data_dir"]:
            candidates.append(self.watchdog["data_dir"])
        if bindir:
            candidates += [
                os.path.join(os.path.dirname(os.path.dirname(bindir)), "data"),
                os.path.join(os.path.dirname(bindir), "data"),
            ]
        candidates.append(os.path.join(os.path.expanduser("~"), "AppData",
                                       "Local", "nabd-pg", "data"))
        if IS_WIN:
            candidates += glob.glob("C:/Program Files/PostgreSQL/*/data")
        else:
            candidates += glob.glob("/var/lib/postgresql/*/main")
            candidates += glob.glob("/usr/local/pgsql/data")
        data = ""
        for cand in candidates:
            if cand and os.path.isfile(os.path.join(cand, "PG_VERSION")):
                data = cand
                break
        if not data:
            return None
        log = self.watchdog["log_file"] or os.path.join(os.path.dirname(data), "pg.log")
        return ctl, data, log

    def ensure_postgres(self, force=False):
        """يفحص PostgreSQL ويعيد تشغيله عند التوقف. آمن مع SQLite/CI."""
        if self.driver != "postgres" or not self.watchdog["enabled"] or psycopg is None:
            return False
        with self._wd_lock:
            now = time.time()
            if not force and now < self._wd_next:
                return False
            if self._pg_ping():
                self._wd_fails = 0
                self._wd_last = "متصل"
                self._wd_last_at = now
                return True

            paths = self._pg_ctl_paths()
            if not paths:
                self._wd_fails += 1
                self._wd_next = now + self._backoff()
                self._wd_last = "تعذّر العثور على pg_ctl أو مجلد بيانات PostgreSQL"
                self._wd_last_at = now
                self._notify("⚠ مراقب قاعدة البيانات: " + self._wd_last)
                return False
            ctl, data, log = paths
            p = self.pg
            opts = '-p %d -h "%s"' % (p["port"], p["host"])
            running = False
            try:
                st = subprocess.run([ctl, "status", "-D", data], capture_output=True,
                                    text=True, timeout=10, **self._no_window())
                running = st.returncode == 0
            except Exception:
                running = False
            if running:
                cmd = [ctl, "restart", "-m", "fast", "-D", data, "-o", opts,
                       "-l", log, "-w"]
            else:
                cmd = [ctl, "start", "-D", data, "-o", opts, "-l", log, "-w"]
            proc_ok = False
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=35,
                                   **self._no_window())
                proc_ok = r.returncode == 0
                lines = [x for x in ((r.stderr or "") + "\n" + (r.stdout or "")).splitlines()
                         if x.strip()]
                detail = lines[-1].strip()[:200] if lines else "لا تفاصيل"
            except Exception as e:
                detail = str(e)[:200]
            # pg_ctl -w يضمن الجاهزية عند نجاحه؛ ننتظر أيضاً تأكيد الاتصال
            ping_ok = False
            for _ in range(30):
                if self._pg_ping():
                    ping_ok = True
                    break
                time.sleep(1)
            ok = proc_ok or ping_ok
            now = time.time()
            if ok:
                self._wd_fails = 0
                self._wd_next = now + self.watchdog["interval"]
                self._wd_restarts += 1
                self._wd_last = "أُعيد تشغيل PostgreSQL تلقائياً"
                self._wd_last_at = now
                self._notify("🔄 " + self._wd_last + " — " + detail)
            else:
                self._wd_fails += 1
                self._wd_next = now + self._backoff()
                self._wd_last = "فشل إعادة تشغيل PostgreSQL: " + detail
                self._wd_last_at = now
                self._notify("⚠ مراقب قاعدة البيانات: " + self._wd_last)
            return ok

    def watchdog_status(self):
        return {
            "enabled": self.driver == "postgres" and self.watchdog["enabled"],
            "interval": self.watchdog["interval"],
            "restarts": self._wd_restarts,
            "last": self._wd_last,
            "at": self._wd_last_at,
        }

    # ------------------------------------------------------------- الحالة
    def status(self):
        out = {"driver": self.driver, "connected": False, "version": "",
               "size_bytes": 0, "tables": {}, "error": ""}
        try:
            if self.driver == "sqlite":
                out["version"] = "SQLite " + self.query("SELECT sqlite_version()")[0][0]
                out["size_bytes"] = (os.path.getsize(self.sqlite_path)
                                     if os.path.exists(self.sqlite_path) else 0)
                out["path"] = self.sqlite_path
            else:
                if not self._pg_ping(2):
                    raise RuntimeError("connection timeout expired")
                out["version"] = str(self.query("SELECT version()")[0][0]).split(",")[0]
                out["size_bytes"] = int(self.query(
                    "SELECT pg_database_size(current_database())")[0][0] or 0)
                out["path"] = f'{self.pg["host"]}:{self.pg["port"]}/{self.pg["dbname"]}'
            for t in TABLE_COLUMNS:
                out["tables"][t] = int(self.query(
                    "SELECT COUNT(*) FROM " + t)[0][0] or 0)
            out["connected"] = True
        except Exception as e:
            out["error"] = str(e)
        out["backup_dir"] = self.backup_dir
        out["backup_count"] = len(self.list_backups())
        out["backup_settings"] = dict(self.backup_cfg)
        out["watchdog"] = self.watchdog_status()
        out["pool"] = self.pool_status()
        return out

    def health_report(self):
        """تقرير صحة شامل يستخدمه كل من التقرير في اللوحة وسطر الأوامر."""
        st = self.status()
        rec = []
        t0 = time.time()
        try:
            self.query("SELECT 1")
            latency = round((time.time() - t0) * 1000, 1)
        except Exception as e:
            latency = None
            rec.append("تعذّل الوصول إلى قاعدة البيانات: " + str(e)[:160])

        pg_info = {}
        if st["connected"] and self.driver == "postgres":
            for key in ("max_connections", "shared_buffers"):
                try:
                    pg_info[key] = str(self.query("SHOW " + key)[0][0])
                except Exception:
                    pass

        bks = self.list_backups()
        latest = bks[0]["ts"] if bks else 0
        age_h = round((time.time() - latest) / 3600, 1) if latest else None
        interval = _to_int(self.backup_cfg.get("interval_hours"), 6, 1)
        binfo = {"enabled": bool(self.backup_cfg.get("enabled")), "count": len(bks),
                 "latest": latest, "age_hours": age_h, "interval_hours": interval,
                 "dir": self.backup_dir}
        if not binfo["enabled"]:
            rec.append("النسخ الاحتياطي التلقائي متوقف — فعّله من واجهة قاعدة البيانات.")
        elif not bks:
            rec.append("لا توجد نسخة احتياطية بعد — أنشئ نسخة الآن.")
        elif age_h is not None and age_h > max(interval * 2, 12):
            rec.append(f"أحدث نسخة احتياطية عمرها {age_h} ساعة — أنشئ نسخة الآن.")

        if self.driver == "postgres":
            if not st["connected"]:
                rec.insert(0, "PostgreSQL غير متصل — استخدم زر «فحص/إصلاح الآن».")
            else:
                mc = _to_int(pg_info.get("max_connections"), 0, 0)
                if mc and mc > 100:
                    rec.append(f"max_connections={mc} مرتفع على Windows — "
                               "يُنصح بخفضه إلى 50 لتقليل أخطاء الذاكرة المشتركة.")
                pool = st.get("pool") or {}
                if _to_int(pool.get("retries"), 0, 0) > 5:
                    rec.append("لوحظت إعادة محاولة اتصالات متعددة — راقب سجل PostgreSQL.")
                wd = st.get("watchdog") or {}
                if not wd.get("enabled"):
                    rec.append("المراقبة التلقائية متوقفة — فعّلها لإعادة تشغيل PostgreSQL عند التوقف.")

        critical = not st["connected"]
        state = "critical" if critical else ("warning" if rec else "good")
        return {"ok": st["connected"], "state": state, "checked_at": time.time(),
                "driver": self.driver, "connected": st["connected"],
                "latency_ms": latency, "version": st.get("version", ""),
                "size_bytes": st.get("size_bytes", 0), "path": st.get("path", ""),
                "tables": st.get("tables", {}), "error": st.get("error", ""),
                "pool": st.get("pool", {}), "watchdog": st.get("watchdog", {}),
                "backups": binfo, "postgres": pg_info, "recommendations": rec}

    # ------------------------------------------------------------- النسخ الاحتياطي
    @staticmethod
    def _decode_backup_key(value):
        """يفك مفتاح AES من Base64 URL-safe أو يقبل 32 بايت خاماً."""
        raw = value.strip() if isinstance(value, bytes) else str(value or "").strip().encode("ascii")
        if len(raw) == _BACKUP_KEY_SIZE:
            return raw
        try:
            decoded = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
        except Exception as e:
            raise RuntimeError("مفتاح تشفير النسخ الاحتياطية ليس Base64 صالحاً") from e
        if len(decoded) != _BACKUP_KEY_SIZE:
            raise RuntimeError("مفتاح تشفير النسخ الاحتياطية يجب أن يكون 32 بايت")
        return decoded

    def _backup_key(self):
        """يقرأ مفتاح التشفير من البيئة أو ملف أسرار خارج config.yaml."""
        value = os.environ.get("NABD_BACKUP_ENCRYPTION_KEY", "")
        key_file = os.environ.get("NABD_BACKUP_KEY_FILE", "").strip()
        if value:
            return self._decode_backup_key(value)
        if not key_file:
            raise RuntimeError(
                "مفتاح تشفير النسخ غير مضبوط؛ عيّن NABD_BACKUP_ENCRYPTION_KEY "
                "أو NABD_BACKUP_KEY_FILE"
            )
        try:
            st = os.stat(key_file)
            if os.name != "nt" and st.st_mode & 0o077:
                raise RuntimeError("ملف مفتاح النسخ يجب ألا يكون قابلاً للقراءة أو الكتابة من المجموعة/الآخرين")
            with open(key_file, "rb") as f:
                return self._decode_backup_key(f.read())
        except RuntimeError:
            raise
        except OSError as e:
            raise RuntimeError(f"تعذر قراءة ملف مفتاح النسخ: {e}") from e

    @staticmethod
    def _is_encrypted(path):
        try:
            with open(path, "rb") as f:
                return f.read(len(_BACKUP_ENCRYPTION_MAGIC)) == _BACKUP_ENCRYPTION_MAGIC
        except OSError:
            return False

    def _encrypt_file(self, src, dst):
        """يشفر الملف بتدفق AES-256-GCM دون تخزين النص الصريح في النسخة النهائية."""
        key = self._backup_key()
        nonce = os.urandom(_BACKUP_NONCE_SIZE)
        encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        tmp = dst + ".tmp"
        try:
            with open(src, "rb") as f_in, open(tmp, "wb") as f_out:
                f_out.write(_BACKUP_ENCRYPTION_MAGIC + nonce)
                for chunk in iter(lambda: f_in.read(1024 * 1024), b""):
                    f_out.write(encryptor.update(chunk))
                f_out.write(encryptor.finalize())
                f_out.write(encryptor.tag)
            os.replace(tmp, dst)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass

    def _decrypt_file(self, src, dst):
        """يفك تشفير AES-GCM إلى ملف مؤقت، ولا يترك ناتجاً عند فشل المصادقة."""
        key = self._backup_key()
        size = os.path.getsize(src)
        header_size = len(_BACKUP_ENCRYPTION_MAGIC) + _BACKUP_NONCE_SIZE
        if size < header_size + _BACKUP_TAG_SIZE:
            raise RuntimeError("النسخة المشفرة قصيرة أو تالفة")
        tmp = dst + ".tmp"
        try:
            with open(src, "rb") as f_in:
                if f_in.read(len(_BACKUP_ENCRYPTION_MAGIC)) != _BACKUP_ENCRYPTION_MAGIC:
                    raise RuntimeError("صيغة النسخة المشفرة غير معروفة")
                nonce = f_in.read(_BACKUP_NONCE_SIZE)
                ciphertext_size = size - header_size - _BACKUP_TAG_SIZE
                decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
                with open(tmp, "wb") as f_out:
                    remaining = ciphertext_size
                    while remaining:
                        chunk = f_in.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise RuntimeError("النسخة المشفرة مبتورة")
                        f_out.write(decryptor.update(chunk))
                        remaining -= len(chunk)
                    tag = f_in.read(_BACKUP_TAG_SIZE)
                    f_out.write(decryptor.finalize_with_tag(tag))
            os.replace(tmp, dst)
        except Exception as e:
            if isinstance(e, RuntimeError):
                raise
            raise RuntimeError("فشل التحقق من تشفير النسخة الاحتياطية") from e
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass

    def _extract_backup(self, path, dst):
        """يفك تشفير النسخة عند الحاجة ثم يفك ضغط gzip إلى dst."""
        compressed = dst + ".compressed"
        encrypted = self._is_encrypted(path)
        try:
            source = path
            if encrypted:
                self._decrypt_file(path, compressed)
                source = compressed
            with gzip.open(source, "rb") as f_in, open(dst, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out, 1024 * 1024)
        except OSError as e:
            raise RuntimeError(f"تعذر فك ضغط النسخة: {e}") from e
        finally:
            if os.path.exists(compressed):
                try:
                    os.remove(compressed)
                except OSError:
                    pass

    def _gzip_file(self, src, dst):
        tmp = dst + ".tmp"
        with open(src, "rb") as f_in, gzip.open(tmp, "wb", compresslevel=6) as f_out:
            shutil.copyfileobj(f_in, f_out, 1024 * 1024)
        os.replace(tmp, dst)

    def _sha256(self, path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        with open(path + ".sha256", "w", encoding="ascii") as f:
            f.write("%s  %s  %d\n" % (h.hexdigest(), os.path.basename(path),
                                      os.path.getsize(path)))

    def create_backup(self, reason="manual"):
        """ينشئ نسخة متسقة مضغوطة ومشفرة مع SHA-256، ثم يدوّر القديم."""
        os.makedirs(self.backup_dir, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.backup_dir, 0o700)
        self._backup_key()  # فشل مغلق قبل إنشاء أي نسخة جديدة
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        reason = re.sub(r"[^a-z0-9_-]", "", str(reason).lower())[:16] or "manual"
        ext = "db" if self.driver == "sqlite" else "sql"
        name = f"nabd-{stamp}-{reason}.{ext}.gz"
        dst = os.path.join(self.backup_dir, name)
        tmp = os.path.join(self.backup_dir, "." + name + ".raw")
        try:
            if self.driver == "sqlite":
                if not os.path.exists(self.sqlite_path):
                    raise RuntimeError("ملف nabd.db غير موجود")
                conn = sqlite3.connect(self.sqlite_path, timeout=15)
                try:
                    out = sqlite3.connect(tmp)
                    try:
                        conn.backup(out)
                    finally:
                        out.close()
                finally:
                    conn.close()
            else:
                tool = self.pg.get("bin_dir") and os.path.join(
                    self.pg["bin_dir"], "pg_dump" + (".exe" if IS_WIN else ""))
                tool = tool if tool and os.path.isfile(tool) else _pg_bin("pg_dump")
                if not tool:
                    raise RuntimeError("لم أجد pg_dump — اضبط database.postgres.bin_dir")
                p = self.pg
                env = dict(os.environ)
                env["PGPASSWORD"] = p["password"]
                env["PGSSLMODE"] = p.get("sslmode") or "prefer"
                cmd = [tool, "-h", p["host"], "-p", str(p["port"]), "-U", p["user"],
                       "-d", p["dbname"], "--no-owner", "--no-privileges", "-Fp"]
                with open(tmp, "wb") as f:
                    r = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE,
                                       env=env, timeout=180)
                if r.returncode:
                    raise RuntimeError(r.stderr.decode("utf-8", "replace").strip()[:300])
            compressed = dst + ".compressed"
            try:
                self._gzip_file(tmp, compressed)
                self._encrypt_file(compressed, dst)
            finally:
                if os.path.exists(compressed):
                    os.remove(compressed)
            if os.name != "nt":
                os.chmod(dst, 0o600)
            self._sha256(dst)
            removed = self._rotate()
            self._last_backup = time.time()
            return {"ok": True, "name": name,
                    "bytes": os.path.getsize(dst), "removed": removed}
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass

    def maybe_backup(self):
        """نسخة تلقائية دورية — تُستدعى من حلقة المراقبة، بلا أي تكلفة خارجية."""
        if not self.backup_cfg["enabled"]:
            return None
        step = self.backup_cfg["interval_hours"] * 3600
        if time.time() - self._last_backup < step:
            return None
        try:
            return self.create_backup("auto")
        except Exception:
            return None

    def list_backups(self):
        out = []
        try:
            names = os.listdir(self.backup_dir)
        except OSError:
            return out
        for name in names:
            m = STAMP_RE.match(name)
            if not m:
                continue
            path = os.path.join(self.backup_dir, name)
            try:
                ts = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S").timestamp()
            except ValueError:
                ts = 0
            out.append({
                "name": name, "ts": ts,
                "bytes": os.path.getsize(path),
                "reason": m.group(3),
                "checksum": os.path.exists(path + ".sha256"),
                "verified": self._verify(path) if os.path.exists(path + ".sha256") else None,
                "encrypted": self._is_encrypted(path),
            })
        out.sort(key=lambda x: x["ts"], reverse=True)
        return out

    def _verify(self, path):
        try:
            expected = open(path + ".sha256", encoding="ascii").read().split()[0]
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            return h.hexdigest() == expected
        except Exception:
            return False

    def delete_backup(self, name):
        if not re.match(r"^nabd-\d{8}-\d{6}-[a-z0-9_-]+\.(db|sql)\.gz$", name or ""):
            return False
        path = os.path.join(self.backup_dir, name)
        if not os.path.isfile(path):
            return False
        os.remove(path)
        if os.path.exists(path + ".sha256"):
            os.remove(path + ".sha256")
        return True

    def _rotate(self):
        cfg = self.backup_cfg
        items = self.list_backups()
        kept, weeks, months, daily = set(), set(), set(), 0
        removed = []
        for b in items:
            dt = datetime.fromtimestamp(b["ts"])
            wk, mo = dt.strftime("%G-W%V"), dt.strftime("%Y-%m")
            if daily < cfg["keep_daily"]:
                kept.add(b["name"]); daily += 1; weeks.add(wk); months.add(mo)
            elif cfg["keep_weekly"] and wk not in weeks and len(weeks) < cfg["keep_weekly"]:
                kept.add(b["name"]); weeks.add(wk); months.add(mo)
            elif cfg["keep_monthly"] and mo not in months and len(months) < cfg["keep_monthly"]:
                kept.add(b["name"]); months.add(mo)
            else:
                if self.delete_backup(b["name"]):
                    removed.append(b["name"])
        return removed

    def sync_external(self):
        """ينسخ النسخ الجديدة إلى مجلد خارجي (مجلد شبكة/SMB) ويدوّر هناك.

        لا يمس النسخ المحلية، ويعيد تقريراً بما نُسخ وتُخطّي وحُذف.
        """
        target = (self.external_dir or "").strip()
        if not target:
            return {"enabled": False}
        try:
            os.makedirs(target, exist_ok=True)
        except OSError as e:
            return {"enabled": True, "path": target,
                    "error": f"تعذر الوصول إلى المجلد الخارجي: {e}", "copied": []}
        copied, skipped, removed, error = [], 0, [], ""
        for b in self.list_backups():
            src = os.path.join(self.backup_dir, b["name"])
            dst = os.path.join(target, b["name"])
            try:
                if os.path.isfile(dst) and os.path.getsize(dst) == os.path.getsize(src):
                    skipped += 1
                    continue
                tmp = dst + ".part"
                shutil.copy2(src, tmp)
                os.replace(tmp, dst)
                if os.path.exists(src + ".sha256"):
                    shutil.copy2(src + ".sha256", dst + ".sha256")
                copied.append(b["name"])
            except OSError as e:
                error = str(e)
                break
        keep = int(self.backup_cfg.get("external_keep") or 0)
        try:
            names = sorted(
                (n for n in os.listdir(target) if STAMP_RE.match(n)),
                key=lambda n: STAMP_RE.match(n).group(1) + STAMP_RE.match(n).group(2),
                reverse=True)
            for name in (names[keep:] if keep else []):
                try:
                    os.remove(os.path.join(target, name))
                    removed.append(name)
                except OSError:
                    continue
                chk = os.path.join(target, name + ".sha256")
                if os.path.exists(chk):
                    try:
                        os.remove(chk)
                    except OSError:
                        pass
        except OSError:
            pass
        out = {"enabled": True, "path": target, "copied": copied,
               "skipped": skipped, "removed": removed}
        if error:
            out["error"] = error
        return out

    def restore_test(self, name=None):
        """اختبار استعادة: يفك ضغط نسخة ويتحقق من سلامتها دون لمس البيانات الحية."""
        items = self.list_backups()
        if name:
            items = [b for b in items if b["name"] == name]
        if not items:
            return {"ok": False, "error": "لا توجد نسخ احتياطية"}
        b = items[0]
        path = os.path.join(self.backup_dir, b["name"])
        result = {"ok": False, "name": b["name"], "driver": self.driver,
                  "at": time.time(), "bytes": b.get("bytes")}
        if os.path.exists(path + ".sha256"):
            result["checksum"] = self._verify(path)
            if not result["checksum"]:
                result["error"] = "فشل التحقق من SHA-256 — النسخة تالفة"
                return result
        tmp = os.path.join(tempfile.gettempdir(),
                           f"nabd-restore-test-{os.getpid()}.raw")
        try:
            self._extract_backup(path, tmp)
        except Exception as e:
            result["error"] = f"تعذر فك الضغط: {e}"
            try:
                os.remove(tmp)
            except OSError:
                pass
            return result
        try:
            if self.driver == "sqlite":
                conn = sqlite3.connect(tmp)
                try:
                    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
                    tables = conn.execute(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
                    events = 0
                    try:
                        events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                    except Exception:
                        pass
                finally:
                    conn.close()
                result.update({"integrity": integrity, "tables": tables, "events": events})
                result["ok"] = integrity == "ok" and tables > 0
                if not result["ok"]:
                    result["error"] = "فحص السلامة فشل: " + str(integrity)
            else:
                with open(tmp, "rb") as f:
                    head = f.read(2 * 1024 * 1024).decode("utf-8", "replace")
                result["has_schema"] = "CREATE TABLE" in head
                result["has_data"] = ("COPY " in head or "INSERT INTO" in head)
                result["ok"] = bool(result["has_schema"])
                if not result["ok"]:
                    result["error"] = "الملف لا يبدو نسخة SQL صالحة"
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        return result

    @staticmethod
    def _validate_sqlite_file(path):
        """فحص سلامة ملف SQLite قبل اعتباره قابلاً للاستعادة."""
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        except sqlite3.Error as e:
            raise RuntimeError(f"فحص سلامة النسخة فشل: {e}") from e
        finally:
            conn.close()
        if integrity != "ok" or not tables:
            raise RuntimeError(f"فحص سلامة النسخة فشل: {integrity}")
        return tables

    def _swap_sqlite_file(self, raw):
        """يستبدل ملف SQLite تحت بوابة الاستعادة (لا كتّاب نشطين).

        يُفرَّغ WAL أولاً وتُحذف ملفاته الجانبية حتى لا يُطبَّق WAL قديم
        على الملف الجديد.
        """
        if os.path.exists(self.sqlite_path):
            conn = sqlite3.connect(self.sqlite_path, timeout=15)
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()
        os.replace(raw, self.sqlite_path)
        for suffix in ("-wal", "-shm"):
            sidecar = self.sqlite_path + suffix
            if os.path.exists(sidecar):
                os.remove(sidecar)

    def restore(self, name):
        """استعادة آمنة: تحقق أولاً، نسخة أمان، ثم تبديل تحت بوابة تمنع
        الكتابة أثناء الاستعادة، واسترجاع تلقائي لنسخة الأمان عند الفشل.

        PostgreSQL: الحذف والاستيراد في معاملة واحدة (--single-transaction)
        فيتراجع كل شيء تلقائياً إن فشل الاستيراد، ولا تبقى قاعدة فارغة.
        """
        if not re.match(r"^nabd-\d{8}-\d{6}-[a-z0-9_-]+\.(db|sql)\.gz$", name or ""):
            raise RuntimeError("اسم نسخة غير صالح")
        expected_ext = ".db.gz" if self.driver == "sqlite" else ".sql.gz"
        if not name.endswith(expected_ext):
            raise RuntimeError("امتداد النسخة لا يطابق محرك قاعدة البيانات الحالي")
        path = os.path.join(self.backup_dir, name)
        if not os.path.isfile(path):
            raise RuntimeError("النسخة غير موجودة")
        if os.path.exists(path + ".sha256") and not self._verify(path):
            raise RuntimeError("فشل التحقق من SHA-256 — النسخة تالفة")
        with self._restore_lock:
            raw_dir = (os.path.dirname(os.path.abspath(self.sqlite_path))
                       if self.driver == "sqlite" else self.backup_dir)
            raw = os.path.join(raw_dir, "." + name + ".restore")
            try:
                # 1) فكّ وتحقق قبل لمس البيانات الحية إطلاقاً.
                self._extract_backup(path, raw)
                if self.driver == "sqlite":
                    self._validate_sqlite_file(raw)
                else:
                    with open(raw, "rb") as f:
                        head = f.read(2 * 1024 * 1024).decode("utf-8", "replace")
                    if "CREATE TABLE" not in head:
                        raise RuntimeError("الملف لا يبدو نسخة SQL صالحة")
                # 2) نسخة أمان من الحالة الحالية.
                safe = self.create_backup("before-restore")
                # 3) التبديل تحت البوابة: عمليات جديدة تنتظر، والجارية تُستنزف.
                with self._gate:
                    self._restore_owner = threading.get_ident()
                    while self._active_ops > 0:
                        self._gate.wait(timeout=30)
                try:
                    if self.driver == "sqlite":
                        self._swap_sqlite_file(raw)
                        self._validate_sqlite_file(self.sqlite_path)
                    else:
                        self._restore_postgres(raw)
                except Exception:
                    # استرجاع تلقائي لنسخة الأمان (SQLite؛ أما PostgreSQL
                    # فمعاملته تتراجع بنفسها دون لمس المخطط القديم).
                    if self.driver == "sqlite":
                        self._rollback_sqlite(safe["name"])
                    raise
                finally:
                    with self._gate:
                        self._restore_owner = None
                        self._gate.notify_all()
                self._schema_ready = False
                self.init_schema()
                self._schema_ready = True
                return {"ok": True, "restored": name, "safety_backup": safe["name"]}
            finally:
                if os.path.exists(raw):
                    try:
                        os.remove(raw)
                    except OSError:
                        pass

    def _rollback_sqlite(self, safety_name):
        raw = os.path.join(self.backup_dir, "." + safety_name + ".rollback")
        try:
            self._extract_backup(os.path.join(self.backup_dir, safety_name), raw)
            self._validate_sqlite_file(raw)
            self._swap_sqlite_file(raw)
        except Exception:
            pass  # نسخة الأمان باقية على القرص للاسترجاع اليدوي
        finally:
            if os.path.exists(raw):
                try:
                    os.remove(raw)
                except OSError:
                    pass

    def _restore_postgres(self, raw):
        tool = self.pg.get("bin_dir") and os.path.join(
            self.pg["bin_dir"], "psql" + (".exe" if IS_WIN else ""))
        tool = tool if tool and os.path.isfile(tool) else _pg_bin("psql")
        if not tool:
            raise RuntimeError("لم أجد psql — اضبط database.postgres.bin_dir")
        p = self.pg
        env = dict(os.environ)
        env["PGPASSWORD"] = p["password"]
        env["PGSSLMODE"] = p.get("sslmode") or "prefer"
        # إغلاق اتصالات التجمع الخاملة حتى لا تحجز أقفالاً على المخطط.
        with self._pool_lock:
            idle, self._pool = self._pool, []
        for conn in idle:
            try:
                conn.close()
            except Exception:
                pass
        # معاملة واحدة: DROP + CREATE + الاستيراد ذرياً؛ أي فشل يتراجع
        # بالمخطط القديم كاملاً بدل تركه فارغاً.
        cmd = [tool, "-h", p["host"], "-p", str(p["port"]),
               "-U", p["user"], "-d", p["dbname"],
               "-v", "ON_ERROR_STOP=1", "-q", "--single-transaction",
               "-c", "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
               "-f", raw]
        r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=300)
        if r.returncode:
            raise RuntimeError(
                "فشل استيراد PostgreSQL وتُراجع عن التغيير كاملاً: "
                + r.stderr.decode("utf-8", "replace")[:300])

    # ------------------------------------------------------------- الترحيل
    def migrate_from_sqlite(self):
        """ينقل بيانات nabd.db القديمة إلى PostgreSQL مرة واحدة."""
        if self.driver != "postgres":
            return {"ok": False, "error": "المحرك الحالي ليس PostgreSQL"}
        if self.query("SELECT value FROM nabd_meta WHERE key='migrated_sqlite'"):
            return {"ok": False, "error": "تم الترحيل مسبقاً"}
        src_path = self.sqlite_path
        if not os.path.exists(src_path):
            return {"ok": False, "error": "لا يوجد nabd.db للترحيل منه"}
        src = Database(self.base, {"driver": "sqlite", "sqlite_path": src_path})
        counts = {}
        try:
            for table, cols in TABLE_COLUMNS.items():
                try:
                    rows = src.query("SELECT " + ",".join(cols) + " FROM " + table)
                except Exception:
                    continue  # جدول جديد في نسخة حديثة وغير موجود في قاعدة قديمة
                if not rows:
                    continue
                marks = ",".join(["%s"] * len(cols))
                conflict = (" ON CONFLICT (id) DO NOTHING" if table == "notification_outbox" else
                            " ON CONFLICT (key) DO NOTHING" if table == "alert_acks" else
                            " ON CONFLICT (name) DO NOTHING"
                            if table in ("maintenance", "alert_state") else "")
                self.executemany(
                    "INSERT INTO %s(%s) VALUES (%s)%s" % (table, ",".join(cols), marks, conflict),
                    rows)
                counts[table] = len(rows)
            self.query("INSERT INTO nabd_meta(key,value) VALUES ('migrated_sqlite',%s) "
                       "ON CONFLICT (key) DO NOTHING", (datetime.now().isoformat(),))
            return {"ok": True, "counts": counts}
        except Exception as e:
            return {"ok": False, "error": str(e)[:300], "counts": counts}

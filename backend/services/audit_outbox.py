# -*- coding: utf-8 -*-
"""Durable audit outbox for Auto-Remediation (SEC-104).

A sensitive action must never report success unless its audit trail is safely
recorded.  Writing the audit row and the event row can both fail (DB busy,
schema migration, disk full ...).  This module provides a small, durable
outbox:

1. ``enqueue(rec)`` writes the record to a dedicated table *before* we tell the
   caller the audit is safe.  If this write fails the operation is failed
   closed (``FAILED_AUDIT``) — the caller must not treat it as success.
2. ``flush(sink)`` retries queued records against the real audit sink and only
   removes a row once the sink accepted it.

The table is intentionally tiny and JSON-encoded so it is portable across
SQLite and PostgreSQL.
"""
from __future__ import annotations

import json
import time
import uuid

__all__ = ["AuditOutbox", "AuditOutboxError"]

_TABLE = "audit_outbox"


class AuditOutboxError(RuntimeError):
    """Raised when a record cannot be durably queued."""


class AuditOutbox:
    """A minimal, durable, retryable audit queue."""

    def __init__(self, run, *, table=_TABLE, clock=time.time, max_attempts=8):
        if not callable(run):
            raise TypeError("run must be callable")
        self._run = run
        self.table = str(table or _TABLE)
        self._clock = clock
        self.max_attempts = max(1, int(max_attempts or 8))
        self._schema_ready = False

    def ensure_schema(self):
        if self._schema_ready:
            return True
        self._run(
            "CREATE TABLE IF NOT EXISTS %s("
            "id TEXT PRIMARY KEY, payload TEXT, attempts INTEGER, "
            "created REAL, next_try REAL, last_error TEXT)" % self.table
        )
        self._schema_ready = True
        return True

    def enqueue(self, record):
        """Durably queue ``record``. Raises :class:`AuditOutboxError` on failure.

        If ``record['id']`` is provided it is treated as a stable dedup key:
        an existing row with the same id is left in place (no duplicate enqueue).
        """
        if not isinstance(record, dict):
            record = {"record": str(record)}
        stable = bool(record.get("id"))
        rid = str(record.get("id") or uuid.uuid4().hex)
        try:
            self.ensure_schema()
            if stable:
                existing = self._run("SELECT id FROM %s WHERE id=?" % self.table, (rid,))
                if existing:
                    return rid
            payload = json.dumps(record, ensure_ascii=False, default=str)
            now = self._clock()
            self._run(
                "INSERT INTO %s(id, payload, attempts, created, next_try, last_error) "
                "VALUES(?,?,?,?,?,?)" % self.table,
                (rid, payload, 0, now, now, ""),
            )
            return rid
        except Exception as e:  # noqa: BLE001 - convert to fail-closed signal
            # A concurrent insert with the same stable id is a duplicate, not a failure.
            if stable:
                try:
                    existing = self._run("SELECT id FROM %s WHERE id=?" % self.table, (rid,))
                    if existing:
                        return rid
                except Exception:
                    pass
            raise AuditOutboxError(f"could not queue audit record: {e}") from e

    def depth(self):
        try:
            self.ensure_schema()
            rows = self._run("SELECT COUNT(*) FROM %s" % self.table)
            return int(rows[0][0]) if rows and rows[0] else 0
        except Exception:
            return -1

    def pending(self, limit=50):
        """Return due rows as ``[(id, payload_dict, attempts), ...]``."""
        try:
            self.ensure_schema()
            now = self._clock()
            rows = self._run(
                "SELECT id, payload, attempts FROM %s "
                "WHERE next_try <= ? ORDER BY next_try LIMIT ?" % self.table,
                (now, max(1, int(limit or 50))),
            )
            out = []
            for rid, payload, attempts in rows:
                try:
                    data = json.loads(payload) if payload else {}
                except Exception:
                    data = {"raw": str(payload)}
                out.append((str(rid), data, int(attempts or 0)))
            return out
        except Exception:
            return []

    def _remove(self, rid):
        try:
            self._run("DELETE FROM %s WHERE id=?" % self.table, (str(rid),))
        except Exception:
            pass

    def mark_failed(self, rid, error, *, attempts=0):
        """Record a failed delivery attempt with exponential backoff."""
        attempts = max(1, int(attempts or 0) + 1)
        delay = min(3600, 2 ** min(attempts, 10))
        try:
            self._run(
                "UPDATE %s SET attempts=?, next_try=?, last_error=? WHERE id=?" % self.table,
                (attempts, self._clock() + delay, str(error)[:500], str(rid)),
            )
            if attempts >= self.max_attempts:
                # Keep the row for operator inspection but stop hammering it.
                self._run(
                    "UPDATE %s SET next_try=? WHERE id=?" % self.table,
                    (self._clock() + 86400, str(rid)),
                )
        except Exception:
            pass

    def flush(self, sink, *, limit=50):
        """Deliver due records through ``sink(record) -> truthy``.

        Returns ``{'flushed': n, 'failed': n, 'remaining': depth}``.
        A record is removed only when ``sink`` returns truthy.
        """
        flushed = failed = 0
        for rid, data, attempts in self.pending(limit=limit):
            try:
                ok = bool(sink(data))
            except Exception as e:  # noqa: BLE001
                ok = False
                self.mark_failed(rid, e, attempts=attempts)
                failed += 1
                continue
            if ok:
                self._remove(rid)
                flushed += 1
            else:
                self.mark_failed(rid, "sink rejected record", attempts=attempts)
                failed += 1
        return {"flushed": flushed, "failed": failed, "remaining": self.depth()}

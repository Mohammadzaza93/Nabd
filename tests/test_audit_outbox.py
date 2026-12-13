import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from backend.services.audit_outbox import AuditOutbox, AuditOutboxError


class SqliteRun:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)

    def __call__(self, sql, args=()):
        cur = self.conn.execute(sql, tuple(args or ()))
        if cur.description is None:
            self.conn.commit()
            return []
        return [tuple(row) for row in cur.fetchall()]


def test_enqueue_and_flush_removes_on_success():
    now = [100.0]
    outbox = AuditOutbox(SqliteRun(), clock=lambda: now[0])
    rid = outbox.enqueue({"id": "a1", "target": "cam1", "ok": True})
    assert rid == "a1"
    assert outbox.depth() == 1
    pending = outbox.pending()
    assert pending and pending[0][0] == "a1" and pending[0][1]["target"] == "cam1"

    seen = []
    result = outbox.flush(lambda rec: seen.append(rec) or True)
    assert result["flushed"] == 1
    assert outbox.depth() == 0
    assert seen and seen[0]["id"] == "a1"


def test_flush_retries_with_backoff_when_sink_rejects():
    now = [500.0]
    outbox = AuditOutbox(SqliteRun(), clock=lambda: now[0], max_attempts=3)
    outbox.enqueue({"id": "a2", "target": "sw1"})
    result = outbox.flush(lambda rec: False)
    assert result["failed"] == 1
    assert outbox.depth() == 1
    # Not due immediately because of exponential backoff.
    assert outbox.pending() == []
    now[0] += 10
    assert outbox.pending(), "record should be due after backoff"
    # A later successful flush drains it.
    again = outbox.flush(lambda rec: True)
    assert again["flushed"] == 1 and outbox.depth() == 0


def test_enqueue_failure_raises_so_caller_fails_closed():
    def broken(sql, args=()):
        raise RuntimeError("disk full")

    outbox = AuditOutbox(broken)
    with pytest.raises(AuditOutboxError):
        outbox.enqueue({"id": "a3"})


def test_enqueue_generates_id_when_missing():
    outbox = AuditOutbox(SqliteRun())
    rid = outbox.enqueue({"target": "x"})
    assert isinstance(rid, str) and len(rid) >= 16
    assert outbox.depth() == 1

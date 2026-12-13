import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from backend.services.remediation_lock import RemediationLock


class SqliteRun:
    """Tiny stand-in for nabd.db_exec on an in-memory database."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)

    def __call__(self, sql, args=()):
        cur = self.conn.execute(sql, tuple(args or ()))
        if cur.description is None:
            self.conn.commit()
            return []
        return [tuple(row) for row in cur.fetchall()]


def make_lock(clock):
    return RemediationLock(SqliteRun(), ttl=30, clock=clock)


def test_acquire_is_exclusive_until_released():
    now = [1000.0]
    lock = make_lock(lambda: now[0])
    lease = lock.acquire("k1", owner="a")
    assert lease and lease["owner"] == "a" and lease["token"] > 0
    # Second owner is blocked while the lease is live.
    assert lock.acquire("k1", owner="b") is None
    # Wrong owner cannot release.
    assert lock.release("k1", owner="b") is False
    assert lock.held_by("k1") == "a"
    # Correct owner releases; key becomes free.
    assert lock.release("k1", owner="a") is True
    assert lock.held_by("k1") is None
    assert lock.acquire("k1", owner="b") is not None


def test_expired_lease_can_be_reclaimed():
    now = [1000.0]
    lock = make_lock(lambda: now[0])
    assert lock.acquire("k2", owner="a", ttl=10) is not None
    assert lock.acquire("k2", owner="b", ttl=10) is None
    now[0] += 11
    assert lock.held_by("k2") is None
    reclaimed = lock.acquire("k2", owner="b", ttl=10)
    assert reclaimed is not None and reclaimed["owner"] == "b"


def test_renew_only_for_owner_and_extends_lease():
    now = [2000.0]
    lock = make_lock(lambda: now[0])
    assert lock.acquire("k3", owner="a", ttl=10) is not None
    assert lock.renew("k3", owner="b") is False
    now[0] += 5
    assert lock.renew("k3", owner="a", ttl=20) is True
    now[0] += 12  # past original expiry but inside renewed window
    assert lock.held_by("k3") == "a"


def test_idempotency_claim_complete_and_clear():
    now = [3000.0]
    lock = make_lock(lambda: now[0])
    assert lock.claim_action("idem-1", owner="a") is True
    # Duplicate claim by anyone is refused.
    assert lock.claim_action("idem-1", owner="b") is False
    assert lock.action_status("idem-1") == "claimed"
    assert lock.complete_action("idem-1", owner="a", status="done") is True
    assert lock.action_status("idem-1") == "done"
    # A cleared claim (validation rejected, no side effect) allows retry.
    assert lock.claim_action("idem-2", owner="a") is True
    assert lock.clear_action("idem-2", owner="a") is True
    assert lock.claim_action("idem-2", owner="b") is True


def test_lock_fails_closed_when_db_unavailable():
    def broken(sql, args=()):
        raise RuntimeError("db down")

    lock = RemediationLock(broken, ttl=30)
    assert lock.acquire("k", owner="a") is None
    assert lock.claim_action("i", owner="a") is False
    assert lock.renew("k", owner="a") is False
    assert lock.release("k", owner="a") is False

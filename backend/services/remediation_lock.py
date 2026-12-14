# -*- coding: utf-8 -*-
"""Lease / fencing / idempotency primitives for Auto-Remediation (SEC-105).

The previous implementation used a single ``remediation_locks`` row plus an
in-process ``set``.  That prevented *most* duplicates but had no lease renewal,
no fencing token, and no durable idempotency key.  This module adds:

* **Lease**   – a lock has an expiry (``ttl``) that the owner can renew while a
  long action is still running, so a crashed worker's lock eventually frees
  itself instead of blocking forever.
* **Fencing** – every successful acquire returns a monotonically increasing
  token.  Downstream work can compare tokens to detect a stale owner.
* **Idempotency** – ``claim_action()`` records an idempotency key so the same
  logical action is executed at most once; ``complete_action()`` finalises it.

Everything is written through a tiny ``run(sql, args)`` callable so the same
code works with SQLite and PostgreSQL through :class:`db.Database`.  All
failures return ``None``/``False`` (fail-closed); callers must treat an
unavailable lock as "do not execute".
"""
from __future__ import annotations

import time
import uuid

__all__ = [
    "RemediationLock",
    "RemediationLockError",
]

_LEASE_TABLE = "remediation_leases"
_ACTION_TABLE = "remediation_action_keys"


class RemediationLockError(RuntimeError):
    """Raised by strict helpers when a lock cannot be acquired."""


class RemediationLock:
    """Lease + fencing + idempotency helper backed by the project database.

    Parameters
    ----------
    run:
        Callable ``run(sql, args) -> rows`` where rows is a list of tuples and
        writes return an empty list.  ``nabd.db_exec`` has exactly this shape.
    ttl:
        Default lease duration in seconds.
    clock:
        Injectable clock (used by tests).
    """

    def __init__(self, run, *, ttl=300, clock=time.time):
        if not callable(run):
            raise TypeError("run must be callable")
        self._run = run
        self.ttl = max(5, int(ttl or 300))
        self._clock = clock
        self._schema_ready = False

    # ------------------------------------------------------------------ schema
    def ensure_schema(self):
        """Create the lease/action tables on first use (idempotent)."""
        if self._schema_ready:
            return True
        self._run(
            "CREATE TABLE IF NOT EXISTS %s("
            "key TEXT PRIMARY KEY, owner TEXT, token INTEGER, "
            "expires REAL, created REAL)" % _LEASE_TABLE,
        )
        self._run(
            "CREATE TABLE IF NOT EXISTS %s("
            "idem_key TEXT PRIMARY KEY, owner TEXT, status TEXT, "
            "created REAL, updated REAL)" % _ACTION_TABLE,
        )
        self._schema_ready = True
        return True

    # ------------------------------------------------------------------- lease
    def _purge_expired(self, now):
        self._run("DELETE FROM %s WHERE expires < ?" % _LEASE_TABLE, (now,))

    def acquire(self, key, *, owner=None, ttl=None):
        """Try to claim ``key``.

        Returns a dict ``{'key','owner','token','expires'}`` on success or
        ``None`` when another live owner already holds the lease / on any error
        (fail-closed).  Expiredleases are removed first so a crashed worker
        cannot wedge the key forever.
        """
        key = str(key or "").strip()
        if not key:
            return None
        owner = str(owner or uuid.uuid4().hex)
        now = self._clock()
        expires = now + max(5, int(ttl or self.ttl))
        token = int(time.time_ns())
        try:
            self.ensure_schema()
            self._purge_expired(now)
            try:
                self._run(
                    "INSERT INTO %s(key, owner, token, expires, created) "
                    "VALUES(?,?,?,?,?)" % _LEASE_TABLE,
                    (key, owner, token, expires, now),
                )
            except Exception:
                # Key is live (or DB refused); do not steal it.
                return None
            rows = self._run(
                "SELECT owner, token, expires FROM %s WHERE key=?" % _LEASE_TABLE,
                (key,),
            )
            if not rows:
                return None
            held_owner, held_token, held_exp = rows[0][0], rows[0][1], rows[0][2]
            if str(held_owner) != owner:
                return None
            # A racing worker may have purged+reinserted after us; verify token.
            if int(held_token) != token:
                return None
            return {"key": key, "owner": owner, "token": token, "expires": float(held_exp)}
        except Exception:
            return None

    def renew(self, key, *, owner, ttl=None):
        """Extend a lease we still own. Returns True on success."""
        key = str(key or "").strip()
        owner = str(owner or "")
        if not key or not owner:
            return False
        now = self._clock()
        expires = now + max(5, int(ttl or self.ttl))
        try:
            self.ensure_schema()
            rows = self._run(
                "SELECT owner, expires FROM %s WHERE key=?" % _LEASE_TABLE,
                (key,),
            )
            if not rows or str(rows[0][0]) != owner or float(rows[0][1]) < now:
                return False
            self._run(
                "UPDATE %s SET expires=? WHERE key=? AND owner=?" % _LEASE_TABLE,
                (expires, key, owner),
            )
            return True
        except Exception:
            return False

    def release(self, key, *, owner, token=None):
        """Release a lease only when we still own it. Returns True if removed."""
        key = str(key or "").strip()
        owner = str(owner or "")
        if not key or not owner:
            return False
        try:
            self.ensure_schema()
            rows = self._run(
                "SELECT owner, token FROM %s WHERE key=?" % _LEASE_TABLE,
                (key,),
            )
            if not rows or str(rows[0][0]) != owner:
                return False
            if token is not None and str(rows[0][1] or "") != str(token):
                return False
            self._run(
                "DELETE FROM %s WHERE key=? AND owner=?" % _LEASE_TABLE,
                (key, owner),
            )
            return True
        except Exception:
            return False

    def held_by(self, key):
        """Return the current owner string, or ``None`` when free/expired."""
        key = str(key or "").strip()
        if not key:
            return None
        try:
            self.ensure_schema()
            now = self._clock()
            self._purge_expired(now)
            rows = self._run(
                "SELECT owner, expires FROM %s WHERE key=?" % _LEASE_TABLE,
                (key,),
            )
            if not rows:
                return None
            if float(rows[0][1]) < now:
                return None
            return str(rows[0][0])
        except Exception:
            return None

    # ------------------------------------------------------------- idempotency
    def claim_action(self, idem_key, *, owner=None):
        """Durably record an idempotency key; True only for the first claimer.

        A duplicate key (already claimed or completed) returns False so the
        caller skips the side effect.  Any DB error also returns False.
        """
        idem_key = str(idem_key or "").strip()
        if not idem_key:
            return False
        owner = str(owner or uuid.uuid4().hex)
        now = self._clock()
        try:
            self.ensure_schema()
            try:
                self._run(
                    "INSERT INTO %s(idem_key, owner, status, created, updated) "
                    "VALUES(?,?,?,?,?)" % _ACTION_TABLE,
                    (idem_key, owner, "claimed", now, now),
                )
            except Exception:
                return False
            rows = self._run(
                "SELECT owner FROM %s WHERE idem_key=?" % _ACTION_TABLE,
                (idem_key,),
            )
            return bool(rows and str(rows[0][0]) == owner)
        except Exception:
            return False

    def complete_action(self, idem_key, *, owner=None, status="done"):
        """Mark a previously claimed action with its final status."""
        idem_key = str(idem_key or "").strip()
        if not idem_key:
            return False
        owner = str(owner or "")
        now = self._clock()
        try:
            self.ensure_schema()
            if owner:
                self._run(
                    "UPDATE %s SET status=?, updated=? "
                    "WHERE idem_key=? AND owner=?" % _ACTION_TABLE,
                    (str(status)[:40], now, idem_key, owner),
                )
            else:
                self._run(
                    "UPDATE %s SET status=?, updated=? WHERE idem_key=?" % _ACTION_TABLE,
                    (str(status)[:40], now, idem_key),
                )
            return True
        except Exception:
            return False

    def clear_action(self, idem_key, *, owner=None):
        """Forget a claim that never resulted in a side effect (e.g. rejected)."""
        idem_key = str(idem_key or "").strip()
        if not idem_key:
            return False
        try:
            self.ensure_schema()
            if owner:
                self._run(
                    "DELETE FROM %s WHERE idem_key=? AND owner=?" % _ACTION_TABLE,
                    (idem_key, str(owner)),
                )
            else:
                self._run(
                    "DELETE FROM %s WHERE idem_key=?" % _ACTION_TABLE,
                    (idem_key,),
                )
            return True
        except Exception:
            return False

    def action_status(self, idem_key):
        idem_key = str(idem_key or "").strip()
        if not idem_key:
            return None
        try:
            self.ensure_schema()
            rows = self._run(
                "SELECT status FROM %s WHERE idem_key=?" % _ACTION_TABLE,
                (idem_key,),
            )
            return str(rows[0][0]) if rows else None
        except Exception:
            return None

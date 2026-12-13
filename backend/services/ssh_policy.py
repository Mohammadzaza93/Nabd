# -*- coding: utf-8 -*-
"""Unified SSH host-key policy (SEC: SSH hardening).

Several code paths open SSH sessions (config backup, remote reboot tool,
auto-remediation PoE).  Each used to re-implement the "strict vs insecure"
decision slightly differently, which is exactly how a bypass sneaks in.

This module is the single source of truth:

* ``resolve_policy`` normalises an ``ssh`` config block.
* ``validate_policy`` refuses a strict policy without a usable ``known_hosts``.
* ``configure_paramiko`` applies the correct missing-host-key policy.
* ``system_ssh_args`` returns the matching ``ssh(1)`` options for the CLI
  fallback so both execution paths agree.

Strict verification is the default.  ``allow_insecure_host_key=true`` is the
only way to disable it, and it must be set explicitly by an administrator.
"""
from __future__ import annotations

import os

__all__ = [
    "SSHPolicyError",
    "SSHPolicy",
    "resolve_policy",
    "validate_policy",
    "configure_paramiko",
    "system_ssh_args",
]


class SSHPolicyError(RuntimeError):
    """Raised when an SSH policy is unsafe / misconfigured."""


class SSHPolicy:
    __slots__ = ("strict", "allow_insecure", "known_hosts", "user", "password",
                 "port", "timeout")

    def __init__(self, *, strict=True, allow_insecure=False, known_hosts="",
                 user="", password="", port=22, timeout=15):
        self.strict = bool(strict)
        self.allow_insecure = bool(allow_insecure)
        self.known_hosts = str(known_hosts or "").strip()
        self.user = str(user or "").strip()
        self.password = str(password or "")
        self.port = max(1, int(port or 22))
        self.timeout = max(1, int(timeout or 15))

    @property
    def verify_keys(self):
        """True when hosts keys must be verified (strict and not overridden)."""
        return self.strict and not self.allow_insecure

    def as_dict(self):
        return {
            "strict_host_key": self.strict,
            "allow_insecure_host_key": self.allow_insecure,
            "known_hosts": self.known_hosts,
            "user": self.user,
            "password": self.password,
            "port": self.port,
            "timeout": self.timeout,
        }


def _as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def _as_int(value, default, minimum):
    try:
        return max(minimum, int(value))
    except (TypeError, ValueError):
        return default


def resolve_policy(section, *, default_strict=True, allow_insecure=False,
                   known_hosts="", label="ssh"):
    """Build a :class:`SSHPolicy` from an ``ssh`` config dict.

    ``section`` may be ``None``.  Missing values fall back to the explicit
    keyword arguments.  ``allow_insecure`` defaults to the config value only if
    the caller does not force it.
    """
    section = section if isinstance(section, dict) else {}
    strict = _as_bool(section.get("strict_host_key"), default_strict)
    if "allow_insecure_host_key" in section:
        insecure = _as_bool(section.get("allow_insecure_host_key"), allow_insecure)
    else:
        insecure = bool(allow_insecure)
    kh = str(section.get("known_hosts") or known_hosts or "").strip()
    return SSHPolicy(
        strict=strict,
        allow_insecure=insecure,
        known_hosts=kh,
        user=str(section.get("user") or "").strip(),
        password=str(section.get("password") or ""),
        port=_as_int(section.get("port", 22), 22, 1),
        timeout=_as_int(section.get("timeout", 15), 15, 1),
    )


def validate_policy(policy):
    """Raise :class:`SSHPolicyError` if the policy cannot be enforced safely."""
    if not isinstance(policy, SSHPolicy):
        raise SSHPolicyError("invalid SSH policy")
    if not policy.verify_keys:
        return True
    if not policy.known_hosts:
        raise SSHPolicyError(
            "strict_host_key is enabled but known_hosts is not configured")
    if not os.path.exists(policy.known_hosts):
        raise SSHPolicyError(f"known_hosts file not found: {policy.known_hosts}")
    return True


def configure_paramiko(client, policy, paramiko_mod, *, load_system=False):
    """Apply the host-key policy to a ``paramiko.SSHClient``.

    Strict policies load ``known_hosts`` and use ``RejectPolicy``; insecure
    policies (explicitly opted in) use ``AutoAddPolicy``.
    """
    if not isinstance(policy, SSHPolicy):
        raise SSHPolicyError("invalid SSH policy")
    if policy.verify_keys:
        validate_policy(policy)
        if load_system:
            try:
                client.load_system_host_keys()
            except Exception:
                pass
        client.load_host_keys(policy.known_hosts)
        client.set_missing_host_key_policy(paramiko_mod.RejectPolicy())
    else:
        client.set_missing_host_key_policy(paramiko_mod.AutoAddPolicy())
    return client


def system_ssh_args(policy, *, batch_mode=True):
    """Return ``ssh(1)`` options consistent with the policy."""
    if not isinstance(policy, SSHPolicy):
        raise SSHPolicyError("invalid SSH policy")
    args = ["-p", str(policy.port), "-o", f"ConnectTimeout={policy.timeout}"]
    if batch_mode:
        args += ["-o", "BatchMode=yes"]
    if policy.verify_keys:
        validate_policy(policy)
        args += [
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={policy.known_hosts}",
        ]
    else:
        args += ["-o", "StrictHostKeyChecking=no",
                 "-o", "UserKnownHostsFile=/dev/null"]
    return args

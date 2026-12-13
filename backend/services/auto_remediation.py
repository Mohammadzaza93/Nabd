# -*- coding: utf-8 -*-
"""Safe helpers for Auto-Remediation (PoE cycle / policy / SSH).

This module is intentionally small and strict: it validates inputs, builds
commands without untrusted interpolation beyond a validated interface name,
and enforces dry-run / policy decisions before any network action.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# RouterOS interface names commonly include letters/digits/._-/+
# We intentionally reject whitespace, quotes, brackets, semicolons, backticks,
# dollar, newlines and other shell/RouterOS expression metacharacters.
_PORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-/]{0,63}$")
_FORBIDDEN_PORT_SUBSTRINGS = ("..", ";", "|", "&", "`", "$", "(", ")", "[", "]", "{", "}", "<", ">", '"', "'", "\\", "\n", "\r", "\t")


class RemediationError(ValueError):
    pass


def validate_parent_port(port: object) -> str:
    """Validate RouterOS parent/interface port name. Fail closed."""
    if port is None:
        raise RemediationError("parent_port مطلوب")
    if not isinstance(port, str):
        raise RemediationError("parent_port غير صالح")
    if port != port.strip():
        raise RemediationError("parent_port يحتوي مسافات/محارف تحكم غير مسموحة")
    raw = port.strip()
    if not raw:
        raise RemediationError("parent_port مطلوب")
    if len(raw) > 64:
        raise RemediationError("parent_port طويل جداً")
    if any(ch in raw for ch in _FORBIDDEN_PORT_SUBSTRINGS) or any(ord(ch) < 32 for ch in raw):
        raise RemediationError("parent_port يحتوي محارف غير مسموحة")
    if not _PORT_RE.fullmatch(raw):
        raise RemediationError("parent_port غير صالح")
    # Defensive: reject attempts to inject another RouterOS statement/value.
    lowered = raw.lower()
    if "poe-out" in lowered or "set " in lowered or "find " in lowered:
        raise RemediationError("parent_port غير صالح")
    return raw


def build_poe_cycle_command(port: object, *, off_seconds: int = 5) -> str:
    safe_port = validate_parent_port(port)
    secs = max(1, min(int(off_seconds or 5), 30))
    # safe_port is strictly validated; still keep command fixed.
    return (
        f'/interface/ethernet/poe set [find where name="{safe_port}"] poe-out=off; '
        f':delay {secs}s; '
        f'/interface/ethernet/poe set [find where name="{safe_port}"] poe-out=auto-on'
    )


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str = ""
    dry_run: bool = False


def evaluate_policy(cfg: dict, rule: dict, *, action: str, now: float, last_ts: float | None,
                    count_last_hour: int) -> PolicyDecision:
    ar = (cfg.get('auto_remediation') or {}) if isinstance(cfg, dict) else {}
    if not ar.get('enabled'):
        return PolicyDecision(False, 'auto_remediation disabled')
    if not (rule.get('enabled', True)):
        return PolicyDecision(False, 'rule disabled')
    action = str(action or '').lower().strip()
    allowed_actions = ar.get('allowed_actions')
    if isinstance(allowed_actions, list) and allowed_actions:
        allowed = {str(x).lower().strip() for x in allowed_actions}
        if action not in allowed:
            return PolicyDecision(False, f'action not allowed: {action}')
    dry_run = bool(ar.get('dry_run', False) or rule.get('dry_run', False))
    max_per_hour = max(1, int(rule.get('max_per_hour', 1) or 1))
    cooldown = max(1, int(rule.get('cooldown_minutes', 60) or 60)) * 60
    if last_ts and (now - float(last_ts) < cooldown):
        return PolicyDecision(False, 'cooldown active', dry_run=dry_run)
    if count_last_hour >= max_per_hour:
        return PolicyDecision(False, 'hourly limit reached', dry_run=dry_run)
    return PolicyDecision(True, 'ok', dry_run=dry_run)


def remediation_ssh_settings(cfg: dict) -> dict:
    """Return SSH settings for remediation. Prefer auto_remediation.ssh, fallback to config_backup.ssh."""
    ar = (cfg.get('auto_remediation') or {}) if isinstance(cfg, dict) else {}
    rem_ssh = (ar.get('ssh') or {}) if isinstance(ar.get('ssh'), dict) else {}
    cb_ssh = ((cfg.get('config_backup') or {}).get('ssh') or {}) if isinstance(cfg, dict) else {}
    # fallback to config_backup ssh for credentials/hosting defaults, but keep remediation-specific security keys
    merged = dict(cb_ssh)
    merged.update({k: v for k, v in rem_ssh.items() if v is not None and v != ''})
    # secure defaults for remediation path
    if 'strict_host_key' not in rem_ssh:
        # if explicit remediation ssh block omitted, default to strict for remediation
        merged['strict_host_key'] = bool(ar.get('strict_host_key', True))
    else:
        merged['strict_host_key'] = bool(rem_ssh.get('strict_host_key'))
    merged['known_hosts'] = str(rem_ssh.get('known_hosts') or ar.get('known_hosts') or merged.get('known_hosts') or '').strip()
    merged['port'] = int(merged.get('port', 22) or 22)
    merged['timeout'] = int(merged.get('timeout', 15) or 15)
    merged['user'] = str(merged.get('user') or '').strip()
    merged['password'] = str(merged.get('password') or '')
    merged['allow_insecure_host_key'] = bool(ar.get('allow_insecure_host_key', False))
    return merged

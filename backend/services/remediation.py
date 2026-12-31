# -*- coding: utf-8 -*-
"""المعالجة التلقائية: أقفال موزعة، تدقيق، دورة PoE، وتنفيذ القواعد.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). التبعيات المتغيرة وقت التشغيل
تُحقن عبر configure() كدوال تُقرأ عند كل استدعاء.
"""
import json
import time

import requests

from backend.config import _as_int

AUTO_REMEDIATION_STATE = {"last": 0.0, "actions": {}, "history": []}

_DEPS = {}


def configure(*, get_cfg, get_devs, db_exec, log, log_event, notify,
              active_alerts, helpers=None):
    _DEPS.update(get_cfg=get_cfg, get_devs=get_devs, db_exec=db_exec,
                 log=log, log_event=log_event, notify=notify,
                 active_alerts=active_alerts, helpers=helpers or {})


def _helper(name):
    return _DEPS.get("helpers", {}).get(name) or globals()[name]


def _get_cfg():
    return _DEPS["get_cfg"]()


def _get_devs():
    return _DEPS["get_devs"]()


def _db_exec():
    return _DEPS["db_exec"]()


def _log():
    return _DEPS["log"]()


def _log_event():
    return _DEPS["log_event"]()


def _notify():
    return _DEPS["notify"]()


def _active_alerts():
    return _DEPS["active_alerts"]()


_REMEDIATION_LOCK = None
REMEDIATION_LOCK_OWNERS = {}
_AUDIT_OUTBOX = None


def _get_remediation_lock():
    global _REMEDIATION_LOCK
    if _REMEDIATION_LOCK is None:
        from backend.services.remediation_lock import RemediationLock
        ar = (_get_cfg().get('auto_remediation') or {}) if isinstance(_get_cfg(), dict) else {}
        _REMEDIATION_LOCK = RemediationLock(
            _db_exec(), ttl=_as_int(ar.get('lock_ttl_seconds', 600), 600, 30))
    return _REMEDIATION_LOCK


def _get_audit_outbox():
    global _AUDIT_OUTBOX
    if _AUDIT_OUTBOX is None:
        from backend.services.audit_outbox import AuditOutbox
        _AUDIT_OUTBOX = AuditOutbox(_db_exec())
    return _AUDIT_OUTBOX


def _audit_persist(rec):
    """Write one audit record to audit_log + events. Returns list of errors."""
    errors = []
    try:
        _db_exec()("INSERT INTO audit_log(ts,role,ip,action,target,details) VALUES(?,?,?,?,?,?)",
                (float(rec.get('ts') or time.time()), 'system', str(rec.get('ip') or '-'),
                 'auto_remediation', str(rec.get('target') or '-'), json.dumps(rec, ensure_ascii=False)[:2000]))
    except Exception as e:
        errors.append(f'db:{e}')
    try:
        _log_event()(float(rec.get('ts') or time.time()), str(rec.get('target') or 'auto-remediation'), str(rec.get('ip') or '-'), 'auto_remediation')
    except Exception as e:
        errors.append(f'event:{e}')
    return errors


def _remediation_audit(rec):
    """Persist audit; if the live write fails, fall back to the durable outbox.

    A record is considered safely audited when either the live write succeeds or
    it is durably queued for retry.  Only when *both* fail do we fail closed.
    """
    errors = _audit_persist(rec)
    if not errors:
        try:
            _get_audit_outbox().flush(lambda item: not _audit_persist(item))
        except Exception:
            pass
        return True
    rec['audit_warning'] = '; '.join(errors)[:300]
    try:
        rid = _get_audit_outbox().enqueue(dict(rec))
        rec['audit_outbox_id'] = rid
        rec['audit_queued'] = True
        try:
            _log()(f"[auto-remediation] audit write failed, queued for retry: {rec['audit_warning']}")
        except Exception:
            pass
        return True
    except Exception as e:
        rec['audit_warning'] = ((str(rec.get('audit_warning') or '') + f'; outbox:{e}')[:300])
        try:
            _log()(f"[auto-remediation] audit logging failed: {rec['audit_warning']}")
        except Exception:
            pass
        return False


def _remediation_lock_acquire(key, ttl=300):
    try:
        lease = _get_remediation_lock().acquire(key, ttl=ttl)
    except Exception:
        return False
    if not lease:
        return False
    REMEDIATION_LOCK_OWNERS[key] = {'owner': lease.get('owner'), 'token': lease.get('token'), 'ttl': ttl}
    return True


def _remediation_lock_release(key):
    lease = REMEDIATION_LOCK_OWNERS.pop(key, None)
    if not lease:
        return
    owner = lease.get('owner') if isinstance(lease, dict) else lease
    token = lease.get('token') if isinstance(lease, dict) else None
    if not owner:
        return
    try:
        _get_remediation_lock().release(key, owner=owner, token=token)
    except Exception:
        pass


def _remediation_lock_renew(key):
    lease = REMEDIATION_LOCK_OWNERS.get(key)
    if not isinstance(lease, dict):
        return False
    owner = lease.get('owner')
    ttl = lease.get('ttl') or 300
    if not owner:
        return False
    try:
        new_token = _get_remediation_lock().renew(key, owner=owner, ttl=ttl)
        if not new_token:
            return False
        lease['token'] = new_token
        return True
    except Exception:
        return False


def _remediation_record(rec, notify_text=None, notify_type='auto_remediation'):
    AUTO_REMEDIATION_STATE.setdefault('history', []).append(rec)
    AUTO_REMEDIATION_STATE['history'] = AUTO_REMEDIATION_STATE['history'][-200:]
    audit_ok = _remediation_audit(rec)
    rec['audit_ok'] = bool(audit_ok)
    if not audit_ok:
        # Fail-closed for sensitive operations: do not report success without audit trail.
        rec['ok'] = False
        rec['status'] = 'FAILED_AUDIT'
        rec['status_note'] = ((str(rec.get('status_note') or '') + '; ') if rec.get('status_note') else '') + 'audit logging failed'
        try:
            _notify()(f"⚠️ فشل تسجيل تدقيق Auto-Remediation للهدف {rec.get('target') or '-'} ({rec.get('action') or '-'}) - تم اعتباره فشلًا", 'auto_remediation_audit')
        except Exception:
            pass
        return rec
    if notify_text:
        try:
            _notify()(notify_text, notify_type)
        except Exception:
            pass
    return rec


def _remediation_ssh_exec(cfg, host, command, *, timeout=15):
    """Execute a remediation SSH command with strict host-key verification."""
    from backend.services.auto_remediation import remediation_ssh_settings
    from backend.services.ssh_policy import (
        SSHPolicyError, configure_paramiko, resolve_policy,
    )
    import paramiko  # type: ignore

    ssh = remediation_ssh_settings(cfg)
    policy = resolve_policy(ssh, default_strict=True)
    user = policy.user
    password = policy.password
    port = policy.port
    timeout = int(ssh.get('timeout', timeout) or timeout)

    if not host:
        raise RuntimeError('missing ssh host')
    if not user:
        raise RuntimeError('missing ssh user')

    client = paramiko.SSHClient()
    try:
        configure_paramiko(client, policy, paramiko)
    except SSHPolicyError as e:
        raise RuntimeError(f'insecure ssh policy: {e}') from e

    client.connect(host, port=port, username=user, password=password,
                   timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                   allow_agent=False, look_for_keys=False)
    try:
        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout + 15)
        out = stdout.read().decode('utf-8', errors='replace')
        err = stderr.read().decode('utf-8', errors='replace')
        exit_status = stdout.channel.recv_exit_status()
    finally:
        client.close()
    return {'ok': exit_status == 0, 'exit_status': exit_status, 'stdout': out, 'stderr': err}


def _remediation_poe_cycle(dev, cfg, *, dry_run=False):
    from backend.services.auto_remediation import validate_parent_port, build_poe_cycle_command
    parent_name = str((dev or {}).get('parent') or '').strip()
    parent_port = str((dev or {}).get('parent_port') or '').strip()
    if not parent_name:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'parent is required for poe_cycle'}
    if not parent_port:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'parent_port is required for poe_cycle'}
    try:
        safe_port = validate_parent_port(parent_port)
    except Exception as e:
        return {'ok': False, 'status': 'REJECTED', 'detail': str(e)[:200]}
    parent = _get_devs().get(parent_name)
    if not parent:
        return {'ok': False, 'status': 'REJECTED', 'detail': f'parent device not found: {parent_name}'}
    # Relationship checks: target must be assigned to this exact parent and port.
    if str(dev.get('parent') or '').strip() != parent_name:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'device/parent relationship mismatch'}
    if str(dev.get('parent_port') or '').strip() != safe_port:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'device parent_port mismatch'}
    if str(parent.get('name') or '').strip() == str(dev.get('name') or '').strip():
        return {'ok': False, 'status': 'REJECTED', 'detail': 'invalid self-parent relationship'}
    parent_kind = str(parent.get('kind') or '').strip().lower()
    if parent_kind and parent_kind not in ('mikrotik', 'router', 'switch'):
        return {'ok': False, 'status': 'REJECTED', 'detail': f'parent device kind not supported for PoE: {parent_kind}'}
    # Conservative PoE capability/port proof from local trusted inventory and/or
    # an optional live, read-only RouterOS PoE query (opt-in). Fail closed.
    from backend.services.poe_inventory import verify_poe_port
    ar = (cfg.get('auto_remediation') or {}) if isinstance(cfg, dict) else {}
    host = str(parent.get('ip') or '').strip()
    if not host:
        return {'ok': False, 'status': 'REJECTED', 'detail': 'parent IP missing'}

    live_query = None
    if not dry_run and bool(ar.get('live_poe_inventory', False)):
        def live_query():
            res = _helper("_remediation_ssh_exec")(cfg, host, '/interface/ethernet/poe/print terse')
            if not res.get('ok'):
                raise RuntimeError(
                    (res.get('stderr') or res.get('stdout') or 'live PoE query failed')[:200])
            return (res.get('stdout') or '') + '\n' + (res.get('stderr') or '')

    proof = verify_poe_port(parent, safe_port, cfg, live_query=live_query)
    if not proof.get('ok'):
        return {
            'ok': False,
            'status': 'REJECTED',
            'detail': str(proof.get('reason') or 'PoE port not verified')[:300],
            'poe_source': proof.get('source'),
        }
    cmd = build_poe_cycle_command(safe_port)
    if dry_run:
        return {'ok': True, 'status': 'DRY_RUN', 'detail': f'dry-run: would cycle PoE on {parent_name} port {safe_port}', 'command_preview': cmd, 'parent': parent_name, 'port': safe_port, 'poe_source': proof.get('source')}
    try:
        res = _helper("_remediation_ssh_exec")(cfg, host, cmd)
    except Exception as e:
        msg = str(e)
        # never leak password; errors here should not contain it
        return {'ok': False, 'status': 'FAILED', 'detail': f'ssh/exec error: {msg[:240]}', 'parent': parent_name, 'port': safe_port}
    ok = bool(res.get('ok'))
    detail = ((res.get('stdout') or '') + ('\n' + res.get('stderr') if res.get('stderr') else '')).strip()
    if not detail:
        detail = f'exit {res.get("exit_status")}'
    return {'ok': ok, 'status': 'SUCCESS' if ok else 'FAILED', 'detail': detail[:300], 'parent': parent_name, 'port': safe_port, 'exit_status': res.get('exit_status')}


def check_auto_remediation():
    from backend.services.auto_remediation import evaluate_policy
    ar = (_get_cfg().get('auto_remediation') or {}) if isinstance(_get_cfg(), dict) else {}
    if not ar.get('enabled'):
        return
    rules = [r for r in (ar.get('rules') or []) if isinstance(r, dict) and r.get('enabled', True)]
    if not rules:
        return
    now = time.time()
    try:
        alerts = (_active_alerts()() or {}).get('alerts', [])
    except Exception:
        alerts = []
    in_progress = AUTO_REMEDIATION_STATE.setdefault('in_progress', set())
    for a in alerts:
        atype = str(a.get('type') or '')
        name = str(a.get('name') or '')
        ip = str(a.get('ip') or '')
        kind = str(a.get('kind') or '').lower()
        dev = next((d for d in _get_devs().values() if d.get('name') == name or d.get('ip') == ip), None)
        for rule in rules:
            if str(rule.get('when_type') or '') != atype:
                continue
            nc = str(rule.get('name_contains') or '').lower()
            rk = str(rule.get('kind') or '').lower()
            if nc and nc not in name.lower():
                continue
            if rk and rk != kind:
                continue
            action = str(rule.get('action') or 'webhook').lower().strip()
            rkey = f"{rule.get('name')}|{action}|{atype}|{name}|{ip}"
            bucket = AUTO_REMEDIATION_STATE.setdefault('actions', {}).setdefault(rkey, [])
            bucket[:] = [t for t in bucket if now - t < 3600]
            last_ts = bucket[-1] if bucket else None
            decision = evaluate_policy(_get_cfg() if isinstance(_get_cfg(), dict) else {}, rule, action=action, now=now, last_ts=last_ts, count_last_hour=len(bucket))
            if not decision.allowed:
                # Record only meaningful rejects to avoid spam (cooldown/limit are common).
                if decision.reason not in ('cooldown active', 'hourly limit reached'):
                    rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                           'ok': False, 'status': 'REJECTED', 'detail': decision.reason[:300], 'dry_run': bool(decision.dry_run)}
                    _remediation_record(rec)
                continue
            if rkey in in_progress:
                rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                       'ok': False, 'status': 'REJECTED', 'detail': 'duplicate/concurrent execution blocked', 'dry_run': bool(decision.dry_run)}
                _remediation_record(rec)
                continue
            if not _remediation_lock_acquire(rkey, ttl=300):
                rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                       'ok': False, 'status': 'REJECTED', 'detail': 'distributed lock active/failed', 'dry_run': bool(decision.dry_run)}
                _remediation_record(rec)
                continue
            # Durable idempotency: at most one real side effect per cooldown window
            # across workers, even if in-memory bookkeeping is lost on restart.
            idem_key = None
            idem_owner = REMEDIATION_LOCK_OWNERS.get(rkey)
            if not decision.dry_run:
                idem_window = max(60, int(rule.get('cooldown_minutes', 60) or 60) * 60)
                idem_key = f"{rkey}|{int(now // idem_window)}"
                try:
                    claimed = _get_remediation_lock().claim_action(idem_key, owner=idem_owner)
                except Exception:
                    claimed = False
                if not claimed:
                    rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                           'ok': False, 'status': 'REJECTED', 'detail': 'duplicate action blocked by idempotency key', 'dry_run': False}
                    _remediation_record(rec)
                    _remediation_lock_release(rkey)
                    continue
            in_progress.add(rkey)
            try:
                result = {'ok': False, 'status': 'FAILED', 'detail': 'unsupported action'}
                lease_info = REMEDIATION_LOCK_OWNERS.get(rkey) or {}
                rec['fence_token'] = lease_info.get('token') if isinstance(lease_info, dict) else None
                if not _remediation_lock_renew(rkey):
                    result = {'ok': False, 'status': 'FAILED', 'detail': 'lease renew failed (fencing)'}
                elif action == 'webhook':
                    url = str(rule.get('url') or '').strip()
                    if not url:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'webhook url missing'}
                    elif not url.startswith(('http://', 'https://')) or len(url) > 2000:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'webhook url invalid'}
                    elif decision.dry_run:
                        result = {'ok': True, 'status': 'DRY_RUN', 'detail': f'dry-run: would POST webhook to {url[:120]}'}
                    else:
                        try:
                            from urllib.parse import urlsplit as _urlsplit
                            import ipaddress as _ipaddress, socket as _socket
                            _p = _urlsplit(url)
                            _host = (_p.hostname or '').strip().lower()
                            if not _host or _host == 'localhost' or _host.endswith('.local'):
                                raise ValueError('internal destination blocked')
                            _port = _p.port or (443 if _p.scheme == 'https' else 80)
                            for _info in _socket.getaddrinfo(_host, _port, type=_socket.SOCK_STREAM):
                                _ip = _ipaddress.ip_address(_info[4][0])
                                if (_ip.is_private or _ip.is_loopback or _ip.is_link_local or _ip.is_reserved
                                        or _ip.is_multicast or _ip.is_unspecified):
                                    raise ValueError('internal destination blocked')
                            resp = requests.post(url, json={'source':'nabd','rule':rule.get('name'),'type':atype,'name':name,'ip':ip,'ts':now}, timeout=10, allow_redirects=False)
                            if 300 <= resp.status_code < 400:
                                result = {'ok': False, 'status': 'FAILED', 'detail': 'webhook redirect blocked'}
                            else:
                                ok = 200 <= resp.status_code < 300
                                result = {'ok': ok, 'status': 'SUCCESS' if ok else 'FAILED', 'detail': f'webhook {resp.status_code}'}
                        except Exception as e:
                            result = {'ok': False, 'status': 'FAILED', 'detail': f'webhook error: {str(e)[:200]}'}
                elif action == 'reboot':
                    if not dev:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'device not found'}
                    elif decision.dry_run:
                        result = {'ok': True, 'status': 'DRY_RUN', 'detail': f'dry-run: would reboot device {name or ip}'}
                    else:
                        reboot_fn = globals().get('reboot_device')
                        if callable(reboot_fn):
                            try:
                                res = reboot_fn(dev)
                                ok = bool(res.get('ok')) if isinstance(res, dict) else bool(res)
                                result = {'ok': ok, 'status': 'SUCCESS' if ok else 'FAILED', 'detail': str(res)[:300]}
                            except Exception as e:
                                result = {'ok': False, 'status': 'FAILED', 'detail': f'reboot error: {str(e)[:200]}'}
                        else:
                            result = {'ok': False, 'status': 'FAILED', 'detail': 'reboot action unavailable'}
                elif action == 'poe_cycle':
                    if not dev:
                        result = {'ok': False, 'status': 'REJECTED', 'detail': 'device not found'}
                    else:
                        result = _remediation_poe_cycle(dev, _get_cfg() if isinstance(_get_cfg(), dict) else {}, dry_run=decision.dry_run)
                else:
                    result = {'ok': False, 'status': 'REJECTED', 'detail': f'unsupported action: {action}'}

                # Only consume cooldown/quota for real execution attempts (not dry-run, not rejected validation).
                if result.get('status') in ('SUCCESS', 'FAILED'):
                    bucket.append(now)
                rec = {'ts': now, 'rule': rule.get('name'), 'action': action, 'target': name or ip, 'ip': ip,
                       'ok': bool(result.get('ok')), 'status': result.get('status'), 'detail': str(result.get('detail') or '')[:300],
                       'dry_run': bool(decision.dry_run)}
                for k in ('parent', 'port', 'exit_status'):
                    if k in result:
                        rec[k] = result.get(k)
                notify_text = None
                if rec['status'] == 'SUCCESS':
                    notify_text = f"🛠️ إجراء تلقائي ({rule.get('name')}): {action} على {name} ({ip}) — نجاح"
                elif rec['status'] == 'FAILED':
                    notify_text = f"⚠️ فشل إجراء تلقائي ({rule.get('name')}): {action} على {name} ({ip}) — {rec['detail'][:180]}"
                elif rec['status'] == 'DRY_RUN':
                    notify_text = f"🧪 Dry-run ({rule.get('name')}): {action} على {name} ({ip}) — لم يتم تنفيذ أي إجراء"
                _remediation_record(rec, notify_text=notify_text)
            finally:
                in_progress.discard(rkey)
                if idem_key:
                    try:
                        status = str((result or {}).get('status') or '')
                        if status in ('SUCCESS', 'FAILED'):
                            _get_remediation_lock().complete_action(
                                idem_key, owner=idem_owner, status=status)
                        else:
                            # Rejected/dry-run/unsupported never produced a side effect.
                            _get_remediation_lock().clear_action(idem_key, owner=idem_owner)
                    except Exception:
                        pass
                _remediation_lock_release(rkey)

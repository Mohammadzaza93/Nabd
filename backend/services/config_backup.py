# -*- coding: utf-8 -*-
"""النسخ الاحتياطية لإعدادات الأجهزة عبر SSH مع فروقاتها.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import difflib
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from backend.config import _as_int

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


CONFIG_BACKUP_STATE = {"last": 0.0, "last_result": None}


def _cfg_backup_dir():
    cb = (_g('CFG').get("config_backup") or {})
    d = str(cb.get("dir") or "backups/configs").strip() or "backups/configs"
    p = Path(d)
    if not p.is_absolute():
        p = Path(_g('BASE')) / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def _safe_name(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "").strip())[:120] or "device"


def _config_backup_command(dev, cb):
    kind = str((dev or {}).get("kind") or "").strip().lower()
    cmds = cb.get("commands") or {}
    cmd = str(cmds.get(kind) or cmds.get("default") or "").strip()
    if not cmd:
        if kind in ("mikrotik", "router", "routeros"):
            cmd = "/export show-sensitive"
        elif kind in ("cisco",):
            cmd = "show running-config"
        elif kind in ("ubiquiti", "ubnt"):
            cmd = "cat /tmp/system.cfg"
    return cmd


def _fetch_config_ssh(dev, cmd, cb):
    ip = str((dev or {}).get("ip") or "").strip()
    if not ip or not cmd:
        raise RuntimeError("لا يوجد IP أو أمر نسخ مناسب")
    from backend.services.ssh_policy import (
        SSHPolicyError, configure_paramiko, resolve_policy, system_ssh_args,
    )
    ssh = (cb.get("ssh") or {})
    policy = resolve_policy(ssh, default_strict=True)
    user = policy.user
    password = policy.password
    port = policy.port
    timeout = policy.timeout
    env = dict(os.environ)
    try:
        # Validate up-front so we never silently fall back to an insecure path.
        from backend.services.ssh_policy import validate_policy
        validate_policy(policy)
    except SSHPolicyError as e:
        raise RuntimeError(f"سياسة SSH غير آمنة: {e}") from e

    # طريقة 1: paramiko إن وجد
    try:
        import paramiko  # type: ignore
        client = paramiko.SSHClient()
        configure_paramiko(client, policy, paramiko)
        client.connect(ip, port=port, username=user, password=password,
                       timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                       allow_agent=False, look_for_keys=True)
        try:
            _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
        finally:
            client.close()
        if out.strip():
            return out.replace("\r\n", "\n")
        if err.strip():
            raise RuntimeError(err.strip()[:300])
        return out
    except Exception as e:
        paramiko_err = e
    # طريقة 2: ssh النظام (يعتمد على مفاتيح/agent)
    ssh_bin = shutil.which("ssh")
    if ssh_bin:
        args = [ssh_bin] + system_ssh_args(policy)
        args += [f"{user}@{ip}" if user else ip, cmd]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 5, env=env)
        out = (proc.stdout or "").replace("\r\n", "\n")
        err = (proc.stderr or "").strip()
        if proc.returncode == 0 and out.strip():
            return out
        raise RuntimeError(err[:300] or f"ssh exited {proc.returncode}; paramiko: {paramiko_err}")
    raise RuntimeError(f"لا يوجد paramiko ولا ssh. آخر خطأ: {paramiko_err}")


def list_config_backups(name=None):
    root = _cfg_backup_dir()
    items = []
    dirs = [root / _safe_name(name)] if name else [p for p in root.iterdir() if p.is_dir()]
    for d in sorted(dirs):
        if not d.exists():
            continue
        files = sorted([p for p in d.glob("*.txt") if p.is_file()], key=lambda x: x.name, reverse=True)
        latest = d / "latest.txt"
        items.append({
            "name": d.name,
            "count": len(files),
            "latest": latest.name if latest.exists() else (files[0].name if files else None),
            "files": [f.name for f in files[:30]],
        })
    return items


def get_config_backup_file(name, fname):
    root = _cfg_backup_dir()
    safe = _safe_name(name)
    fn = Path(str(fname)).name
    if not fn.endswith('.txt') and not fn.endswith('.diff.txt'):
        return None
    p = (root / safe / fn).resolve()
    if root.resolve() not in p.parents:
        return None
    return str(p) if p.exists() else None


def get_config_backup_diff(name, a, b):
    pa = get_config_backup_file(name, a)
    pb = get_config_backup_file(name, b)
    if not pa or not pb:
        return {"ok": False, "error": "الملف غير موجود"}
    ta = Path(pa).read_text(encoding='utf-8', errors='replace').splitlines(keepends=True)
    tb = Path(pb).read_text(encoding='utf-8', errors='replace').splitlines(keepends=True)
    diff = ''.join(difflib.unified_diff(ta, tb, fromfile=a, tofile=b))
    return {"ok": True, "name": name, "a": a, "b": b, "changed": bool(diff.strip()), "diff": diff[:200000]}


def config_backup_status():
    cb = (_g('CFG').get("config_backup") or {})
    return {
        "ok": True,
        "enabled": bool(cb.get("enabled")),
        "interval_hours": cb.get("interval_hours", 24),
        "last": CONFIG_BACKUP_STATE.get("last"),
        "last_result": CONFIG_BACKUP_STATE.get("last_result"),
        "items": list_config_backups(),
    }


def run_config_backups(name=None, force=False):
    cb = (_g('CFG').get("config_backup") or {})
    if not cb.get("enabled") and not force:
        return {"ok": False, "error": "النسخ الاحتياطي للإعدادات غير مفعّل"}
    now = time.time()
    interval = _as_int(cb.get("interval_hours", 24), 24, 1) * 3600
    if not force and now - float(CONFIG_BACKUP_STATE.get("last") or 0) < interval:
        return {"ok": True, "skipped": True}
    root = _cfg_backup_dir()
    results = []
    changed = []
    with _g('LOCK'):
        devs = [dict(d) for d in _g('DEVS').values()]
    if name:
        devs = [d for d in devs if d.get("name") == name]
    # افتراضياً: أجهزة الشبكة فقط
    targets = [d for d in devs if str(d.get("kind") or "").lower() in {"router","mikrotik","switch","cisco","ubiquiti","ubnt","routeros"}]
    if name and devs and not targets:
        targets = devs
    for dev in targets:
        dname = dev.get("name") or dev.get("ip")
        safe = _safe_name(dname)
        cmd = _config_backup_command(dev, cb)
        item = {"name": dname, "ip": dev.get("ip"), "ok": False}
        try:
            if not cmd:
                raise RuntimeError("لا يوجد أمر نسخ مناسب لنوع الجهاز")
            out = _fetch_config_ssh(dev, cmd, cb)
            ddir = root / safe
            ddir.mkdir(parents=True, exist_ok=True)
            ts = time.strftime('%Y%m%d-%H%M%S', time.localtime(now))
            fpath = ddir / f"{ts}.txt"
            fpath.write_text(out, encoding='utf-8')
            latest = ddir / 'latest.txt'
            prev = latest.read_text(encoding='utf-8', errors='replace') if latest.exists() else ''
            diff = ''.join(difflib.unified_diff(prev.splitlines(keepends=True), out.splitlines(keepends=True), fromfile='previous', tofile=ts+'.txt'))
            if prev and diff.strip():
                (ddir / f"{ts}.diff.txt").write_text(diff[:200000], encoding='utf-8')
                changed.append({"name": dname, "file": fpath.name})
                try:
                    _g('notify')(f"⚙️ تغير إعدادات الجهاز {dname} ({dev.get('ip')})\nتم حفظ نسخة جديدة واكتشاف اختلاف عن النسخة السابقة.", "config_change")
                    _g('log_event')(now, dname, dev.get('ip','-'), 'config_changed')
                except Exception:
                    pass
            latest.write_text(out, encoding='utf-8')
            # retention
            keep = _as_int(cb.get('keep', 30), 30, 1)
            files = sorted(ddir.glob('*.txt'), key=lambda x: x.name, reverse=True)
            for oldf in files[keep+5:]:
                try: oldf.unlink()
                except Exception: pass
            item.update({"ok": True, "file": fpath.name, "changed": bool(prev and diff.strip())})
        except Exception as e:
            item["error"] = str(e)[:300]
        results.append(item)
    CONFIG_BACKUP_STATE["last"] = now
    CONFIG_BACKUP_STATE["last_result"] = {"ok": True, "count": len(results), "changed": changed, "results": results[:50]}
    return CONFIG_BACKUP_STATE["last_result"]

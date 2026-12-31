# -*- coding: utf-8 -*-
"""الوكلاء الموزعون: مصادقة، إعدادات، استقبال قياسات، وكشف الانقطاع.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import json
import secrets
import time

AGENT_STATE = {"agents": {}, "last": None}

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


def _agent_auth(req):
    # Return (agent_name_or_None, mode, error). mode: bound|legacy|none.
    cfg = (_g('CFG').get('agents') or {}) if isinstance(_g('CFG'), dict) else {}
    tokens = cfg.get('tokens') or []
    authz = req.headers.get('Authorization', '')
    cand = ''
    if authz.lower().startswith('bearer '):
        cand = authz.split(' ', 1)[1].strip()
    if not cand:
        cand = str(req.headers.get('X-Nabd-Agent-Token') or '').strip()
    if not cand:
        return None, 'none', 'missing token'
    allow_legacy = bool(cfg.get('allow_legacy_tokens', False))
    for t in tokens:
        if isinstance(t, dict):
            tok = str(t.get('token') or '').strip()
            name = str(t.get('name') or t.get('agent') or '').strip()
            if tok and cand == tok:
                return (name or None), 'bound', None
        else:
            tok = str(t or '').strip()
            if tok and cand == tok:
                if not allow_legacy:
                    return None, 'none', 'legacy token disabled'
                req_name = str(req.args.get('agent') or req.headers.get('X-Nabd-Agent-Name') or '').strip()
                return (req_name or None), 'legacy', None
    return None, 'none', 'invalid token'


def _agent_token_ok(req):
    agent, mode, err = _agent_auth(req)
    return bool(mode in ('bound', 'legacy') and err is None and (agent is not None or mode == 'legacy'))



def agents_status():
    cfg = (_g('CFG').get('agents') or {}) if isinstance(_g('CFG'), dict) else {}
    now = time.time()
    agents = {}
    for name, a in (AGENT_STATE.get('agents') or {}).items():
        row = dict(a or {})
        last = float(row.get('last_seen') or 0)
        age = max(0, now - last) if last else None
        row['age_seconds'] = age
        row['online'] = bool(last and age <= 120)
        row['stale'] = bool(last and age > 120)
        # include latest host metrics summary (from memory or DB fallback)
        hm = row.get('host_metrics_latest')
        if isinstance(hm, dict):
            row['host_metrics_latest'] = list(hm.values())[:20]
        elif not row.get('host_metrics_latest'):
            try:
                row['host_metrics_latest'] = _agent_host_metrics_latest(name, limit=20)
            except Exception:
                row['host_metrics_latest'] = []
        agents[name] = row
    return {"ok": True, "enabled": bool(cfg.get('enabled')), "agents": agents, "last": AGENT_STATE.get('last'), "now": now}


def agent_make_config(data, host_url=''):
    name = str((data or {}).get('name') or 'branch-1').strip()[:80] or 'branch-1'
    token = str((data or {}).get('token') or '').strip() or secrets.token_urlsafe(24)
    server = str((data or {}).get('server') or host_url or '').strip().rstrip('/')
    config = {
        'server': server or 'http://YOUR-NABD-SERVER:8080',
        'token': token,
        'agent': name,
        'interval': int((data or {}).get('interval') or 30),
        'timeout': int((data or {}).get('timeout') or 2),
        'insecure_tls': False,
        'collect_host_metrics': True,
        'devices': [
            {'name': 'Router', 'ip': '192.168.1.1'},
            {'name': 'Switch', 'ip': '192.168.1.2'}
        ]
    }
    cmd = f"python nabd_agent.py agent-{name}.json"
    note = 'أضف هذا التوكن ككائن مرتبط بالوكيل في agents.tokens على الخادم المركزي (name/token) ثم طبّق الإعدادات. الوكيل الجديد يرسل أيضاً مقاييس الخادم (CPU/RAM/Disk) تلقائياً.'
    token_entry = {'name': name, 'token': token}
    return {'ok': True, 'agent': name, 'token': token, 'token_entry': token_entry, 'config': config, 'command': cmd, 'note': note}


def _agent_cfg_for(name, cfg):
    out = {}
    for t in (cfg.get('tokens') or []):
        if isinstance(t, dict):
            tname = str(t.get('name') or t.get('agent') or '').strip()
            if tname and tname == name:
                out = t
                break
    return out


def _to_int(value, default=0):
    try:
        return int(value)
    except Exception:
        try:
            return int(default)
        except Exception:
            return 0


def agent_get_config(req):
    cfg = (_g('CFG').get('agents') or {}) if isinstance(_g('CFG'), dict) else {}
    if not cfg.get('enabled'):
        return {"ok": False, "error": "agents disabled"}, 403
    bound_name, mode, err = _agent_auth(req)
    if err is not None or mode == 'none':
        return {"ok": False, "error": "unauthorized"}, 401
    requested = str(req.args.get('agent') or req.headers.get('X-Nabd-Agent-Name') or '').strip()
    if mode == 'bound':
        if not bound_name:
            return {"ok": False, "error": "token not bound to agent"}, 403
        if requested and requested != bound_name:
            return {"ok": False, "error": "agent identity mismatch"}, 403
        agent_name = bound_name
    else:
        # legacy token mode (backward compat): require explicit agent name
        agent_name = requested
        if not agent_name:
            return {"ok": False, "error": "agent name required"}, 400
    with _g('LOCK'):
        devs = [dict(d) for d in _g('DEVS').values() if str(d.get('agent') or '').strip() == agent_name]
    devices = [{"name": d.get("name"), "ip": d.get("ip"), "kind": d.get("kind"), "group": d.get("group")} for d in devs if d.get("ip")]
    per = _agent_cfg_for(agent_name, cfg)
    watched = per.get('watched_services') if isinstance(per, dict) else None
    if watched is None:
        watched = cfg.get('watched_services')
    if not isinstance(watched, list):
        watched = []
    watched = [str(x).strip()[:120] for x in watched if str(x).strip()][:20]
    interval = _to_int(per.get('interval'), _to_int(cfg.get('interval'), 30))
    timeout = _to_int(per.get('timeout'), _to_int(cfg.get('timeout'), 2))
    collect_host = bool(per.get('collect_host_metrics', cfg.get('collect_host_metrics', True)))
    return {
        "ok": True, "agent": agent_name,
        "interval": max(5, min(3600, interval)),
        "timeout": max(1, min(30, timeout)),
        "collect_host_metrics": collect_host,
        "watched_services": watched,
        "devices": devices, "count": len(devices), "ts": time.time(), "auth_mode": mode
    }


def check_agents_offline():
    cfg = (_g('CFG').get('agents') or {}) if isinstance(_g('CFG'), dict) else {}
    if not cfg.get('enabled'):
        return
    now = time.time()
    notified = AGENT_STATE.setdefault('offline_notified', {})
    for name, a in (AGENT_STATE.get('agents') or {}).items():
        last = float((a or {}).get('last_seen') or 0)
        if not last:
            continue
        age = now - last
        key = f"agent_offline:{name}"
        if age > 180:
            a['offline'] = True
            if now - float(notified.get(key) or 0) >= 1800:
                try:
                    _g('notify')(f"⚠️ انقطع اتصال الوكيل {name} عن الخادم المركزي منذ {int(age/60)} دقيقة. قد تكون أجهزة الفرع سليمة والمشكلة في اتصال الوكيل فقط.", 'agent_offline')
                    _g('log_event')(now, name, str((a or {}).get('remote_addr') or '-'), 'agent_offline')
                    notified[key] = now
                except Exception:
                    pass
        else:
            a['offline'] = False
            notified.pop(key, None)


def _safe_num(v, lo=None, hi=None):
    try:
        if v is None or v == "":
            return None
        n = float(v)
        if n != n or n in (float('inf'), float('-inf')):
            return None
        if lo is not None and n < lo:
            n = lo
        if hi is not None and n > hi:
            n = hi
        return n
    except Exception:
        return None


def _agent_host_metrics_latest(agent_name, limit=50):
    try:
        rows = _g('db_exec')(
            "SELECT ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,"
            "disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details "
            "FROM agent_host_metrics WHERE agent=? ORDER BY ts DESC LIMIT ?",
            (agent_name, max(1, min(int(limit or 50), 200)))
        ) or []
    except Exception:
        return []
    latest = {}
    for r in rows:
        host = str(r[2] or r[3] or '').strip().lower()
        if not host or host in latest:
            continue
        details = {}
        try:
            details = json.loads(r[13] or '{}') if r[13] else {}
        except Exception:
            details = {}
        latest[host] = {
            "ts": r[0], "agent": r[1], "hostname": r[2], "ip": r[3],
            "cpu_pct": r[4], "mem_pct": r[5], "mem_used_mb": r[6], "mem_total_mb": r[7],
            "disk_pct": r[8], "disk_used_gb": r[9], "disk_total_gb": r[10],
            "uptime_sec": r[11], "load1": r[12], "details": details,
        }
    return list(latest.values())


def agents_host_metrics(agent="", hostname="", limit=100):
    try:
        limit = max(1, min(int(limit or 100), 500))
    except Exception:
        limit = 100
    where = []
    args = []
    if agent:
        where.append("agent=?")
        args.append(str(agent).strip()[:80])
    if hostname:
        h = str(hostname).strip()[:120].lower()
        where.append("(LOWER(hostname)=? OR LOWER(ip)=?)")
        args.extend([h, h])
    sql = ("SELECT ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,"
           "disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details FROM agent_host_metrics")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    try:
        rows = _g('db_exec')(sql, tuple(args)) or []
    except Exception as e:
        return {"ok": False, "error": str(e)[:200], "items": []}
    items = []
    for r in rows:
        details = {}
        try:
            details = json.loads(r[13] or '{}') if r[13] else {}
        except Exception:
            details = {}
        items.append({
            "ts": r[0], "agent": r[1], "hostname": r[2], "ip": r[3],
            "cpu_pct": r[4], "mem_pct": r[5], "mem_used_mb": r[6], "mem_total_mb": r[7],
            "disk_pct": r[8], "disk_used_gb": r[9], "disk_total_gb": r[10],
            "uptime_sec": r[11], "load1": r[12], "details": details,
        })
    return {"ok": True, "items": items, "count": len(items)}


def agent_ingest(req, data):
    cfg = (_g('CFG').get('agents') or {}) if isinstance(_g('CFG'), dict) else {}
    if not cfg.get('enabled'):
        return {"ok": False, "error": "agents disabled"}, 403
    bound_name, mode, err = _agent_auth(req)
    if err is not None or mode == 'none':
        return {"ok": False, "error": "unauthorized"}, 401
    requested = str(data.get('agent') or req.headers.get('X-Nabd-Agent-Name') or '').strip()[:80]
    if mode == 'bound':
        if not bound_name:
            return {"ok": False, "error": "token not bound to agent"}, 403
        if requested and requested != bound_name:
            return {"ok": False, "error": "agent identity mismatch"}, 403
        agent_name = bound_name
    else:
        agent_name = requested or 'agent'
    items = data.get('devices') or data.get('results') or []
    if not isinstance(items, list):
        return {"ok": False, "error": "devices must be a list"}, 400
    host_metrics = data.get('host_metrics') or data.get('hosts') or []
    if host_metrics and not isinstance(host_metrics, list):
        host_metrics = []
    now = time.time()
    updated = 0
    unknown = []
    denied = []
    version = str(data.get('version') or req.headers.get('X-Nabd-Agent-Version') or '').strip()[:40]
    with _g('LOCK'):
        by_ip = {str(d.get('ip') or '').strip(): d for d in _g('DEVS').values()}
        for it in items[:2000]:
            if not isinstance(it, dict):
                continue
            name = str(it.get('name') or '').strip()
            ip = str(it.get('ip') or '').strip()
            dev = _g('DEVS').get(name) if name and name in _g('DEVS') else by_ip.get(ip)
            if not dev:
                unknown.append(name or ip)
                continue
            # ownership enforcement: device must be assigned to this agent
            dev_agent = str(dev.get('agent') or '').strip()
            if dev_agent != agent_name:
                denied.append(name or ip)
                continue
            up = bool(it.get('up')) if 'up' in it else str(it.get('status') or '').lower() in ('up', 'ok', 'online')
            rtt = it.get('rtt_ms')
            try:
                rtt = float(rtt) if rtt is not None else None
            except Exception:
                rtt = None
            dev['raw'] = 'up' if up else 'down'
            dev['eff'] = 'up' if up else 'down'
            dev['rtt'] = rtt
            dev['last_seen'] = now
            dev['agent'] = agent_name
            if up:
                dev['last_ok'] = now
            else:
                dev['last_fail'] = now
            updated += 1
    # store host metrics (CPU/RAM/Disk...) from full agent
    metrics_saved = 0
    metric_rows = []
    latest_by_host = {}
    for hm in (host_metrics or [])[:200]:
        if not isinstance(hm, dict):
            continue
        hostname = str(hm.get('hostname') or hm.get('name') or '').strip()[:120]
        hip = str(hm.get('ip') or '').strip()[:64]
        if not hostname and not hip:
            continue
        row = {
            "ts": now,
            "agent": agent_name,
            "hostname": hostname,
            "ip": hip,
            "cpu_pct": _safe_num(hm.get('cpu_pct'), 0, 100),
            "mem_pct": _safe_num(hm.get('mem_pct'), 0, 100),
            "mem_used_mb": _safe_num(hm.get('mem_used_mb'), 0, 10**9),
            "mem_total_mb": _safe_num(hm.get('mem_total_mb'), 0, 10**9),
            "disk_pct": _safe_num(hm.get('disk_pct'), 0, 100),
            "disk_used_gb": _safe_num(hm.get('disk_used_gb'), 0, 10**9),
            "disk_total_gb": _safe_num(hm.get('disk_total_gb'), 0, 10**9),
            "uptime_sec": _safe_num(hm.get('uptime_sec'), 0, 10**12),
            "load1": _safe_num(hm.get('load1'), 0, 10**6),
            "details": hm.get('details') if isinstance(hm.get('details'), dict) else {},
        }
        metric_rows.append(row)
        latest_by_host[(hostname or hip).lower()] = row
    if metric_rows:
        try:
            _g('db_execmany')(
                "INSERT INTO agent_host_metrics(ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(
                    r["ts"], r["agent"], r["hostname"], r["ip"], r["cpu_pct"], r["mem_pct"],
                    r["mem_used_mb"], r["mem_total_mb"], r["disk_pct"], r["disk_used_gb"],
                    r["disk_total_gb"], r["uptime_sec"], r["load1"],
                    json.dumps(r.get("details") or {}, ensure_ascii=False)
                ) for r in metric_rows]
            )
            metrics_saved = len(metric_rows)
        except Exception as e:
            _g('log')(f"تعذر حفظ مقاييس الوكيل {agent_name}: {e}")
    prev = (AGENT_STATE.get('agents') or {}).get(agent_name) or {}
    AGENT_STATE.setdefault('agents', {})[agent_name] = {
        'last_seen': now,
        'updated': updated,
        'reported': len(items),
        'unknown': len(unknown),
        'denied': len(denied),
        'remote_addr': req.remote_addr,
        'version': version or prev.get('version') or '',
        'name': agent_name,
        'first_seen': prev.get('first_seen') or now,
        'auth_mode': mode,
        'host_metrics_count': metrics_saved or int(prev.get('host_metrics_count') or 0),
        'host_metrics_latest': latest_by_host,
        'host_metrics_at': now if metrics_saved else prev.get('host_metrics_at'),
    }
    AGENT_STATE['last'] = now
    try:
        _g('bump_status')()
    except Exception:
        pass
    return {
        "ok": True, "agent": agent_name, "updated": updated,
        "unknown": unknown[:20], "denied": denied[:20],
        "host_metrics_saved": metrics_saved,
        "auth_mode": mode
    }

# -*- coding: utf-8 -*-
"""كشف الشذوذ ومراقبة انتهاء الشهادات والنطاقات.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). التبعيات المتغيرة وقت التشغيل
تُحقن عبر configure() كدوال تُقرأ عند كل استدعاء.
"""
import re
import shutil
import socket
import ssl
import subprocess
import time
from datetime import datetime

from backend.config import _as_int

EXPIRY_STATE = {"last": 0.0, "items": [], "notified": {}}
ANOMALY_STATE = {"last": 0.0, "items": []}

_DEPS = {}


def configure(*, get_cfg, get_devs, get_lock, db_exec, log_event, notify):
    _DEPS.update(get_cfg=get_cfg, get_devs=get_devs, get_lock=get_lock,
                 db_exec=db_exec, log_event=log_event, notify=notify)


def _get_cfg():
    return _DEPS["get_cfg"]()


def _get_devs():
    return _DEPS["get_devs"]()


def _get_lock():
    return _DEPS["get_lock"]()


def _db_exec():
    return _DEPS["db_exec"]()


def _log_event():
    return _DEPS["log_event"]()


def _notify():
    return _DEPS["notify"]()


def _parse_expiry_date(text):
    if not text:
        return None
    text = str(text).strip()
    fmts = [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d-%b-%Y",
        "%b %d %H:%M:%S %Y %Z",
    ]
    for fmt in fmts:
        try:
            return datetime.strptime(text.replace('Z','').strip(), fmt.replace('Z','').strip())
        except Exception:
            pass
    # try fromisoformat-like
    try:
        return datetime.fromisoformat(text.replace('Z', '+00:00')).replace(tzinfo=None)
    except Exception:
        return None


def _ssl_days_left(host, port=443, timeout=10):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert() or {}
    not_after = cert.get('notAfter')
    if not not_after:
        return None, None
    # e.g. 'Jun  6 12:00:00 2026 GMT'
    dt = None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.strptime(not_after, fmt)
            break
        except Exception:
            pass
    if dt is None:
        dt = _parse_expiry_date(not_after)
    if dt is None:
        return None, not_after
    days = (dt - datetime.utcnow()).total_seconds() / 86400.0
    return days, dt.strftime('%Y-%m-%d')


def _whois_expiry_days(domain, timeout=10):
    domain = str(domain or '').strip().lower()
    if not domain:
        return None, None, 'domain missing'
    # try system whois first
    whois_bin = shutil.which('whois')
    raw = ''
    if whois_bin:
        try:
            p = subprocess.run([whois_bin, domain], capture_output=True, text=True, timeout=timeout)
            raw = (p.stdout or '') + '\n' + (p.stderr or '')
        except Exception:
            raw = ''
    if not raw:
        # minimal socket whois
        server = 'whois.iana.org'
        try:
            with socket.create_connection((server, 43), timeout=timeout) as s:
                s.sendall((domain + '\r\n').encode())
                resp = b''
                while True:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk[:65536]
            text = resp.decode('utf-8', errors='replace')
            m = re.search(r'whois:\s*(\S+)', text, re.I)
            if m:
                server = m.group(1).strip()
            with socket.create_connection((server, 43), timeout=timeout) as s:
                q = domain + '\r\n'
                if 'nic.ru' in server: q = domain + '\r\n'
                s.sendall(q.encode())
                resp = b''
                while True:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk[:65536]
                    if len(resp) > 200000: break
            raw = resp.decode('utf-8', errors='replace')
        except Exception as e:
            return None, None, str(e)[:200]
    # parse expiry
    patterns = [
        r'Registry Expiry Date:\s*([^\n\r]+)',
        r'Expiry Date:\s*([^\n\r]+)',
        r'Expiration Date:\s*([^\n\r]+)',
        r'paid-till:\s*([^\n\r]+)',
        r'renewal date:\s*([^\n\r]+)',
        r'Expiry date:\s*([^\n\r]+)',
    ]
    for pat in patterns:
        m = re.search(pat, raw, re.I)
        if m:
            dt = _parse_expiry_date(m.group(1).strip())
            if dt:
                days = (dt - datetime.utcnow()).total_seconds() / 86400.0
                return days, dt.strftime('%Y-%m-%d'), None
    return None, None, 'لم يتم العثور على تاريخ الانتهاء'


ANOMALY_STATE = {"last": 0.0, "items": []}


def _anomaly_baseline(name, metric, now, lookback_days=14):
    if metric not in ("rtt", "cpu"):
        return None
    since = now - lookback_days * 86400
    hour = time.localtime(now).tm_hour
    rows = _db_exec()(f"SELECT ts, {metric} FROM samples WHERE name=? AND ts>=? AND {metric} IS NOT NULL ORDER BY ts DESC LIMIT 5000", (name, since))
    vals = []
    for ts, v in rows or []:
        try:
            if time.localtime(float(ts)).tm_hour == hour:
                vals.append(float(v))
        except Exception:
            pass
    if not vals:
        return None
    avg = sum(vals) / len(vals)
    var = sum((x-avg)*(x-avg) for x in vals) / max(1, len(vals)-1)
    std = var ** 0.5
    return {"avg": avg, "std": std, "count": len(vals)}


def check_anomaly_detection(force=False):
    ad = (_get_cfg().get('anomaly_detection') or {}) if isinstance(_get_cfg(), dict) else {}
    if not ad.get('enabled') and not force:
        return
    now = time.time()
    if not force and now - float(ANOMALY_STATE.get('last') or 0) < 600:
        return
    ANOMALY_STATE['last'] = now
    lookback = _as_int(ad.get('lookback_days', 14), 14, 3)
    min_samples = _as_int(ad.get('min_samples', 10), 10, 3)
    rtt_mult = float(ad.get('rtt_multiplier', 2.0) or 2.0)
    rtt_min = float(ad.get('rtt_min_ms', 20) or 20)
    cpu_delta = float(ad.get('cpu_delta', 25) or 25)
    items = []
    with _get_lock():
        devs = [dict(d) for d in _get_devs().values()]
    for d in devs:
        name = d.get('name')
        if not name:
            continue
        # latest sample
        rows = _db_exec()("SELECT ts,rtt,cpu,mem FROM samples WHERE name=? ORDER BY ts DESC LIMIT 1", (name,))
        if not rows:
            continue
        ts, rtt, cpu, mem = rows[0]
        # RTT anomaly
        if rtt is not None:
            base = _anomaly_baseline(name, 'rtt', now, lookback)
            if base and base['count'] >= min_samples and base['avg'] >= 1:
                cur = float(rtt)
                if cur >= rtt_min and cur > base['avg'] * rtt_mult and (cur - base['avg']) >= rtt_min:
                    items.append({
                        'key': f"anomaly_rtt:{name}",
                        'name': name, 'ip': d.get('ip',''), 'kind': 'anomaly_rtt', 'type': 'anomaly_rtt',
                        'severity': 'warning',
                        'message': f"RTT غير طبيعي: {cur:.0f}ms (المعتاد ~{base['avg']:.0f}ms في هذه الساعة)",
                        'detail': f"baseline_avg={base['avg']:.1f} baseline_std={base['std']:.1f} samples={base['count']}",
                        'since': now, 'ts': now,
                    })
        # CPU anomaly
        if cpu is not None:
            base = _anomaly_baseline(name, 'cpu', now, lookback)
            if base and base['count'] >= min_samples:
                cur = float(cpu)
                if cur >= 60 and cur >= base['avg'] + cpu_delta:
                    items.append({
                        'key': f"anomaly_cpu:{name}",
                        'name': name, 'ip': d.get('ip',''), 'kind': 'anomaly_cpu', 'type': 'anomaly_cpu',
                        'severity': 'warning',
                        'message': f"CPU أعلى من المعتاد: {cur:.0f}% (المعتاد ~{base['avg']:.0f}%)",
                        'detail': f"baseline_avg={base['avg']:.1f} baseline_std={base['std']:.1f} samples={base['count']}",
                        'since': now, 'ts': now,
                    })
    # notify on new anomalies (cooldown per key)
    notified = ANOMALY_STATE.setdefault('notified', {})
    for it in items:
        key = f"{it['kind']}:{it['name']}"
        if now - float(notified.get(key) or 0) >= 1800:
            try:
                _notify()(f"📈 تنبيه شذوذ: {it['name']}\n{it['message']}\n{it.get('detail','')}", 'anomaly')
                _log_event()(now, it['name'], it.get('ip','-'), it['kind'])
                notified[key] = now
            except Exception:
                pass
    ANOMALY_STATE['items'] = items[:200]


def check_expiry_monitor(force=False):
    em = (_get_cfg().get('expiry_monitor') or {}) if isinstance(_get_cfg(), dict) else {}
    if not em.get('enabled') and not force:
        return
    now = time.time()
    interval = _as_int(em.get('interval_hours', 12), 12, 1) * 3600
    if not force and now - float(EXPIRY_STATE.get('last') or 0) < interval:
        return
    timeout = _as_int(em.get('timeout', 10), 10, 2)
    warn_days = [int(x) for x in (em.get('warn_days') or [30, 7]) if str(x).strip()]
    if not warn_days: warn_days = [30, 7]
    items = []
    for t in (em.get('targets') or []):
        name = str(t.get('name') or '').strip()
        url = str(t.get('url') or '').strip()
        domain = str(t.get('domain') or '').strip()
        host = domain
        if url:
            try:
                from urllib.parse import urlparse
                host = urlparse(url).hostname or host
            except Exception:
                pass
        if not host and url:
            host = url.replace('https://','').replace('http://','').split('/')[0]
        rec = {'name': name or host, 'host': host, 'url': url, 'domain': domain or host, 'ts': now}
        # SSL
        if url.lower().startswith('https://') or (host and not domain_only_marker(t)):
            try:
                days, exp = _ssl_days_left(host, 443, timeout=timeout)
                rec['ssl_days_left'] = round(days, 2) if days is not None else None
                rec['ssl_expires'] = exp
            except Exception as e:
                rec['ssl_error'] = str(e)[:200]
        # Domain WHOIS
        dom = domain or host
        if dom:
            try:
                days, exp, err = _whois_expiry_days(dom, timeout=timeout)
                rec['domain_days_left'] = round(days, 2) if days is not None else None
                rec['domain_expires'] = exp
                if err:
                    rec['domain_error'] = err
            except Exception as e:
                rec['domain_error'] = str(e)[:200]
        items.append(rec)
        # alerts
        for kind, days_left, exp in (('ssl', rec.get('ssl_days_left'), rec.get('ssl_expires')), ('domain', rec.get('domain_days_left'), rec.get('domain_expires'))):
            if days_left is None:
                continue
            matched = None
            for w in sorted(set(int(x) for x in warn_days), reverse=True):
                if days_left <= w:
                    matched = w
            if matched is not None:
                sev = 'حرج' if days_left <= min(warn_days) else 'تحذير'
                label = 'شهادة SSL' if kind == 'ssl' else 'النطاق'
                msg = f"⚠️ {label} لـ {rec['name']} ({host}) ينتهي خلال {int(days_left)} يوم" + (f" ({exp})" if exp else '')
                nkey = f"{kind}:{host}:{matched}"
                last_n = float((EXPIRY_STATE.get('notified') or {}).get(nkey) or 0)
                if now - last_n >= 86400:
                    try:
                        _notify()(msg, f"{kind}_expiry")
                        _log_event()(now, rec['name'], host or '-', f"{kind}_expiry")
                        EXPIRY_STATE.setdefault('notified', {})[nkey] = now
                    except Exception:
                        pass
                rec['alert'] = {'kind': kind, 'days_left': days_left, 'warn': matched, 'severity': sev, 'message': msg}
                break
    EXPIRY_STATE['last'] = now
    EXPIRY_STATE['items'] = items


def domain_only_marker(t):
    # if user explicitly wants domain only (no url) we still may check ssl if host resolves; keep simple
    return False


def expiry_monitor_status():
    em = (_get_cfg().get('expiry_monitor') or {}) if isinstance(_get_cfg(), dict) else {}
    return {
        'ok': True,
        'enabled': bool(em.get('enabled')),
        'interval_hours': em.get('interval_hours', 12),
        'warn_days': em.get('warn_days', [30, 7]),
        'last': EXPIRY_STATE.get('last'),
        'items': EXPIRY_STATE.get('items') or [],
    }

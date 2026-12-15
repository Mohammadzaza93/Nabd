#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""وكيل نبض (Nabd Agent) — فحص أجهزة + مقاييس الخادم (CPU/RAM/Disk).

يدعم وضعين:
- فحص أجهزة شبكة (TCP ping) وإرسال نتائج up/rtt (مثل السابق)
- جمع مقاييس الخادم المحلي وإرسالها إلى /api/agent/ingest ضمن host_metrics

config.json مثال:
{
  "server": "https://nabd.example.com",
  "token": "AGENT_TOKEN",
  "agent": "branch-1",
  "interval": 30,
  "timeout": 2,
  "collect_host_metrics": true,
  "devices": [{"name": "Router-Branch", "ip": "192.168.10.1"}]
}
"""

import json
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request


VERSION = "2.0.0"


def ping_tcp(ip, timeout=2.0, port=80):
    t0 = time.time()
    try:
        with socket.create_connection((ip, int(port or 80)), timeout=timeout):
            return True, (time.time() - t0) * 1000.0
    except Exception:
        return False, None


def load_config(path):
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def _ctx(insecure=False):
    if not insecure:
        return None
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def post_json(url, token, payload, insecure=False):
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=data, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(req, timeout=20, context=_ctx(insecure)) as r:
        return json.loads(r.read().decode('utf-8', errors='replace'))


def get_json(url, token, insecure=False):
    req = urllib.request.Request(url, method='GET')
    req.add_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(req, timeout=20, context=_ctx(insecure)) as r:
        return json.loads(r.read().decode('utf-8', errors='replace'))


def _run(cmd, timeout=3):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=False)
        out = (p.stdout or '') + ('\n' + p.stderr if p.stderr else '')
        return p.returncode, out.strip()
    except Exception:
        return 1, ''


def _read_float(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            return float(f.read().strip())
    except Exception:
        return None


def _cpu_pct_linux(prev):
    # /proc/stat: user nice system idle iowait irq softirq steal
    try:
        with open('/proc/stat', 'r', encoding='utf-8', errors='ignore') as f:
            line = f.readline()
        if not line.startswith('cpu '):
            return None, prev
        parts = [float(x) for x in line.split()[1:8]]
        total = sum(parts)
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0.0)
        if not prev:
            return None, {'total': total, 'idle': idle}
        dt = total - prev.get('total', 0.0)
        di = idle - prev.get('idle', 0.0)
        if dt <= 0:
            return None, {'total': total, 'idle': idle}
        pct = max(0.0, min(100.0, (1.0 - (di / dt)) * 100.0))
        return round(pct, 1), {'total': total, 'idle': idle}
    except Exception:
        return None, prev


def _mem_linux():
    info = {}
    try:
        with open('/proc/meminfo', 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if ':' in line:
                    k, v = line.split(':', 1)
                    info[k.strip()] = v.strip()
        def kb(key):
            try:
                return float((info.get(key) or '0').split()[0])
            except Exception:
                return 0.0
        total = kb('MemTotal')
        avail = kb('MemAvailable')
        if total <= 0:
            return {}
        used = max(0.0, total - avail)
        pct = (used / total) * 100.0
        return {
            'mem_total_mb': round(total / 1024.0, 1),
            'mem_used_mb': round(used / 1024.0, 1),
            'mem_pct': round(pct, 1),
        }
    except Exception:
        return {}


def _uptime_linux():
    v = _read_float('/proc/uptime')
    return round(v, 0) if v is not None else None


def _load1_linux():
    try:
        with open('/proc/loadavg', 'r', encoding='utf-8', errors='ignore') as f:
            return float(f.read().split()[0])
    except Exception:
        return None


def _disk_any():
    try:
        path = os.environ.get('SystemDrive', 'C:') + '\\' if os.name == 'nt' else '/'
        usage = shutil.disk_usage(path)
        total = usage.total / (1024**3)
        used = usage.used / (1024**3)
        pct = (usage.used / usage.total * 100.0) if usage.total else None
        return {
            'disk_total_gb': round(total, 2),
            'disk_used_gb': round(used, 2),
            'disk_pct': round(pct, 1) if pct is not None else None,
            'disk_path': path,
        }
    except Exception:
        return {}


def _cpu_pct_windows():
    # Use typeperf single sample (available on Windows). Fast fallback to wmic.
    rc, out = _run(['wmic', 'cpu', 'get', 'LoadPercentage', '/value'], timeout=4)
    if rc == 0 and out:
        for line in out.splitlines():
            if line.lower().startswith('loadpercentage='):
                try:
                    return round(float(line.split('=', 1)[1].strip()), 1)
                except Exception:
                    pass
    rc, out = _run(['powershell', '-NoProfile', '-Command',
                    "(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average"], timeout=6)
    if rc == 0 and out:
        try:
            return round(float(out.splitlines()[-1].strip().replace(',', '.')), 1)
        except Exception:
            pass
    return None


def _mem_windows():
    rc, out = _run(['wmic', 'OS', 'get', 'FreePhysicalMemory,TotalVisibleMemorySize', '/value'], timeout=4)
    if rc == 0 and out:
        kv = {}
        for line in out.splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                kv[k.strip().lower()] = v.strip()
        try:
            total_kb = float(kv.get('totalvisiblememorysize') or 0)
            free_kb = float(kv.get('freephysicalmemory') or 0)
            if total_kb > 0:
                used_kb = max(0.0, total_kb - free_kb)
                return {
                    'mem_total_mb': round(total_kb / 1024.0, 1),
                    'mem_used_mb': round(used_kb / 1024.0, 1),
                    'mem_pct': round((used_kb / total_kb) * 100.0, 1),
                }
        except Exception:
            pass
    # PowerShell fallback
    rc, out = _run(['powershell', '-NoProfile', '-Command',
                    "$os=Get-CimInstance Win32_OperatingSystem; $t=$os.TotalVisibleMemorySize; $f=$os.FreePhysicalMemory; Write-Output ($t.ToString()+','+$f.ToString())"], timeout=6)
    if rc == 0 and out:
        try:
            t, f = out.strip().split(',')[:2]
            total_kb = float(t); free_kb = float(f)
            used_kb = max(0.0, total_kb - free_kb)
            return {'mem_total_mb': round(total_kb/1024.0,1), 'mem_used_mb': round(used_kb/1024.0,1), 'mem_pct': round((used_kb/total_kb)*100.0,1)}
        except Exception:
            pass
    return {}


def _uptime_windows():
    rc, out = _run(['powershell', '-NoProfile', '-Command',
                    "(Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime | ForEach-Object { [int]$_.TotalSeconds }"], timeout=6)
    if rc == 0 and out:
        try:
            return float(out.strip().splitlines()[-1])
        except Exception:
            return None
    return None


def collect_host_metrics(prev_cpu_state=None):
    host = socket.gethostname()
    ip = ''
    try:
        # best-effort local IP (no external traffic)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('10.255.255.255', 1))
            ip = s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            ip = ''

    data = {
        'hostname': host,
        'ip': ip,
        'platform': platform.system().lower(),
        'platform_release': platform.release(),
    }
    if os.name == 'nt':
        data['cpu_pct'] = _cpu_pct_windows()
        data.update(_mem_windows())
        data['uptime_sec'] = _uptime_windows()
        data['load1'] = None
        next_state = prev_cpu_state
    else:
        cpu, next_state = _cpu_pct_linux(prev_cpu_state or {})
        data['cpu_pct'] = cpu
        data.update(_mem_linux())
        data['uptime_sec'] = _uptime_linux()
        data['load1'] = _load1_linux()
    data.update(_disk_any())
    # keep payload compact and JSON-safe
    for k in list(data.keys()):
        v = data[k]
        if isinstance(v, float) and (v != v or v in (float('inf'), float('-inf'))):
            data[k] = None
    return data, next_state


def main():
    cfg_path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('NABD_AGENT_CONFIG', 'agent.json')
    cfg = load_config(cfg_path)
    server = str(cfg.get('server') or '').rstrip('/')
    token = str(cfg.get('token') or '')
    agent = str(cfg.get('agent') or socket.gethostname())
    interval = int(cfg.get('interval') or 30)
    timeout = float(cfg.get('timeout') or 2)
    insecure = bool(cfg.get('insecure_tls'))
    devices = cfg.get('devices') or []
    collect_host = bool(cfg.get('collect_host_metrics', True))
    if not server or not token:
        print('server/token required', file=sys.stderr)
        sys.exit(2)

    endpoint = server + '/api/agent/ingest'
    config_endpoint = server + '/api/agent/config?agent=' + urllib.parse.quote(agent)
    print(f'Nabd agent "{agent}" v{VERSION} -> {endpoint} (devices={len(devices)} host_metrics={collect_host})')

    cpu_state = {}
    while True:
        # sync config from central (devices/interval/collect_host_metrics)
        try:
            remote = get_json(config_endpoint, token, insecure=insecure)
            if remote and remote.get('ok'):
                new_devices = remote.get('devices') or []
                if isinstance(new_devices, list):
                    # allow empty list intentionally from server? keep previous if missing key semantics
                    if new_devices or cfg.get('devices'):
                        devices = new_devices
                        cfg['devices'] = new_devices
                if remote.get('interval'):
                    interval = int(remote.get('interval') or interval)
                    cfg['interval'] = interval
                if remote.get('timeout'):
                    timeout = float(remote.get('timeout') or timeout)
                    cfg['timeout'] = timeout
                if 'collect_host_metrics' in remote:
                    collect_host = bool(remote.get('collect_host_metrics'))
                    cfg['collect_host_metrics'] = collect_host
                try:
                    with open(cfg_path, 'w', encoding='utf-8') as f:
                        json.dump(cfg, f, ensure_ascii=False, indent=2)
                except Exception:
                    pass
        except Exception as e:
            print(time.strftime('%H:%M:%S'), 'config sync error:', e, file=sys.stderr)

        results = []
        for d in devices:
            name = str((d or {}).get('name') or '').strip()
            ip = str((d or {}).get('ip') or '').strip()
            if not ip:
                continue
            up, rtt = ping_tcp(ip, timeout=timeout, port=int((d or {}).get('port') or 80))
            results.append({'name': name, 'ip': ip, 'up': up, 'rtt_ms': round(rtt, 1) if rtt is not None else None})

        host_metrics = []
        if collect_host:
            try:
                hm, cpu_state = collect_host_metrics(cpu_state)
                host_metrics = [hm]
            except Exception as e:
                print(time.strftime('%H:%M:%S'), 'host metrics error:', e, file=sys.stderr)

        payload = {
            'agent': agent,
            'version': VERSION,
            'ts': time.time(),
            'hostname': socket.gethostname(),
            'devices': results,
            'host_metrics': host_metrics,
        }
        try:
            res = post_json(endpoint, token, payload, insecure=insecure)
            print(time.strftime('%H:%M:%S'), 'sent', len(results), 'devices;', len(host_metrics), 'host-metrics ok=', res.get('ok'),
                  'updated=', res.get('updated'), 'host_saved=', res.get('host_metrics_saved'))
        except Exception as e:
            print(time.strftime('%H:%M:%S'), 'error:', e, file=sys.stderr)
        time.sleep(max(5, int(interval or 30)))


if __name__ == '__main__':
    main()

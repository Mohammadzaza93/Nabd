#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""وكيل فحص خفيف (Nabd Agent) — يرسل نتائج الفحص إلى خادم نبض المركزي.

مثال config.json:
{
  "server": "https://nabd.example.com",
  "token": "AGENT_TOKEN",
  "agent": "branch-1",
  "interval": 30,
  "timeout": 2,
  "devices": [
    {"name": "Router-Branch", "ip": "192.168.10.1"},
    {"name": "Switch-Branch", "ip": "192.168.10.2"}
  ]
}
"""

import json
import os
import socket
import ssl
import sys
import time
import urllib.request
import urllib.parse


def ping_tcp(ip, timeout=2.0, port=80):
    t0 = time.time()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True, (time.time() - t0) * 1000.0
    except Exception:
        return False, None


def load_config(path):
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def post_json(url, token, payload, insecure=False):
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=data, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('Authorization', 'Bearer ' + token)
    ctx = None
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read().decode('utf-8', errors='replace'))


def get_json(url, token, insecure=False):
    req = urllib.request.Request(url, method='GET')
    req.add_header('Authorization', 'Bearer ' + token)
    ctx = None
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read().decode('utf-8', errors='replace'))


VERSION = "1.0.0"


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
    if not server or not token:
        print('server/token required', file=sys.stderr)
        sys.exit(2)
    endpoint = server + '/api/agent/ingest'
    config_endpoint = server + '/api/agent/config?agent=' + urllib.parse.quote(agent)
    print(f'Nabd agent "{agent}" v{VERSION} -> {endpoint} ({len(devices)} devices)')
    while True:
        # sync config from central (devices/interval)
        try:
            remote = get_json(config_endpoint, token, insecure=insecure)
            if remote and remote.get('ok'):
                new_devices = remote.get('devices') or []
                if isinstance(new_devices, list) and new_devices:
                    devices = new_devices
                    cfg['devices'] = new_devices
                if remote.get('interval'):
                    interval = int(remote.get('interval') or interval)
                    cfg['interval'] = interval
                if remote.get('timeout'):
                    timeout = float(remote.get('timeout') or timeout)
                    cfg['timeout'] = timeout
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
        payload = {'agent': agent, 'version': VERSION, 'ts': time.time(), 'devices': results}
        try:
            res = post_json(endpoint, token, payload, insecure=insecure)
            print(time.strftime('%H:%M:%S'), 'sent', len(results), 'ok=', res.get('ok'), 'updated=', res.get('updated'))
        except Exception as e:
            print(time.strftime('%H:%M:%S'), 'error:', e, file=sys.stderr)
        time.sleep(max(5, interval))


if __name__ == '__main__':
    main()

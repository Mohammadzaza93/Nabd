# -*- coding: utf-8 -*-
"""مراقبة مضيفات SSH: جمع مقاييس CPU/ذاكرة/قرص عبر SSH.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). التبعيات المتغيرة وقت التشغيل
تُحقن عبر configure() كدوال تُقرأ عند كل استدعاء.
"""
import json
import time

from backend.config import _as_int

SSH_MONITOR_STATE = {"last": 0.0, "items": [], "last_error": "",
                     "targets": 0, "running": False}

_DEPS = {}


def configure(*, get_cfg, get_agent_state, db_exec, bump_status,
              safe_name, safe_num):
    _DEPS.update(get_cfg=get_cfg, get_agent_state=get_agent_state,
                 db_exec=db_exec, bump_status=bump_status,
                 safe_name=safe_name, safe_num=safe_num)


def _get_cfg():
    return _DEPS["get_cfg"]()


def _get_agent_state():
    return _DEPS["get_agent_state"]()


def _db_exec():
    return _DEPS["db_exec"]()


def _bump_status():
    return _DEPS["bump_status"]()


def _safe_name():
    return _DEPS["safe_name"]()


def _safe_num():
    return _DEPS["safe_num"]()


def _parse_ssh_metrics_output(text):
    out = {}
    details = {}
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or '=' not in line:
            continue
        k, v = line.split('=', 1)
        k = k.strip().lower()
        v = v.strip()
        if k in ('hostname', 'ip', 'disk_path'):
            out[k] = v[:120]
        elif k in ('uptime_sec',):
            try: out[k] = float(v)
            except Exception: pass
        elif k in ('cpu_pct', 'mem_pct', 'mem_used_mb', 'mem_total_mb', 'disk_pct', 'disk_used_gb', 'disk_total_gb', 'load1'):
            try: out[k] = float(v)
            except Exception: pass
        elif k == 'top':
            procs = []
            for part in v.split(';'):
                part = part.strip()
                if not part:
                    continue
                cols = [x.strip() for x in part.split('|')]
                if not cols:
                    continue
                name = cols[0][:80]
                if not name:
                    continue
                item = {'name': name}
                if len(cols) > 1 and cols[1].isdigit(): item['pid'] = int(cols[1])
                if len(cols) > 2:
                    try: item['cpu_pct'] = float(cols[2])
                    except Exception: pass
                if len(cols) > 3:
                    try: item['mem_pct'] = float(cols[3])
                    except Exception: pass
                procs.append(item)
            details['top_processes'] = procs[:5]
        elif k == 'services':
            svcs = []
            for part in v.split(';'):
                part = part.strip()
                if not part:
                    continue
                cols = [x.strip() for x in part.split('|')]
                if not cols:
                    continue
                nm = cols[0][:120]
                if not nm:
                    continue
                st = (cols[1] if len(cols) > 1 else 'unknown')[:40].lower()
                sub = (cols[2] if len(cols) > 2 else '')[:40].lower()
                svcs.append({'name': nm, 'status': st or 'unknown', 'sub': sub, 'manager': 'systemd'})
            details['services'] = svcs[:20]
    if details:
        out['details'] = details
    return out


def _build_ssh_metrics_command(services):
    svcs = []
    for s in (services or []):
        name = _safe_name()(str(s or '').strip())
        if name:
            svcs.append(name)
    svc_list = ' '.join(svcs)
    lines = [
        "set +e",
        "echo HOSTNAME=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)",
        "IP=$(hostname -I 2>/dev/null | awk '{print $1}')",
        "if [ -z \"$IP\" ]; then IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"src\"){print $(i+1); exit}}'); fi",
        "echo IP=$IP",
        "UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)",
        "echo UPTIME_SEC=${UP:-}",
        "L1=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null)",
        "echo LOAD1=${L1:-}",
        "read cpu user nice system idle iowait irq softirq steal guest guest_nice < /proc/stat 2>/dev/null",
        "total1=$((user+nice+system+idle+iowait+irq+softirq+steal))",
        "idle1=$((idle+iowait))",
        "sleep 1",
        "read cpu2 user2 nice2 system2 idle2 iowait2 irq2 softirq2 steal2 guest2 guest_nice2 < /proc/stat 2>/dev/null",
        "total2=$((user2+nice2+system2+idle2+iowait2+irq2+softirq2+steal2))",
        "idle2=$((idle2+iowait2))",
        "dt=$((total2-total1)); di=$((idle2-idle1))",
        "if [ ${dt:-0} -gt 0 ]; then cpu=$(awk -v dt=\"$dt\" -v di=\"$di\" 'BEGIN{printf \"%.1f\", (1-(di/dt))*100}'); else cpu=''; fi",
        "echo CPU_PCT=${cpu}",
        "mem_total=$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null)",
        "mem_avail=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null)",
        "if [ -n \"$mem_total\" ] && [ -n \"$mem_avail\" ]; then mem_used=$((mem_total-mem_avail)); mem_pct=$(awk -v u=\"$mem_used\" -v t=\"$mem_total\" 'BEGIN{if(t>0) printf \"%.1f\", (u/t)*100}'); echo MEM_TOTAL_MB=$(awk -v t=\"$mem_total\" 'BEGIN{printf \"%.1f\", t/1024}'); echo MEM_USED_MB=$(awk -v u=\"$mem_used\" 'BEGIN{printf \"%.1f\", u/1024}'); echo MEM_PCT=$mem_pct; fi",
        "disk_line=$(df -P -B1 / 2>/dev/null | tail -n 1)",
        "if [ -n \"$disk_line\" ]; then dtotal=$(echo \"$disk_line\" | awk '{print $2}'); dused=$(echo \"$disk_line\" | awk '{print $3}'); dpct=$(echo \"$disk_line\" | awk '{gsub(/%/,\"\",$5); print $5}'); echo DISK_PATH=/; echo DISK_TOTAL_GB=$(awk -v t=\"$dtotal\" 'BEGIN{printf \"%.2f\", t/1024/1024/1024}'); echo DISK_USED_GB=$(awk -v u=\"$dused\" 'BEGIN{printf \"%.2f\", u/1024/1024/1024}'); echo DISK_PCT=$dpct; fi",
        "TOP=$(ps -eo comm=,pid=,%cpu=,%mem= --sort=-%cpu 2>/dev/null | head -n 5 | awk '{name=$1; pid=$2; cpu=$3; mem=$4; gsub(/;/,\",\",name); printf \"%s|%s|%s|%s;\", name,pid,cpu,mem }')",
        "echo TOP=${TOP}",
        "SVCS=\"\"; for s in %s; do st=$(systemctl is-active \"$s\" 2>/dev/null || echo unknown); sub=$(systemctl show \"$s\" -p SubState --value 2>/dev/null || true); SVCS=\"${SVCS}${s}|${st}|${sub};\"; done; echo SERVICES=${SVCS}" % (svc_list,),
    ]
    return "sh -lc '" + "; ".join(l.replace("'", "'\"'\"'") for l in lines) + "'"


def check_ssh_host_metrics(force=False):
    cfg = (_get_cfg().get('ssh_monitor') or {}) if isinstance(_get_cfg(), dict) else {}
    if not cfg.get('enabled'):
        SSH_MONITOR_STATE.update({"last": time.time(), "items": [], "targets": 0, "last_error": "", "running": False})
        return []
    if SSH_MONITOR_STATE.get('running'):
        return SSH_MONITOR_STATE.get('items') or []
    now = time.time()
    interval = _as_int(cfg.get('interval_seconds', 60), 60, 15)
    if not force and now - float(SSH_MONITOR_STATE.get('last') or 0) < interval:
        return SSH_MONITOR_STATE.get('items') or []
    SSH_MONITOR_STATE['running'] = True
    SSH_MONITOR_STATE['last'] = now
    items = []
    targets = (cfg.get('targets') or [])[: _as_int(cfg.get('max_hosts_per_cycle', 20), 20, 1)]
    try:
        from backend.services.ssh_policy import SSHPolicyError, configure_paramiko, resolve_policy
        import paramiko  # type: ignore
    except Exception as e:
        SSH_MONITOR_STATE.update({"items": [], "targets": len(targets), "last_error": f"ssh unavailable: {e}" , "running": False})
        return []
    global_policy = resolve_policy(cfg, default_strict=True)
    for t in targets:
        name = str((t or {}).get('name') or (t or {}).get('host') or 'ssh-host').strip()[:120]
        host = str((t or {}).get('host') or '').strip()
        user = str((t or {}).get('user') or '').strip()
        password = str((t or {}).get('password') or '')
        port = _as_int((t or {}).get('port', 22), 22, 1)
        agent_name = str((t or {}).get('agent') or 'ssh-monitor').strip()[:80] or 'ssh-monitor'
        services = (t or {}).get('services') or []
        rec = {"ts": now, "name": name, "host": host, "ok": False, "detail": "", "agent": agent_name}
        if not host or not user:
            rec['detail'] = 'missing host/user'
            items.append(rec)
            continue
        policy = resolve_policy({
            'user': user,
            'password': password,
            'port': port,
            'timeout': _as_int(cfg.get('timeout', 10), 10, 3),
            'strict_host_key': bool(cfg.get('strict_host_key', True)),
            'known_hosts': str(cfg.get('known_hosts') or ''),
            'allow_insecure_host_key': bool(cfg.get('allow_insecure_host_key', False)),
        }, default_strict=True)
        if not policy.known_hosts:
            policy.known_hosts = global_policy.known_hosts
        client = paramiko.SSHClient()
        try:
            configure_paramiko(client, policy, paramiko)
            client.connect(host, port=policy.port, username=policy.user, password=policy.password,
                           timeout=policy.timeout, auth_timeout=policy.timeout, banner_timeout=policy.timeout,
                           allow_agent=False, look_for_keys=False)
            cmd = _build_ssh_metrics_command(services)
            _stdin, stdout, stderr = client.exec_command(cmd, timeout=policy.timeout + 10)
            out = stdout.read().decode('utf-8', errors='replace')
            err = stderr.read().decode('utf-8', errors='replace')
            exit_status = stdout.channel.recv_exit_status()
            if exit_status != 0 and not out.strip():
                raise RuntimeError((err or f'ssh exit {exit_status}').strip()[:240])
            parsed = _parse_ssh_metrics_output(out)
            details = parsed.get('details') if isinstance(parsed.get('details'), dict) else {}
            details['source'] = 'ssh'
            details['target'] = name
            row = {
                'ts': now,
                'agent': agent_name,
                'hostname': str(parsed.get('hostname') or name)[:120],
                'ip': str(parsed.get('ip') or host)[:64],
                'cpu_pct': _safe_num()(parsed.get('cpu_pct'), 0, 100),
                'mem_pct': _safe_num()(parsed.get('mem_pct'), 0, 100),
                'mem_used_mb': _safe_num()(parsed.get('mem_used_mb'), 0, 10**9),
                'mem_total_mb': _safe_num()(parsed.get('mem_total_mb'), 0, 10**9),
                'disk_pct': _safe_num()(parsed.get('disk_pct'), 0, 100),
                'disk_used_gb': _safe_num()(parsed.get('disk_used_gb'), 0, 10**9),
                'disk_total_gb': _safe_num()(parsed.get('disk_total_gb'), 0, 10**9),
                'uptime_sec': _safe_num()(parsed.get('uptime_sec'), 0, 10**12),
                'load1': _safe_num()(parsed.get('load1'), 0, 10**6),
                'details': details,
            }
            _db_exec()(
                "INSERT INTO agent_host_metrics(ts,agent,hostname,ip,cpu_pct,mem_pct,mem_used_mb,mem_total_mb,disk_pct,disk_used_gb,disk_total_gb,uptime_sec,load1,details) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (row['ts'], row['agent'], row['hostname'], row['ip'], row['cpu_pct'], row['mem_pct'], row['mem_used_mb'], row['mem_total_mb'], row['disk_pct'], row['disk_used_gb'], row['disk_total_gb'], row['uptime_sec'], row['load1'], json.dumps(row['details'], ensure_ascii=False))
            )
            prev = (_get_agent_state().get('agents') or {}).get(agent_name) or {}
            latest = dict(prev.get('host_metrics_latest') or {}) if isinstance(prev.get('host_metrics_latest'), dict) else {}
            latest[(row['hostname'] or row['ip']).lower()] = row
            _get_agent_state().setdefault('agents', {})[agent_name] = {
                **prev,
                'name': agent_name,
                'last_seen': now,
                'remote_addr': host,
                'version': prev.get('version') or 'ssh-monitor',
                'host_metrics_latest': latest,
                'host_metrics_at': now,
                'host_metrics_count': int(prev.get('host_metrics_count') or 0) + 1,
            }
            rec['ok'] = True
            rec['detail'] = f"cpu={row.get('cpu_pct')} mem={row.get('mem_pct')} disk={row.get('disk_pct')}"
        except SSHPolicyError as e:
            rec['detail'] = f'ssh policy: {str(e)[:180]}'
        except Exception as e:
            rec['detail'] = str(e)[:200]
        finally:
            try:
                client.close()
            except Exception:
                pass
        items.append(rec)
    SSH_MONITOR_STATE.update({"items": items[-100:], "targets": len(targets), "last_error": "", "running": False})
    try:
        _bump_status()()
    except Exception:
        pass
    return items


def ssh_monitor_status():
    cfg = (_get_cfg().get('ssh_monitor') or {}) if isinstance(_get_cfg(), dict) else {}
    return {
        'ok': True,
        'enabled': bool(cfg.get('enabled')),
        'interval_seconds': _as_int(cfg.get('interval_seconds', 60), 60, 15),
        'last': SSH_MONITOR_STATE.get('last'),
        'running': bool(SSH_MONITOR_STATE.get('running')),
        'targets': SSH_MONITOR_STATE.get('targets', 0),
        'last_error': SSH_MONITOR_STATE.get('last_error', ''),
        'items': SSH_MONITOR_STATE.get('items') or [],
    }

# -*- coding: utf-8 -*-
"""أدوات تشخيص سريعة لكل جهاز: Traceroute، فحص المنافذ، وإعادة التشغيل عن بُعد.

هذه الطبقة لا تعرف Flask: تستقبل جهازاً (dict) وإعدادات، وتعيد نتائج جاهزة
للعرض. كل الأوامر تُبنى كقوائم معاملات (بلا shell) والعنوان يُتحقق منه أولاً،
حتى لا يمكن تمرير أي أمر عشوائي من الواجهة.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

DEFAULT_PORTS = (
    21, 22, 23, 25, 53, 80, 139, 443, 445, 554, 631,
    3389, 8000, 8080, 8291, 8728, 9100,
)

PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 139: "NetBIOS", 443: "HTTPS", 445: "SMB", 554: "RTSP",
    631: "IPP", 3389: "RDP", 8000: "Hikvision", 8080: "HTTP-Alt",
    8291: "Winbox", 8728: "RouterOS API", 9100: "Printer",
}

MAX_TRACE_HOPS = 20
MAX_PORT_TARGETS = 64
MAX_OUTPUT = 20000

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RTT_RE = re.compile(r"(?:<\s*)?(\d+(?:[.,]\d+)?)\s*ms", re.I)
_HOP_RE = re.compile(r"^(\d{1,2})\b")

_REBOOT_AT: dict[str, float] = {}
_REBOOT_LOCK = threading.Lock()


class ToolError(Exception):
    """خطأ متوقع في أداة تشخيص (يُعرض للمستخدم كما هو)."""


def valid_target_ip(value):
    """يعيد عنوان IPv4 قانوني أو None. يمنع تمرير أي نص للأوامر."""
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast:
        return None
    return str(ip)


def parse_traceroute(text):
    """يحلّل خرج tracert (Windows) أو traceroute (Unix) إلى قفزات."""
    hops = {}
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        match = _HOP_RE.match(line)
        if not match:
            continue
        number = int(match.group(1))
        if number < 1 or number > MAX_TRACE_HOPS:
            continue
        ip_match = _IP_RE.search(line)
        rtts = [float(x.replace(",", ".")) for x in _RTT_RE.findall(line)]
        ip = ip_match.group(0) if ip_match else None
        if ip and not valid_target_ip(ip):
            ip = None
        hops[number] = {
            "hop": number,
            "ip": ip,
            "rtt_ms": round(min(rtts), 1) if rtts else None,
            "timeout": ip is None,
        }
    return [hops[n] for n in sorted(hops)]


def traceroute(ip, timeout=30.0, max_hops=MAX_TRACE_HOPS):
    """يشغّل traceroute على الخادم ويعيد قائمة القفزات ونقطة التوقف."""
    target = valid_target_ip(ip)
    if not target:
        raise ToolError("عنوان IP غير صالح لهذا الجهاز")
    if os.name == "nt":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "900", target]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-q", "1",
               "-w", "2", target]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, errors="replace",
            timeout=timeout, check=False, creationflags=flags,
        )
    except FileNotFoundError as e:
        raise ToolError("أداة traceroute غير مثبتة على الخادم") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError("انتهت مهلة تتبع المسار (30 ثانية)") from e
    output = ((proc.stdout or "") + "\n" + (proc.stderr or ""))[:MAX_OUTPUT]
    hops = parse_traceroute(output)
    reached = bool(hops and hops[-1]["ip"] == target)
    stopped_at = None
    if not reached:
        for hop in hops:
            if hop["timeout"]:
                stopped_at = hop["hop"]
                break
        if stopped_at is None and hops:
            stopped_at = min(hops[-1]["hop"] + 1, max_hops)
    return {
        "target": target,
        "hops": hops,
        "reached": reached,
        "stopped_at": stopped_at,
        "exit_code": proc.returncode,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
    }


def probe_ports(ip, ports=None, timeout=0.7):
    """يفحص منافذ TCP سريعة ويعيد حالة كل منفذ (مفتوح/مغلق) لا المفتوحة فقط."""
    target = valid_target_ip(ip)
    if not target:
        raise ToolError("عنوان IP غير صالح لهذا الجهاز")
    wanted = []
    for value in (ports or DEFAULT_PORTS):
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535 and port not in wanted:
            wanted.append(port)
    if not wanted:
        raise ToolError("لا توجد منافذ صالحة للفحص")
    wanted = wanted[:MAX_PORT_TARGETS]

    def one(port):
        started = time.perf_counter()
        opened = False
        try:
            with socket.create_connection((target, port), timeout=timeout):
                opened = True
        except OSError:
            opened = False
        return {
            "port": port,
            "service": PORT_SERVICES.get(port, ""),
            "open": opened,
            "ms": round((time.perf_counter() - started) * 1000, 1),
        }

    with ThreadPoolExecutor(max_workers=min(24, len(wanted))) as pool:
        rows = list(pool.map(one, wanted))
    return {
        "target": target,
        "ports": rows,
        "open": [row["port"] for row in rows if row["open"]],
    }


# ---------------------------------------------------------------- إعادة التشغيل
def _truthy(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def _to_int(value, default, minimum=0):
    try:
        return max(minimum, int(value))
    except (TypeError, ValueError):
        return default


def _to_float(value, default, minimum=0.1):
    try:
        return max(minimum, float(value))
    except (TypeError, ValueError):
        return default


def reboot_options(cfg):
    """يقرأ إعدادات إعادة التشغيل مع السماح بتجاوزها عبر متغيرات البيئة."""
    raw = dict((cfg or {}).get("remote_reboot") or {})
    env = os.environ
    methods = [str(m).strip().lower() for m in (raw.get("methods") or ["snmp", "ssh"])]
    methods = [m for m in ("snmp", "ssh") if m in methods]

    snmp = dict(raw.get("snmp") or {})
    snmp["community"] = (env.get("NABD_REBOOT_SNMP_COMMUNITY")
                         or str(snmp.get("community") or "")).strip()
    snmp["oid"] = (env.get("NABD_REBOOT_SNMP_OID")
                   or str(snmp.get("oid") or "")).strip().strip(".")
    snmp["value"] = _to_int(snmp.get("value", 1), 1)
    snmp["port"] = _to_int(snmp.get("port", 161), 161, 1)
    snmp["timeout"] = _to_float(snmp.get("timeout", 2.0), 2.0, 0.2)
    snmp["retries"] = _to_int(snmp.get("retries", 1), 1, 0)
    kind_oids = snmp.get("kind_oids") or {}
    snmp["kind_oids"] = {
        str(k).strip().lower(): str(v).strip().strip(".")
        for k, v in kind_oids.items() if str(v).strip()
    }

    ssh = dict(raw.get("ssh") or {})
    ssh["port"] = _to_int(env.get("NABD_REBOOT_SSH_PORT") or ssh.get("port", 22), 22, 1)
    ssh["user"] = (env.get("NABD_REBOOT_SSH_USER")
                   or str(ssh.get("user") or "")).strip()
    ssh["password"] = env.get("NABD_REBOOT_SSH_PASSWORD") or str(ssh.get("password") or "")
    ssh["command"] = (env.get("NABD_REBOOT_SSH_COMMAND")
                      or str(ssh.get("command") or "reboot")).strip()
    ssh["timeout"] = _to_float(ssh.get("timeout", 6.0), 6.0, 1.0)
    ssh["strict_host_key"] = _truthy(ssh.get("strict_host_key"), True)
    ssh["known_hosts"] = str(ssh.get("known_hosts") or "").strip()
    ssh["allow_insecure_host_key"] = _truthy(ssh.get("allow_insecure_host_key"), False)

    return {
        "enabled": _truthy(env.get("NABD_REBOOT_ENABLED"), _truthy(raw.get("enabled"))),
        "methods": methods,
        "cooldown_seconds": _to_int(raw.get("cooldown_seconds", 120), 120, 0),
        "snmp": snmp,
        "ssh": ssh,
    }


def _paramiko_available():
    return importlib.util.find_spec("paramiko") is not None


def method_status(opts):
    """يعيد {method: سبب عدم الإتاحة}؛ الطريقة المتاحة سببها نص فارغ."""
    status = {}
    if "snmp" in opts["methods"]:
        snmp = opts["snmp"]
        if not snmp.get("community"):
            status["snmp"] = "لم تُضبط كلمة مجتمع الكتابة (SNMP write community)"
        elif not (snmp.get("oid") or snmp.get("kind_oids")):
            status["snmp"] = "لم يُضبط OID إعادة التشغيل"
        else:
            status["snmp"] = ""
    if "ssh" in opts["methods"]:
        ssh = opts["ssh"]
        if not _paramiko_available():
            status["ssh"] = "مكتبة paramiko غير مثبتة على الخادم"
        elif not ssh.get("user") or not ssh.get("password"):
            status["ssh"] = "لم تُضبط بيانات مستخدم SSH"
        elif not ssh.get("command"):
            status["ssh"] = "لم يُضبط أمر إعادة التشغيل"
        else:
            status["ssh"] = ""
    return status


def available_methods(opts):
    if not opts.get("enabled"):
        return []
    return [m for m, reason in method_status(opts).items() if not reason]


def _reboot_oid(device, opts):
    snmp = opts["snmp"]
    kind = str((device or {}).get("kind") or "").strip().lower()
    per_device = str((device or {}).get("reboot_oid") or "").strip().strip(".")
    return per_device or snmp["kind_oids"].get(kind) or snmp.get("oid") or ""


def perform_reboot(device, method, opts, snmp_client_cls=None):
    """ينفّذ إعادة تشغيل واحدة. يرفع ToolError برسالة عربية واضحة عند الفشل."""
    if not opts.get("enabled"):
        raise ToolError("إعادة التشغيل عن بُعد غير مفعّلة في الإعدادات")
    method = str(method or "").strip().lower()
    if method not in opts.get("methods", []):
        raise ToolError("طريقة إعادة التشغيل غير مسموحة")
    target = valid_target_ip((device or {}).get("ip"))
    if not target:
        raise ToolError("عنوان IP غير صالح لهذا الجهاز")
    status = method_status(opts).get(method, "")
    if status:
        raise ToolError(status)

    if method == "snmp":
        oid = _reboot_oid(device, opts)
        if not oid:
            raise ToolError("لم يُضبط OID إعادة التشغيل لهذا النوع من الأجهزة")
        client_cls = snmp_client_cls
        if client_cls is None:
            from snmp import SNMPClient as client_cls  # lazy import
        snmp = opts["snmp"]
        client = client_cls(
            target, snmp["community"], port=snmp["port"],
            timeout=snmp["timeout"], retries=snmp["retries"],
        )
        try:
            client.set(oid, int(snmp["value"]))
        except Exception as e:
            raise ToolError("فشل SNMP SET: " + str(e)[:180]) from e
        finally:
            try:
                client.close()
            except Exception:
                pass
        return {"method": "snmp", "target": target, "oid": oid,
                "message": "أُرسل أمر إعادة التشغيل عبر SNMP."}

    ssh = opts["ssh"]
    try:
        import paramiko
    except ImportError:
        raise ToolError("مكتبة paramiko غير مثبتة على الخادم") from None
    from backend.services.ssh_policy import (
        SSHPolicyError, configure_paramiko, resolve_policy,
    )
    client = paramiko.SSHClient()
    try:
        policy = resolve_policy(ssh)
        try:
            configure_paramiko(client, policy, paramiko, load_system=True)
        except SSHPolicyError as e:
            raise ToolError("سياسة SSH غير آمنة: " + str(e)[:180]) from e
        client.connect(
            target, port=ssh["port"], username=ssh["user"],
            password=ssh["password"], timeout=ssh["timeout"],
            allow_agent=False, look_for_keys=False,
            banner_timeout=ssh["timeout"], auth_timeout=ssh["timeout"],
        )
        _stdin, _stdout, _stderr = client.exec_command(
            ssh["command"], timeout=ssh["timeout"])
        code = _stdout.channel.recv_exit_status()
        if code not in (0, -1, None):
            raise ToolError(f"أمر SSH أعاد رمز خطأ ({code})")
    except ToolError:
        raise
    except Exception as e:
        raise ToolError("فشل اتصال SSH: " + str(e)[:180]) from e
    finally:
        try:
            client.close()
        except Exception:
            pass
    return {"method": "ssh", "target": target,
            "message": "أُرسل أمر إعادة التشغيل عبر SSH."}


# ---------------------------------------------------------------- منع التكرار
def cooldown_remaining(name, seconds, now=None):
    if seconds <= 0:
        return 0
    now = time.time() if now is None else now
    with _REBOOT_LOCK:
        last = _REBOOT_AT.get(str(name)) or 0.0
    remaining = seconds - (now - last)
    return max(0, int(remaining + 0.999))


def mark_reboot(name, now=None):
    now = time.time() if now is None else now
    with _REBOOT_LOCK:
        _REBOOT_AT[str(name)] = now


def reset_reboot_state():
    with _REBOOT_LOCK:
        _REBOOT_AT.clear()


# ---------------------------------------------------------------- Live path diagnostics (MTR/pathping-like)
_PATH_JOBS: dict[str, dict] = {}
_PATH_LOCK = threading.Lock()
_PATH_JOB_TTL = 300.0


def _cleanup_path_jobs(now=None):
    now = time.time() if now is None else now
    with _PATH_LOCK:
        stale = [k for k, v in _PATH_JOBS.items() if now - float(v.get('updated_at') or v.get('started_at') or now) > _PATH_JOB_TTL]
        for k in stale:
            _PATH_JOBS.pop(k, None)


def start_pathdiag(ip, *, count=10, max_hops=MAX_TRACE_HOPS):
    # Start async live path diagnostics job. Returns job id.
    target = valid_target_ip(ip)
    if not target:
        raise ToolError("عنوان IP غير صالح لهذا الجهاز")
    count = max(1, min(int(count or 10), 20))
    max_hops = max(1, min(int(max_hops or MAX_TRACE_HOPS), 30))
    _cleanup_path_jobs()
    job_id = f"pd_{int(time.time()*1000)}_{os.getpid()}_{len(_PATH_JOBS)+1}"
    job = {
        'id': job_id,
        'target': target,
        'status': 'running',
        'started_at': time.time(),
        'updated_at': time.time(),
        'count': count,
        'max_hops': max_hops,
        'hops': [],
        'error': '',
        'reached': False,
    }
    with _PATH_LOCK:
        _PATH_JOBS[job_id] = job
    t = threading.Thread(target=_run_pathdiag_job, args=(job_id,), daemon=True, name=f"nabd-pathdiag-{job_id[-6:]}")
    t.start()
    return job_id


def get_pathdiag(job_id):
    _cleanup_path_jobs()
    with _PATH_LOCK:
        job = _PATH_JOBS.get(str(job_id or '').strip())
        if not job:
            return None
        return {
            'id': job['id'], 'target': job['target'], 'status': job['status'],
            'started_at': job['started_at'], 'updated_at': job['updated_at'],
            'count': job['count'], 'max_hops': job['max_hops'],
            'reached': job.get('reached', False), 'error': job.get('error', ''),
            'hops': [dict(h) for h in (job.get('hops') or [])],
        }


def _path_job_update(job_id, **fields):
    with _PATH_LOCK:
        job = _PATH_JOBS.get(job_id)
        if not job:
            return None
        job.update(fields)
        job['updated_at'] = time.time()
        return job


def _ping_once_ms(ip, timeout_ms=900):
    ip = valid_target_ip(ip)
    if not ip:
        return None
    if os.name == 'nt':
        cmd = ['ping', '-n', '1', '-w', str(int(timeout_ms)), ip]
    else:
        w = max(1, int((timeout_ms + 999) / 1000))
        cmd = ['ping', '-n', '-c', '1', '-W', str(w), ip]
    flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors='replace',
                              timeout=max(2.0, timeout_ms / 1000.0 + 1.5), check=False,
                              creationflags=flags)
    except Exception:
        return None
    out = ((proc.stdout or '') + '\n' + (proc.stderr or ''))
    m = _RTT_RE.search(out)
    if proc.returncode == 0 and m:
        return round(float(m.group(1).replace(',', '.')), 1)
    low = out.lower().replace(' ', '')
    if proc.returncode == 0 and ('<1ms' in low):
        return 0.5
    return None


def _probe_hop_packets(job_id, hop_index, ip, count):
    for _ in range(count):
        with _PATH_LOCK:
            job = _PATH_JOBS.get(job_id)
            if not job or job.get('status') != 'running':
                return
            hops = job.get('hops') or []
            if hop_index >= len(hops):
                return
            h = dict(hops[hop_index])
        rtt = _ping_once_ms(ip, timeout_ms=900)
        h['sent'] = int(h.get('sent') or 0) + 1
        hist = list(h.get('history') or [])
        if rtt is None:
            h['last_ms'] = None
            hist.append(None)
        else:
            h['received'] = int(h.get('received') or 0) + 1
            h['last_ms'] = rtt
            vals = [v for v in hist if isinstance(v, (int, float))] + [rtt]
            h['min_ms'] = round(min(vals), 1)
            h['max_ms'] = round(max(vals), 1)
            h['avg_ms'] = round(sum(vals) / len(vals), 1)
            hist.append(rtt)
        h['history'] = hist[-50:]
        sent = h['sent']
        lost = sent - int(h.get('received') or 0)
        h['lost_pct'] = round((lost / sent) * 100, 1) if sent else 0.0
        with _PATH_LOCK:
            job = _PATH_JOBS.get(job_id)
            if not job or job.get('status') != 'running':
                return
            hops = job.get('hops') or []
            if hop_index < len(hops):
                hops[hop_index] = h
                job['hops'] = hops
                job['updated_at'] = time.time()
        time.sleep(0.15)


def _run_pathdiag_job(job_id):
    try:
        with _PATH_LOCK:
            job = _PATH_JOBS.get(job_id)
            if not job:
                return
            target = job['target']
            count = int(job.get('count') or 10)
            max_hops = int(job.get('max_hops') or MAX_TRACE_HOPS)

        trace = traceroute(target, timeout=45.0, max_hops=max_hops)
        hops_raw = trace.get('hops') or []
        display = []
        for h in hops_raw:
            ip = h.get('ip')
            display.append({
                'hop': h.get('hop'),
                'ip': ip,
                'sent': 0, 'received': 0, 'lost_pct': 0.0,
                'last_ms': None, 'min_ms': None, 'avg_ms': None, 'max_ms': None,
                'history': [], 'done': False, 'timeout_hop': bool(h.get('timeout')),
            })
        with _PATH_LOCK:
            job = _PATH_JOBS.get(job_id)
            if not job:
                return
            job['hops'] = display
            job['reached'] = bool(trace.get('reached'))
            job['updated_at'] = time.time()

        threads = []
        for idx, h in enumerate(display):
            ip = h.get('ip')
            if not ip:
                with _PATH_LOCK:
                    job = _PATH_JOBS.get(job_id)
                    if job and idx < len(job.get('hops') or []):
                        hh = dict(job['hops'][idx])
                        hh['sent'] = count
                        hh['received'] = 0
                        hh['lost_pct'] = 100.0
                        hh['done'] = True
                        job['hops'][idx] = hh
                        job['updated_at'] = time.time()
                continue
            th = threading.Thread(target=_probe_hop_packets, args=(job_id, idx, ip, count), daemon=True)
            th.start()
            threads.append((idx, th))

        for idx, th in threads:
            th.join(timeout=max(30, count * 3))
            with _PATH_LOCK:
                job = _PATH_JOBS.get(job_id)
                if job and idx < len(job.get('hops') or []):
                    hh = dict(job['hops'][idx])
                    hh['done'] = True
                    if hh.get('sent', 0) > 0 and hh.get('received', 0) == 0:
                        hh['lost_pct'] = 100.0
                    job['hops'][idx] = hh
                    job['updated_at'] = time.time()

        with _PATH_LOCK:
            job = _PATH_JOBS.get(job_id)
            if not job:
                return
            for i, hh in enumerate(job.get('hops') or []):
                if not hh.get('done'):
                    hh = dict(hh)
                    hh['done'] = True
                    if hh.get('sent', 0) == 0 and hh.get('timeout_hop'):
                        hh['sent'] = count
                        hh['lost_pct'] = 100.0
                    job['hops'][i] = hh
            job['status'] = 'done'
            job['updated_at'] = time.time()
    except Exception as e:
        _path_job_update(job_id, status='error', error=str(e)[:300])


def wake_on_lan(mac, *, broadcast='255.255.255.255', port=9):
    # Send Wake-on-LAN magic packet. Returns dict.
    raw = str(mac or '').strip().lower().replace('-', ':')
    import re
    m = re.fullmatch(r'([0-9a-f]{2}:){5}[0-9a-f]{2}', raw)
    if not m:
        bare = re.sub(r'[^0-9a-f]', '', raw)
        if len(bare) != 12:
            raise ToolError("عنوان MAC غير صالح")
        raw = ':'.join(bare[i:i+2] for i in range(0,12,2))
    mac_bytes = bytes(int(x,16) for x in raw.split(':'))
    packet = b'\xff' * 6 + mac_bytes * 16
    targets = []
    b = str(broadcast or '255.255.255.255').strip() or '255.255.255.255'
    targets.append((b, int(port or 9)))
    if int(port or 9) != 7:
        targets.append((b, 7))
    sent = 0
    last_err = None
    for host, pno in targets:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(packet, (host, pno))
            sock.close()
            sent += 1
        except Exception as e:
            last_err = e
    if sent == 0:
        raise ToolError("تعذر إرسال حزمة WoL: " + str(last_err)[:180])
    return {"ok": True, "mac": raw, "sent": sent, "broadcast": b, "ports": [9, 7]}


def voice_quality_probe(ip, *, count=30, timeout_ms=1000):
    # Burst probe for jitter/loss/MOS estimation.
    target = valid_target_ip(ip)
    if not target:
        raise ToolError("عنوان IP غير صالح لهذا الجهاز")
    count = max(10, min(int(count or 30), 60))
    timeout_ms = max(200, min(int(timeout_ms or 1000), 3000))
    if os.name == 'nt':
        cmd = ['ping', '-n', str(count), '-w', str(timeout_ms), target]
    else:
        # Linux ping: -c count, -i interval, -W timeout seconds
        cmd = ['ping', '-n', '-c', str(count), '-i', '0.2', '-W', str(max(1, int((timeout_ms+999)/1000))), target]
    flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0
    started = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors='replace',
                              timeout=max(20.0, count * (timeout_ms/1000.0 + 0.5)), check=False,
                              creationflags=flags)
    except FileNotFoundError as e:
        raise ToolError("أداة ping غير متاحة على الخادم") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError("انتهت مهلة فحص جودة الاتصال") from e
    out = ((proc.stdout or '') + '\n' + (proc.stderr or ''))
    rtts = []
    lost = 0
    sent = 0
    for line in out.splitlines():
        line_s = line.strip()
        low = line_s.lower().replace(' ', '')
        if not line_s:
            continue
        # Windows: Reply from ... time=1ms / time<1ms
        if ('replyfrom' in low or 'bytesfrom' in low) and ('time' in low or 'time<' in low):
            sent += 1
            m = _RTT_RE.search(line_s)
            if m:
                rtts.append(float(m.group(1).replace(',', '.')))
            elif '<1ms' in low:
                rtts.append(0.5)
            else:
                # replied but no time parsed
                rtts.append(0.0)
        elif ('requesttimedout' in low) or ('timedout' in low) or ('destinationhostunreachable' in low) or ('unreachable' in low and 'reply' not in low):
            sent += 1
            lost += 1
    # fallback to summary
    if sent == 0:
        ms = re.search(r'Sent\s*=\s*(\d+)', out, re.I)
        mr = re.search(r'Received\s*=\s*(\d+)', out, re.I)
        ml = re.search(r'Lost\s*=\s*(\d+)', out, re.I)
        if ms:
            sent = int(ms.group(1))
        else:
            sent = count
        if mr:
            recv = int(mr.group(1))
            lost = max(0, sent - recv)
        elif ml:
            lost = int(ml.group(1))
        # Linux summary: "10 packets transmitted, 8 received, 20% packet loss, time 9012ms"
        ml2 = re.search(r'(\d+)\s+packets?\s+transmitted\s*,\s*(\d+)\s+(?:packets?\s+)?received', out, re.I)
        if ml2:
            sent = int(ml2.group(1))
            recv = int(ml2.group(2))
            lost = max(0, sent - recv)
    # if we saw replies but no explicit loss lines, infer
    if sent == 0:
        sent = count
    received = len(rtts)
    if received + lost < sent:
        lost = max(lost, sent - received)
    if received > sent:
        sent = received
    loss_pct = round((lost / sent) * 100, 2) if sent else 100.0

    avg_ms = round(sum(rtts) / len(rtts), 2) if rtts else None
    min_ms = round(min(rtts), 2) if rtts else None
    max_ms = round(max(rtts), 2) if rtts else None
    # fallback parse summary min/max/avg when per-packet parse failed (localized ping output)
    if avg_ms is None:
        mavg = re.search(r'Average\s*=\s*(\d+(?:[\.,]\d+)?)', out, re.I)
        mmin = re.search(r'Minimum\s*=\s*(\d+(?:[\.,]\d+)?)', out, re.I)
        mmax = re.search(r'Maximum\s*=\s*(\d+(?:[\.,]\d+)?)', out, re.I)
        if mavg:
            avg_ms = float(mavg.group(1).replace(',', '.'))
        if mmin:
            min_ms = float(mmin.group(1).replace(',', '.'))
        if mmax:
            max_ms = float(mmax.group(1).replace(',', '.'))
        # Linux: rtt min/avg/max/mdev = 10.1/12.2/14.3/1.1 ms
        mlinux = re.search(r'=\s*(\d+(?:[\.,]\d+)?)/(\d+(?:[\.,]\d+)?)/(\d+(?:[\.,]\d+)?)/(\d+(?:[\.,]\d+)?)\s*ms', out, re.I)
        if mlinux:
            min_ms = float(mlinux.group(1).replace(',', '.'))
            avg_ms = float(mlinux.group(2).replace(',', '.'))
            max_ms = float(mlinux.group(3).replace(',', '.'))
        # If still no avg but we have loss summary, keep None
    # jitter: mean absolute difference of consecutive samples (RFC3550-like)
    jitter_ms = None
    if len(rtts) >= 2:
        diffs = [abs(rtts[i] - rtts[i-1]) for i in range(1, len(rtts))]
        jitter_ms = round(sum(diffs) / len(diffs), 2)
    elif len(rtts) == 1:
        jitter_ms = 0.0

    # MOS estimate (simplified E-model / CQE approximation)
    mos = None
    rating = 'unknown'
    if avg_ms is not None:
        effective_latency = avg_ms + (jitter_ms or 0.0) * 2 + 10.0
        # R factor simplified
        r = 93.2 - (effective_latency / 40.0)
        r = r - (loss_pct * 2.5)
        r = max(0.0, min(100.0, r))
        mos = 1.0 + 0.035 * r + (r * (r - 60.0) * (100.0 - r) * 0.000007)
        mos = round(max(1.0, min(4.5, mos)), 2)
        if mos >= 4.0:
            rating = 'excellent'
        elif mos >= 3.6:
            rating = 'good'
        elif mos >= 3.1:
            rating = 'fair'
        elif mos >= 2.6:
            rating = 'poor'
        else:
            rating = 'bad'
    else:
        mos = 1.0
        rating = 'bad'

    return {
        'target': target,
        'sent': sent,
        'received': received,
        'lost': lost,
        'loss_pct': loss_pct,
        'min_ms': min_ms,
        'avg_ms': avg_ms,
        'max_ms': max_ms,
        'jitter_ms': jitter_ms,
        'mos': mos,
        'rating': rating,
        'elapsed_ms': round((time.perf_counter() - started) * 1000, 1),
        'samples': len(rtts),
    }

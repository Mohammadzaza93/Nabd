# -*- coding: utf-8 -*-
"""فحوصات جودة الخدمة (HTTP/DNS/قواعد بيانات/بريد) وتنبيهاتها.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). التبعيات المتغيرة وقت التشغيل
تُحقن عبر configure() كدوال تُقرأ عند كل استدعاء.
"""
import json
import os
import re
import shutil
import socket
import subprocess
import time

import requests

from backend.config import _as_int, _as_range

_DEPS = {}


def configure(*, get_cfg, notify, db_exec, log_event, helpers=None):
    _DEPS.update(get_cfg=get_cfg, notify=notify, db_exec=db_exec,
                 log_event=log_event, helpers=helpers or {})


def _helper(name):
    return _DEPS.get("helpers", {}).get(name) or globals()[name]


def _get_cfg():
    return _DEPS["get_cfg"]()


def _notify():
    return _DEPS["notify"]()


def _db_exec():
    return _DEPS["db_exec"]()


def _log_event():
    return _DEPS["log_event"]()


SERVICE_QUALITY_STATE = {"last": 0.0, "items": []}


def _http_check(url, timeout=5):
    started = time.time()
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True,
                         headers={"User-Agent": "Nabd-Monitor/2.7"})
        ms = round((time.time() - started) * 1000, 1)
        ok = 200 <= int(r.status_code) < 400
        return ok, ms, int(r.status_code), ""
    except Exception as e:
        ms = round((time.time() - started) * 1000, 1)
        return False, ms, 0, str(e)[:200]


def _probe_host_loss_jitter(host, count=4, timeout=1.0, port=53):
    """قياس فقدان الحزم والتذبذب عبر TCP connect متكرر (مناسب لخوادم DNS/إنترنت)."""
    rtts = []
    lost = 0
    for _ in range(max(1, count)):
        t0 = time.time()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                rtts.append((time.time() - t0) * 1000)
        except Exception:
            # جرّب منفذاً بديلاً شائعاً قبل اعتبارها خسارة
            try:
                with socket.create_connection((host, 443), timeout=timeout):
                    rtts.append((time.time() - t0) * 1000)
            except Exception:
                lost += 1
    total = max(1, count)
    loss_pct = round((lost / total) * 100, 1)
    avg = round(sum(rtts) / len(rtts), 1) if rtts else None
    jitter = 0.0
    if len(rtts) > 1:
        jitter = round(sum(abs(rtts[i] - rtts[i-1]) for i in range(1, len(rtts))) / (len(rtts)-1), 1)
    return (len(rtts) > 0), avg, loss_pct, jitter


def _http_fetch_text(url, timeout=5, max_bytes=65536, method="GET"):
    t0 = time.time()
    status = None
    body = ""
    err = ""
    try:
        verb = str(method or "GET").strip().upper()
        if verb not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
            verb = "GET"
        r = requests.request(verb, url, timeout=timeout, allow_redirects=True,
                             headers={"User-Agent": "Nabd-Monitor/2.7"}, stream=True)
        status = int(getattr(r, "status_code", 0) or 0)
        raw = b""
        try:
            for chunk in r.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                raw += chunk
                if len(raw) >= max_bytes:
                    raw = raw[:max_bytes]
                    break
        finally:
            try:
                r.close()
            except Exception:
                pass
        charset = getattr(r, "encoding", None) or "utf-8"
        try:
            body = raw.decode(charset, errors="replace")
        except Exception:
            body = raw.decode("utf-8", errors="replace")
    except Exception as e:
        err = str(e)[:160]
        ms = round((time.time() - t0) * 1000, 1)
        return status, body, ms, err
    ms = round((time.time() - t0) * 1000, 1)
    return status, body, ms, err


def _redis_ping(host, port=6379, timeout=3):
    t0 = time.time()
    detail = ""
    ok = False
    try:
        with socket.create_connection((host, int(port or 6379)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            data = b""
            while b"\n" not in data and len(data) < 256:
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
        txt = data.decode("utf-8", errors="replace").strip()
        if txt.startswith("+PONG"):
            ok = True
            detail = "PONG"
        elif txt.startswith("-NOAUTH"):
            # server is reachable and is Redis; auth required but service is up
            ok = True
            detail = "Redis reachable (NOAUTH)"
        elif txt:
            # some response means redis spoke
            ok = True
            detail = txt[:80]
        else:
            detail = "no response"
    except Exception as e:
        detail = str(e)[:160]
    ms = round((time.time() - t0) * 1000, 1)
    return ok, ms, detail


def _mysql_greeting(host, port=3306, timeout=3):
    t0 = time.time()
    detail = ""
    ok = False
    try:
        with socket.create_connection((host, int(port or 3306)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = b""
            while len(data) < 5:
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
        if len(data) >= 5:
            pkt_len = data[0] + (data[1] << 8) + (data[2] << 16)
            pkt_no = data[3]
            proto = data[4]
            if pkt_len > 0 and pkt_no == 0 and proto in (10, 9):
                ok = True
                # try to extract server version string (null-terminated after protocol byte)
                ver = ""
                rest = data[5:]
                nul = rest.find(b"\x00")
                if nul >= 0:
                    ver = rest[:nul].decode("utf-8", errors="replace")[:60]
                detail = f"MySQL greeting v{ver}" if ver else "MySQL greeting"
            elif pkt_no == 0 and proto == 0xFF:
                # error packet but service responded
                ok = True
                detail = "MySQL error response (service reachable)"
            else:
                detail = f"unexpected packet ({len(data)} bytes)"
        else:
            detail = "no greeting"
    except Exception as e:
        detail = str(e)[:160]
    ms = round((time.time() - t0) * 1000, 1)
    return ok, ms, detail


def _postgres_probe(host, port=5432, timeout=3):
    t0 = time.time()
    detail = ""
    ok = False
    try:
        with socket.create_connection((host, int(port or 5432)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # SSLRequest message: int32 len=8, int32 code=80877103
            sock.sendall(b"\x00\x00\x00\x08\x04\xd2\x16/")
            resp = sock.recv(1)
        if resp in (b"S", b"N"):
            ok = True
            detail = "PostgreSQL responding (SSL " + ("supported" if resp == b"S" else "not supported") + ")"
        elif resp:
            ok = True
            detail = f"PostgreSQL responded ({resp[:1]!r})"
        else:
            detail = "no response"
    except Exception as e:
        detail = str(e)[:160]
    ms = round((time.time() - t0) * 1000, 1)
    return ok, ms, detail


def check_service_quality(force=False):
    svc = (_get_cfg().get("service_monitor") or {}) if isinstance(_get_cfg(), dict) else {}
    if not svc.get("enabled", True):
        SERVICE_QUALITY_STATE["items"] = []
        return []
    now = time.time()
    interval = _as_int(svc.get("interval_seconds", 60), 60, 15)
    if not force and now - float(SERVICE_QUALITY_STATE.get("last") or 0) < interval:
        return SERVICE_QUALITY_STATE.get("items") or []
    SERVICE_QUALITY_STATE["last"] = now

    items = []
    loss_warn = _as_range(svc.get("loss_warn_pct", 20), 20, 1, 100)
    jitter_warn = _as_range(svc.get("jitter_warn_ms", 30), 30, 1, 10000)
    http_timeout = _as_range(svc.get("http_timeout", 5), 5, 1, 30)

    for t in (svc.get("ping_targets") or []):
        name = str(t.get("name") or t.get("host") or "").strip()
        host = str(t.get("host") or "").strip()
        if not host:
            continue
        up, rtt, loss, jitter = _helper("_probe_host_loss_jitter")(host, count=4, timeout=1.0, port=53)
        ok = bool(up) and float(loss) < 100
        status = "ok"
        if not ok:
            status = "down"
        elif float(loss) >= loss_warn or float(jitter or 0) >= jitter_warn:
            status = "warn"
        items.append({
            "ts": now, "target": name, "host": host, "kind": "ping",
            "ok": ok, "latency_ms": rtt, "loss_pct": loss, "jitter_ms": jitter,
            "status_code": None, "status": status,
            "detail": "فقدان حزم" if float(loss) > 0 else ("تذبذب عالٍ" if float(jitter or 0) >= jitter_warn else ""),
        })

    for t in (svc.get("http_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        if not url:
            continue
        ok, ms, code, err = _helper("_http_check")(url, timeout=http_timeout)
        status = "ok" if ok else "down"
        detail = err if err else ("" if ok else f"HTTP {code}")
        items.append({
            "ts": now, "target": name, "host": url, "kind": "http",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": code, "status": status,
            "detail": detail,
        })

    dns_timeout = _as_range(svc.get("dns_timeout", 3), 3, 1, 30)
    for t in (svc.get("dns_targets") or []):
        name = str(t.get("name") or t.get("query") or "").strip()
        query = str(t.get("query") or t.get("host") or "").strip()
        expect = str(t.get("expect") or "").strip()
        if not query:
            continue
        t0 = time.time()
        ok = False
        detail = ""
        addr = None
        try:
            old_to = socket.getdefaulttimeout()
            socket.setdefaulttimeout(dns_timeout)
            try:
                addr = socket.gethostbyname(query)
            finally:
                socket.setdefaulttimeout(old_to)
            ok = True
            detail = addr or "resolved"
            if expect and expect not in str(addr):
                ok = False
                detail = f"resolved {addr}, expected {expect}"
        except Exception as e:
            detail = str(e)[:120]
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": query, "kind": "dns",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail,
        })

    rtsp_timeout = _as_range(svc.get("rtsp_timeout", 4), 4, 1, 30)
    for t in (svc.get("rtsp_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        if not url:
            continue
        t0 = time.time()
        ok = False
        code = None
        detail = ""
        try:
            from urllib.parse import urlparse
            u = urlparse(url)
            host = u.hostname or ''
            port = u.port or 554
            path = u.path or '/'
            if u.query:
                path += '?' + u.query
            req = (f"OPTIONS {url} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Nabd\r\n\r\n").encode('utf-8')
            with socket.create_connection((host, port), timeout=rtsp_timeout) as sock:
                sock.settimeout(rtsp_timeout)
                sock.sendall(req)
                data = b''
                while b"\r\n\r\n" not in data and len(data) < 8192:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            text = data.decode('utf-8', errors='replace')
            m = re.search(r"RTSP/\d+\.\d+\s+(\d+)", text)
            if m:
                code = int(m.group(1))
                ok = 200 <= code < 400
                detail = f"RTSP {code}"
            else:
                detail = 'no RTSP response'
        except Exception as e:
            detail = str(e)[:120]
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": url, "kind": "rtsp",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": code, "status": "ok" if ok else "down",
            "detail": detail,
        })

    tcp_timeout = _as_range(svc.get("tcp_timeout", 3), 3, 1, 30)
    for t in (svc.get("tcp_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 0), 0, 0)
        if not host or port <= 0:
            continue
        if not name:
            name = f"{host}:{port}"
        t0 = time.time()
        ok = False
        detail = ""
        try:
            with socket.create_connection((host, port), timeout=tcp_timeout):
                ok = True
                detail = f"TCP {port} open"
        except Exception as e:
            detail = str(e)[:120]
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "tcp",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail,
        })

    smtp_timeout = _as_range(svc.get("smtp_timeout", 5), 5, 1, 30)
    for t in (svc.get("smtp_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 25), 25, 1)
        use_tls = bool(t.get("tls", False))
        use_starttls = bool(t.get("starttls", False))
        if not host:
            continue
        if not name:
            name = f"SMTP {host}:{port}"
        t0 = time.time()
        ok = False
        code = None
        detail = ""
        smtp = None
        try:
            import smtplib
            smtp = smtplib.SMTP_SSL(host=host, port=port, timeout=smtp_timeout) if use_tls else smtplib.SMTP(host=host, port=port, timeout=smtp_timeout)
            smtp.ehlo_or_helo_if_needed()
            if (not use_tls) and use_starttls:
                smtp.starttls()
                smtp.ehlo()
            code, msg = smtp.noop()
            code = int(code) if code is not None else None
            if code and 200 <= code < 400:
                ok = True
                detail = f"SMTP {code}"
            else:
                # some servers reject NOOP but connection/banner was fine; try banner fallback
                ok = True if code is None else False
                detail = f"SMTP {code}" if code is not None else "SMTP connected"
            try:
                smtp.quit()
            except Exception:
                try: smtp.close()
                except Exception: pass
            smtp = None
        except Exception as e:
            detail = str(e)[:160]
        finally:
            if smtp is not None:
                try: smtp.close()
                except Exception: pass
        ms = round((time.time() - t0) * 1000, 1)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "smtp",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": code, "status": "ok" if ok else "down",
            "detail": detail,
        })

    # Web keyword checks (HTTP GET + keyword present/absent)
    for t in (svc.get("web_keyword_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        keyword = str(t.get("keyword") or t.get("contains") or "").strip()
        expect_absent = bool(t.get("expect_absent", False))
        if not url or not keyword:
            continue
        status, body, ms, err = _helper("_http_fetch_text")(url, timeout=http_timeout)
        has_kw = keyword.lower() in (body or "").lower()
        http_ok = status is not None and 200 <= int(status) < 400
        if expect_absent:
            ok = http_ok and (not has_kw)
            detail = err or (f"HTTP {status}; keyword absent" if ok else (f"HTTP {status}; keyword found" if has_kw else f"HTTP {status}"))
        else:
            ok = http_ok and has_kw
            detail = err or (f"HTTP {status}; keyword found" if ok else (f"HTTP {status}; keyword missing" if http_ok else f"HTTP {status}"))
        items.append({
            "ts": now, "target": name, "host": url, "kind": "web_keyword",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": status, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # API checks (status/keyword/json key)
    for t in (svc.get("api_targets") or []):
        name = str(t.get("name") or t.get("url") or "").strip()
        url = str(t.get("url") or "").strip()
        method = str(t.get("method") or "GET").strip().upper() or "GET"
        expect_status = _as_int(t.get("expect_status", 200), 200, 100)
        keyword = str(t.get("keyword") or t.get("contains") or "").strip()
        json_key = str(t.get("json_key") or "").strip()
        if not url:
            continue
        status, body, ms, err = _helper("_http_fetch_text")(url, timeout=http_timeout, method=method)
        ok = status is not None and int(status) == int(expect_status)
        detail_parts = []
        if status is not None:
            detail_parts.append(f"HTTP {status}")
        if err and status is None:
            detail_parts.append(err)
        if ok and keyword:
            has_kw = keyword.lower() in (body or "").lower()
            ok = ok and has_kw
            detail_parts.append("keyword ok" if has_kw else "keyword missing")
        if ok and json_key:
            found_key = False
            try:
                obj = json.loads(body or "{}")
                cur = obj
                found_key = True
                for part in [p for p in json_key.split('.') if p.strip()]:
                    if isinstance(cur, dict) and part in cur:
                        cur = cur[part]
                    elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                        cur = cur[int(part)]
                    else:
                        found_key = False
                        break
            except Exception:
                found_key = False
            ok = ok and found_key
            detail_parts.append(f"json:{json_key} ok" if found_key else f"json:{json_key} missing")
        items.append({
            "ts": now, "target": name, "host": url, "kind": "api",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": status, "status": "ok" if ok else "down",
            "detail": ("; ".join(detail_parts) or detail or "ok")[:300],
        })

    # Redis PING checks
    for t in (svc.get("redis_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 6379), 6379, 1)
        if not host:
            continue
        if not name:
            name = f"Redis {host}:{port}"
        ok, ms, detail = _helper("_redis_ping")(host, port=port, timeout=tcp_timeout)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "redis",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # PostgreSQL protocol probe checks (no credentials)
    for t in (svc.get("postgres_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 5432), 5432, 1)
        if not host:
            continue
        if not name:
            name = f"PostgreSQL {host}:{port}"
        ok, ms, detail = _helper("_postgres_probe")(host, port=port, timeout=tcp_timeout)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "postgres",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # MySQL greeting checks (no credentials)
    for t in (svc.get("mysql_targets") or []):
        name = str(t.get("name") or "").strip()
        host = str(t.get("host") or "").strip()
        port = _as_int(t.get("port", 3306), 3306, 1)
        if not host:
            continue
        if not name:
            name = f"MySQL {host}:{port}"
        ok, ms, detail = _helper("_mysql_greeting")(host, port=port, timeout=tcp_timeout)
        items.append({
            "ts": now, "target": name, "host": f"{host}:{port}", "kind": "mysql",
            "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
            "jitter_ms": None, "status_code": None, "status": "ok" if ok else "down",
            "detail": detail[:300],
        })

    # Virtualization / Cloud monitors (HTTP API probes; Hyper-V local PowerShell probe)
    vmcfg = (_get_cfg().get('virtualization_monitor') or {}) if isinstance(_get_cfg(), dict) else {}
    if vmcfg.get('enabled'):
        vm_timeout = _as_range(vmcfg.get('timeout', 8), 8, 2, 30)
        for t in (vmcfg.get('targets') or []):
            provider = str((t or {}).get('provider') or 'custom').strip().lower() or 'custom'
            name = str((t or {}).get('name') or provider).strip() or provider
            url = str((t or {}).get('url') or '').strip()
            token = str((t or {}).get('token') or '')
            expect_status = _as_int((t or {}).get('expect_status', 200), 200, 100)
            json_key = str((t or {}).get('json_key') or '').strip()
            ok = False
            ms = None
            status = None
            detail = ''
            if provider == 'hyperv' and not url:
                # local Hyper-V probe (Windows only, opt-in via config)
                t0 = time.time()
                try:
                    if os.name != 'nt':
                        detail = 'Hyper-V probe requires Windows'
                    else:
                        ps = shutil.which('powershell') or shutil.which('pwsh')
                        if not ps:
                            detail = 'PowerShell not found'
                        else:
                            cmd = [ps, '-NoProfile', '-NonInteractive', '-Command',
                                   'try { $vms = Get-VM -ErrorAction Stop; $o = $vms | Select-Object -First 20 Name,State; $o | ConvertTo-Json -Compress } catch { Write-Output ("__ERR__" + $_.Exception.Message) }']
                            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=vm_timeout, shell=False)
                            out = (proc.stdout or '').strip()
                            err = (proc.stderr or '').strip()
                            if out.startswith('__ERR__'):
                                detail = out[7:][:200]
                            elif proc.returncode == 0:
                                ok = True
                                detail = ('Hyper-V OK' + (': ' + out[:160] if out and out != 'null' else ''))
                            else:
                                detail = (err or out or f'exit {proc.returncode}')[:200]
                except Exception as e:
                    detail = str(e)[:200]
                ms = round((time.time() - t0) * 1000, 1)
            elif url:
                t0 = time.time()
                try:
                    headers = {"User-Agent": "Nabd-Monitor/2.7"}
                    if token:
                        headers["Authorization"] = "Bearer " + token
                    r = requests.get(url, timeout=vm_timeout, allow_redirects=True, headers=headers, stream=True)
                    status = int(getattr(r, 'status_code', 0) or 0)
                    raw = b''
                    try:
                        for chunk in r.iter_content(chunk_size=8192):
                            if not chunk: continue
                            raw += chunk
                            if len(raw) >= 65536:
                                raw = raw[:65536]
                                break
                    finally:
                        try: r.close()
                        except Exception: pass
                    body = raw.decode(getattr(r,'encoding',None) or 'utf-8', errors='replace')
                    ok = (status == expect_status)
                    detail = f"HTTP {status}"
                    if ok and json_key:
                        found_key = False
                        try:
                            obj = json.loads(body or '{}')
                            cur = obj
                            found_key = True
                            for part in [p for p in json_key.split('.') if p.strip()]:
                                if isinstance(cur, dict) and part in cur:
                                    cur = cur[part]
                                elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                                    cur = cur[int(part)]
                                else:
                                    found_key = False
                                    break
                        except Exception:
                            found_key = False
                        ok = ok and found_key
                        detail += f"; json:{json_key} {'ok' if found_key else 'missing'}"
                except Exception as e:
                    detail = str(e)[:200]
                ms = round((time.time() - t0) * 1000, 1)
            else:
                detail = 'missing url'
                ms = 0.0
            items.append({
                "ts": now, "target": name, "host": url or provider, "kind": provider,
                "ok": ok, "latency_ms": ms, "loss_pct": 0.0 if ok else 100.0,
                "jitter_ms": None, "status_code": status, "status": "ok" if ok else "down",
                "detail": detail[:300],
            })

    # store history + latest
    SERVICE_QUALITY_STATE["items"] = items
    for it in items:
        try:
            _db_exec()("INSERT INTO service_quality(ts,target,kind,ok,latency_ms,loss_pct,jitter_ms,status_code,detail) VALUES (?,?,?,?,?,?,?,?,?)",
                    (it["ts"], it["target"], it["kind"], 1 if it["ok"] else 0,
                     it.get("latency_ms"), it.get("loss_pct"), it.get("jitter_ms"),
                     it.get("status_code"), (it.get("detail") or "")[:300]))
        except Exception:
            pass
        # alert on state changes with cooldown
        key = f"svc:{it['kind']}:{it['target']}"
        prev = (SERVICE_QUALITY_STATE.setdefault("alerts", {})).get(key)
        bad = it["status"] in ("down", "warn")
        if bad and (prev is None or now - prev >= 300):
            kind = "service_down" if it["status"] == "down" else "service_degraded"
            if it["kind"] == "ping":
                msg = f"⚠️ جودة الاتصال متدهورة: {it['target']} ({it['host']})\nالفقدان: {it.get('loss_pct')}% | jitter: {it.get('jitter_ms')}ms | RTT: {it.get('latency_ms')}ms"
            elif it["kind"] == "http":
                msg = f"⚠️ فحص HTTP فشل: {it['target']}\nURL: {it['host']}\nالحالة: {it.get('status_code') or it.get('detail')}"
            elif it["kind"] == "dns":
                msg = f"⚠️ فحص DNS فشل: {it['target']}\nQuery: {it['host']}\nالتفاصيل: {it.get('detail') or 'فشل الحل'}"
            elif it["kind"] == "rtsp":
                msg = f"⚠️ فشل فحص RTSP: {it['target']}\nURL: {it['host']}\nالتفاصيل: {it.get('status_code') or it.get('detail')}"
            elif it["kind"] == "web_keyword":
                msg = f"⚠️ فشل فحص خدمة ويب/HTTP: {it['target']}\nURL: {it['host']}\nالتفاصيل: {it.get('detail') or it.get('status_code') or ''}"
            elif it["kind"] == "api":
                msg = f"⚠️ فشل فحص API: {it['target']}\nURL: {it['host']}\nالتفاصيل: {it.get('detail') or it.get('status_code') or ''}"
            elif it["kind"] == "redis":
                msg = f"⚠️ فشل فحص Redis: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            elif it["kind"] == "postgres":
                msg = f"⚠️ فشل فحص PostgreSQL: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            elif it["kind"] == "mysql":
                msg = f"⚠️ فشل فحص MySQL: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            else:
                msg = f"⚠️ فشل فحص خدمة: {it['target']} ({it['host']})\n{it.get('detail') or ''}"
            try:
                _notify()(msg, "internet")
                _log_event()(now, it["target"], it["host"], kind)
            except Exception:
                pass
            SERVICE_QUALITY_STATE["alerts"][key] = now
        elif not bad and prev:
            # recovered - allow future alerts
            SERVICE_QUALITY_STATE["alerts"].pop(key, None)

    # prune old rows occasionally
    try:
        cutoff = now - 7 * 86400
        _db_exec()("DELETE FROM service_quality WHERE ts < ?", (cutoff,))
    except Exception:
        pass
    return items

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from collector.probes.base import BaseProbe, ProbeResult


class RTSPProbe(BaseProbe):
    name = "rtsp"

    def __init__(self, timeout: float = 4.0):
        self.timeout = timeout

    async def run(self, target: str, options: Optional[Dict[str, Any]] = None) -> ProbeResult:
        opts = options or {}
        timeout = float(opts.get("timeout", self.timeout))
        url = target if "://" in target else f"rtsp://{target}/"
        u = urlparse(url)
        host = u.hostname or target
        port = u.port or 554
        req = f"OPTIONS {url} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Nabd\r\n\r\n".encode()
        t0 = time.monotonic()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            writer.write(req)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            text = data.decode("utf-8", errors="replace")
            code = None
            for line in text.splitlines():
                if line.startswith("RTSP/"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        code = int(parts[1])
                    break
            ok = code is not None and 200 <= code < 400
            return ProbeResult(ok=ok, latency_ms=(time.monotonic() - t0) * 1000, error=None if ok else (f"RTSP {code}" if code else "no response"), meta={"status_code": code})
        except Exception as e:
            return ProbeResult(ok=False, latency_ms=(time.monotonic() - t0) * 1000, error=str(e), meta={"status_code": None})

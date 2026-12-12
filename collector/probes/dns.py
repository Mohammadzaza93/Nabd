from __future__ import annotations

import socket
import time
from typing import Any, Dict, Optional

from collector.probes.base import BaseProbe, ProbeResult


class DNSProbe(BaseProbe):
    name = "dns"

    def __init__(self, timeout: float = 3.0):
        self.timeout = timeout

    async def run(self, target: str, options: Optional[Dict[str, Any]] = None) -> ProbeResult:
        opts = options or {}
        timeout = float(opts.get("timeout", self.timeout))
        expect = str(opts.get("expect") or "").strip()
        t0 = time.monotonic()
        try:
            old = socket.getdefaulttimeout()
            socket.setdefaulttimeout(timeout)
            try:
                addr = socket.gethostbyname(target)
            finally:
                socket.setdefaulttimeout(old)
            ok = True
            err = None
            if expect and expect not in str(addr):
                ok = False
                err = f"expected {expect}, got {addr}"
            return ProbeResult(ok=ok, latency_ms=(time.monotonic() - t0) * 1000, error=err, meta={"address": addr})
        except Exception as e:
            return ProbeResult(ok=False, latency_ms=(time.monotonic() - t0) * 1000, error=str(e), meta={"address": None})

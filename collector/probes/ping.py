# -*- coding: utf-8 -*-
"""فحص ICMP عبر أداة النظام، مع مهلة صارمة وتنفيذ غير حاجز."""

from __future__ import annotations

import asyncio
import platform
import re
import subprocess
from typing import Any

from .base import BaseProbe, ProbeResult

RTT_RE = re.compile(r"(?:time|زمن|الزمن)[=<>\s]*([\d.,]+)\s*ms", re.I)
IS_WIN = platform.system().lower().startswith("win")


class PingProbe(BaseProbe):
    """يفحص عنواناً واحداً مرة واحدة ويقيس زمن الرحلة."""

    name = "ping"

    async def probe(self, target: str, **options: Any) -> ProbeResult:
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(self._probe_sync, str(target)),
                timeout=self.timeout,
            )
        except asyncio.TimeoutError:
            return ProbeResult.failure(str(target), f"انتهت مهلة Ping بعد {self.timeout:.1f}ث")
        except Exception as exc:  # فشل غير متوقع لا يوقف بقية الفحوصات
            return ProbeResult.failure(str(target), str(exc))

    def _probe_sync(self, target: str) -> ProbeResult:
        if IS_WIN:
            cmd = ["ping", "-n", "1", "-w", str(int(self.timeout * 1000)), target]
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        else:
            cmd = ["ping", "-c", "1", "-W", str(max(1, int(self.timeout))), target]
            creationflags = 0
        try:
            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except subprocess.TimeoutExpired:
            return ProbeResult.failure(target, f"انتهت مهلة Ping بعد {self.timeout:.1f}ث")
        except OSError as exc:
            return ProbeResult.failure(target, str(exc))

        output = process.stdout or ""
        ok = process.returncode == 0
        if IS_WIN and ok and "TTL=" not in output.upper():
            ok = False
        if not ok:
            return ProbeResult.failure(target)

        rtt = None
        match = RTT_RE.search(output)
        if match:
            try:
                rtt = float(match.group(1).replace(",", "."))
            except ValueError:
                rtt = None
        return ProbeResult(
            target=target,
            status="up",
            latency_ms=rtt if rtt is not None else 1.0,
            metrics={"rtt_ms": rtt if rtt is not None else 1.0},
        )

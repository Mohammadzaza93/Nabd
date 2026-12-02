# -*- coding: utf-8 -*-
"""فحص HTTP/HTTPS غير متزامن دون Dependency إضافية."""

from __future__ import annotations

import asyncio
import time
import urllib.error
import urllib.request
from typing import Any

from .base import BaseProbe, ProbeResult


class HttpProbe(BaseProbe):
    """يتحقق من رمز الاستجابة ويقيس زمن الوصول إلى URL أو API."""

    name = "http"

    async def probe(self, target: str, **options: Any) -> ProbeResult:
        expected = int(options.get("expected_status", 200))
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(self._probe_sync, str(target), expected),
                timeout=self.timeout,
            )
        except asyncio.TimeoutError:
            return ProbeResult.failure(str(target), f"انتهت مهلة HTTP بعد {self.timeout:.1f}ث")
        except Exception as exc:
            return ProbeResult.failure(str(target), str(exc))

    def _probe_sync(self, target: str, expected: int) -> ProbeResult:
        started = time.monotonic()
        request = urllib.request.Request(
            target,
            headers={"User-Agent": "Nabd-Collector/1.0"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status = int(response.status)
                body = response.read(1)
                del body
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
        except Exception as exc:
            return ProbeResult.failure(target, str(exc))

        latency_ms = round((time.monotonic() - started) * 1000, 2)
        if status != expected:
            return ProbeResult(
                target=target,
                status="down",
                latency_ms=latency_ms,
                metrics={"http_status": status},
                error=f"رمز الاستجابة {status} بدل {expected}",
            )
        return ProbeResult(
            target=target,
            status="up",
            latency_ms=latency_ms,
            metrics={"http_status": status},
        )

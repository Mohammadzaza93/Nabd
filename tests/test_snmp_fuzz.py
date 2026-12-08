#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fuzz: حزم SNMP/BER عشوائية ومشوهة لا تُسقط المحلل ولا تُعلّقه.

المحلل يستقبل UDP من الشبكة، لذا يجب أن يتحمل أي بايتات: يرفع SNMPError
فقط، ولا ينهار ولا يدور بلا نهاية.
"""
import pathlib
import random
import socket
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from snmp import SNMPClient, SNMPError, _parse_len, _parse_tlv  # noqa: E402


def test_parse_tlv_random_1000_cases():
    """1000 حزمة عشوائية خلال أقل من ثانيتين، بلا استثناءات غير متوقعة."""
    rng = random.Random(1234)
    start = time.monotonic()
    parsed = 0
    for _ in range(1000):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        pos = rng.randrange(0, max(1, len(data)))
        try:
            tag, value, nxt = _parse_tlv(data, pos)
        except SNMPError:
            continue
        parsed += 1
        assert nxt <= len(data)
        assert isinstance(tag, int)
        assert isinstance(value, bytes)
    elapsed = time.monotonic() - start
    assert elapsed < 2.0, f"fuzz بطيء: {elapsed:.2f}ث"
    print(f"\n1000 حالة عشوائية: {parsed} حزمة صالحة، {1000 - parsed} رُفضت بأمان، {elapsed:.3f}ث")


def test_parse_len_edge_cases():
    """أطوال BER حدّية: فارغة، 0x80، طويل جداً، مبتورة."""
    cases = [
        (b"", 0),
        (b"\x80", 0),
        (b"\x84\xff\xff\xff\xff", 0),
        (b"\x82\x01", 0),          # طول متعدد البايتات لكن البيانات ناقصة
        (b"\x05", 0),
        (b"\x7f", 0),
        (b"\x85\x01\x02\x03\x04\x05", 0),  # count > 4 غير مدعوم
    ]
    for data, pos in cases:
        try:
            length, nxt = _parse_len(data, pos)
            assert isinstance(length, int) and nxt <= len(data)
        except SNMPError:
            pass


class _FakeSock:
    """يعيد حزماً عشوائية محدودة العدد ثم مهلة، حتى لا يدور المحلل للأبد."""

    def __init__(self, rng, count=8):
        self.rng = rng
        self.left = count

    def recvfrom(self, _n):
        if self.left <= 0:
            raise socket.timeout("fuzz end")
        self.left -= 1
        n = self.rng.randrange(0, 60)
        return bytes(self.rng.randrange(256) for _ in range(n)), ("127.0.0.1", 161)

    def close(self):
        pass


def test_recv_response_fuzz():
    """استقبال حزم مشوهة عبر مقبس وهمي: لا انهيار ولا حلقة لا نهائية."""
    rng = random.Random(99)
    for _ in range(200):
        client = SNMPClient("127.0.0.1", "public", timeout=0.05, retries=0)
        client._sock = _FakeSock(rng)
        try:
            err, vbs = client._recv_response(rng.randrange(0, 1000))
            assert isinstance(err, int) and isinstance(vbs, list)
        except (SNMPError, socket.timeout):
            pass
        finally:
            client.close()

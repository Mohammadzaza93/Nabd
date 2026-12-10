#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار خدمة الإشعارات المستخرجة في ``backend/services/notifications.py``.

تتحقق من أن منطق النقل الموجود سابقاً في ``nabd.py`` ما زال يتصرف بنفس
الطريقة بعد نقله: القوالب، احترام أنواع Webhook، وتوزيع الرسائل على الطوابير.
"""
import pathlib
import queue
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.services.notifications import NotificationService  # noqa: E402


def build_service(**overrides):
    logs = []
    deps = dict(
        log=lambda msg: logs.append(msg),
        now_str=lambda: "2026-01-01 00:00:00",
        to_int=lambda value, default=0: int(value) if value else default,
        notif_on=lambda kind: True,
        get_version=lambda: "test",
        get_email=lambda: {},
        get_webhook=lambda: {},
        get_policies=lambda: {"default": {"retries": 2, "interval_minutes": 10,
                                         "fallback_kind": "info"}},
        get_templates=lambda: {"default": ("{first}", "{text}")},
        get_escalation_state=lambda: {},
        escalation_lock=None,
        get_tg_on=lambda: False,
        get_token=lambda: "",
        get_chats=lambda: [],
        emailq=queue.Queue(),
        hookq=queue.Queue(),
        outq=queue.Queue(),
        email_max_queue=10,
        hook_max_queue=10,
        tg_max_queue=10,
        tg_max_pending=10,
        tg_session=None,
        hook_session=None,
    )
    deps.update(overrides)
    return NotificationService(**deps), logs


def test_fill_template_keeps_unknown_keys():
    service, _ = build_service()
    assert service.fill_template("{a}-{b}", {"a": "1"}) == "1-{b}"


def test_notify_respects_webhook_kind_filter():
    service, _ = build_service(
        get_webhook=lambda: {"enabled": True, "url": "https://example.test/hook",
                             "kinds": ["device_down"]},
    )
    service.notify("blocked", "high_cpu")
    assert service.hookq.empty()
    service.notify("allowed", "device_down")
    assert service.hookq.get_nowait() == ("allowed", "device_down", "webhook")


def test_notify_fans_out_to_email_telegram_and_chat():
    service, _ = build_service(
        get_email=lambda: {"enabled": True, "host": "smtp.test", "to": ["a@test"]},
        get_webhook=lambda: {"enabled": True, "url": "https://example.test/hook",
                             "slack_url": "https://hooks.slack.test/x"},
        get_tg_on=lambda: True,
    )
    service.notify("hello", "device_down")
    assert service.emailq.get_nowait() == "hello"
    assert service.outq.get_nowait() == "hello"
    assert service.hookq.get_nowait() == ("hello", "device_down", "webhook")
    assert service.hookq.get_nowait() == ("hello", "device_down", "slack")


def test_service_module_avoids_framework_and_db_imports():
    source = (ROOT / "backend" / "services" / "notifications.py").read_text(encoding="utf-8")
    for forbidden in ("import flask", "from flask", "import db", "from db"):
        assert forbidden not in source

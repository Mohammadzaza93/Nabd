#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AppRuntime coupling reduction: nabd globals alias runtime-owned state."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import nabd  # noqa: E402


def test_nabd_core_state_aliases_runtime():
    nabd.bootstrap()
    r = nabd.RUNTIME
    assert nabd.SESSIONS is r.sessions
    assert nabd.AUTH_FAILS is r.auth_fails
    assert nabd.AUTH_FAIL_LOCK is r.auth_fail_lock
    assert nabd.CFG_LOCK is r.cfg_lock
    assert nabd.ESC_LOCK is r.escalation_lock
    assert nabd.DISCOVER_LOCK is r.discover_lock
    assert nabd.SCAN_LOCK is r.scan_lock
    assert nabd.SCAN_STATE is r.scan_state
    assert nabd.MAINT_LOCK is r.maintenance_lock
    assert nabd.EMAILQ is r.email_queue
    assert nabd.HOOKQ is r.webhook_queue
    assert nabd.SNMP_LOCK is r.snmp_lock
    assert nabd.SNMP_POLL_LOCK is r.snmp_poll_lock
    assert nabd.SNMP_STATE is r.snmp_state
    assert nabd.SNMP_HISTORY is r.snmp_history
    assert nabd.SNMP_PREV is r.snmp_prev
    assert nabd.SNMP_ALERTS is r.snmp_alerts
    assert nabd.SNMP_POLL_STATE is r.snmp_poll_state
    # DB objects bound into runtime
    assert nabd.DBM is r.db
    assert nabd.SAMPLE_STORE is r.sample_store
    assert nabd.PING_TRACKER is r.ping_tracker
    assert nabd.COLLECTOR_PUBLISHER is r.collector_publisher
    # batch 2: cfg/devs/escalation state unified
    assert nabd.CFG is r.cfg
    assert nabd.DEVS is r.devs
    assert nabd.ESCALATION_STATE is r.escalation_state
    assert r.get_cfg() is nabd.CFG
    assert r.get_devs() is nabd.DEVS
    # batch 3: notification state + core locks/cycle unified
    assert nabd.NOTIF is r.notif
    assert nabd.ESCALATION_POLICIES is r.escalation_policies
    assert nabd.NOTIF_TEMPLATES is r.notif_templates
    assert nabd.LOCK is r.lock
    assert nabd.CSV_LOCK is r.csv_lock
    assert nabd.LAST_CYCLE is r.last_cycle
    # batch 4: remaining stable mutable containers unified
    assert nabd.OUTQ is r.outq
    assert nabd.STATUS_COND is r.status_cond
    assert nabd.INCIDENT_LOCK is r.incident_lock
    assert nabd.NET is r.net
    assert nabd.MAINT_SCHED_DONE is r.maint_sched_done
    assert nabd.MFA_PENDING is r.mfa_pending
    assert nabd.TOKEN_ROLES is r.token_roles
    assert nabd.LAST_ROS_WIFI is r.last_ros_wifi
    # batch 5: rebound scalar mirror (runtime accessors/getters path started)
    assert r.get_interval() == nabd.INTERVAL
    assert r.get_thresh() == nabd.THRESH
    assert r.get_workers() == nabd.WORKERS
    assert r.get_probe_timeout() == nabd.PROBE_TIMEOUT
    assert r.get_tg_on() == nabd.TG_ON
    assert r.token == nabd.TOKEN
    assert r.chats == nabd.CHATS
    assert r.get_snmp_on() == nabd.SNMP_ON
    # batch 6: expanded scalar mirror
    assert r.get_dash_host() == nabd.DASH_HOST
    assert r.get_dash_port() == nabd.DASH_PORT
    assert r.get_basic_auth_enabled() == nabd.BASIC_AUTH_ENABLED
    assert r.get_events_keep_days() == nabd.EVENTS_KEEP_DAYS
    assert r.get_hb_hour() == nabd.HB_HOUR
    assert r.get_metrics_on() == nabd.METRICS_ON
    assert r.get_metrics_step() == nabd.METRICS_STEP
    assert r.get_metrics_keep_days() == nabd.METRICS_KEEP_DAYS
    # batch 8: live/ping/rollup scalar mirror
    assert r.get_live_seconds() == nabd.LIVE_SECONDS
    assert r.get_ping_samples() == nabd.PING_SAMPLES
    assert r.get_ping_interval() == nabd.PING_INTERVAL
    assert r.get_ping_timeout() == nabd.PING_TIMEOUT
    assert r.get_metrics_rollup_on() == nabd.METRICS_ROLLUP_ON
    assert r.get_metrics_rollup_keep_days() == nabd.METRICS_ROLLUP_KEEP_DAYS
    # batch 15: sensitive/private mirror (values compared in-memory only)
    assert r.get_disc_on() == nabd.DISC_ON
    assert r.get_auth_max_fails() == nabd.AUTH_MAX_FAILS
    assert r.get_auth_block_seconds() == nabd.AUTH_BLOCK_SECONDS
    assert r.get_dash_pw() == nabd.DASH_PW
    assert r.get_viewer_pw() == nabd.VIEWER_PW
    assert r.get_operator_pw() == nabd.OPERATOR_PW
    assert r.get_mfa_secret() == nabd.MFA_SECRET
    assert r.get_tls_active() == bool(nabd.TLS_CERT and nabd.TLS_KEY)

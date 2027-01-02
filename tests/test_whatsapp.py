"""WhatsApp notification channel: gateway POST and CallMeBot {text} GET."""
import queue
import threading

from backend.services.notifications import NotificationService


class _Resp:
    status_code = 200
    headers = {}


class _Session:
    def __init__(self):
        self.calls = []

    def post(self, url, json=None, **kw):
        self.calls.append(("POST", url, json))
        return _Resp()

    def get(self, url, **kw):
        self.calls.append(("GET", url, None))
        return _Resp()


def _service(session, webhook):
    svc = NotificationService(
        log=lambda *a: None, now_str=lambda: "", to_int=int,
        notif_on=lambda kind: True, get_version=lambda: "test",
        get_email=lambda: {}, get_webhook=lambda: webhook,
        get_policies=lambda: {}, get_templates=lambda: {},
        get_escalation_state=lambda: {}, escalation_lock=threading.Lock(),
        get_tg_on=lambda: False, get_token=lambda: "", get_chats=lambda: [],
        emailq=queue.Queue(), hookq=queue.Queue(), outq=queue.Queue(),
        email_max_queue=10, hook_max_queue=10, tg_max_queue=10,
        tg_max_pending=10, tg_session=session, hook_session=session)
    svc._unsafe_webhook_url = lambda url: None  # DNS guard tested elsewhere
    return svc


def test_whatsapp_gateway_post():
    session = _Session()
    svc = _service(session, {"whatsapp_url": "https://gw.example.com/wa"})
    assert svc.chat_send("جهاز متوقف", "whatsapp") == "ok"
    assert session.calls[0][0] == "POST"
    assert session.calls[0][2] == {"text": "جهاز متوقف"}


def test_whatsapp_callmebot_get():
    session = _Session()
    url = "https://api.callmebot.com/whatsapp.php?phone=963&apikey=x&text={text}"
    svc = _service(session, {"whatsapp_url": url})
    assert svc.chat_send("down now", "whatsapp") == "ok"
    method, sent_url, _ = session.calls[0]
    assert method == "GET" and "text=down%20now" in sent_url

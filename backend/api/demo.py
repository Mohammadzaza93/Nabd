# -*- coding: utf-8 -*-
"""مسارات الديمو داخل الموقع: /demo يدخل جلسة تجريبية معزولة للقراءة
فقط ببيانات عيّنة، و/demo/exit يخرج منها. لا يمسّ بيانات الموقع الحقيقية."""
from flask import Blueprint, make_response, redirect

from backend.services.demo import DEMO_COOKIE


def register(app):
    bp = Blueprint("demo", __name__)

    @bp.route("/demo")
    def enter():
        resp = make_response(redirect("/"))
        resp.set_cookie(DEMO_COOKIE, "1", path="/", httponly=True,
                        samesite="Lax", max_age=60 * 60 * 8)
        return resp

    @bp.route("/demo/exit")
    def exit_demo():
        resp = make_response(redirect("/welcome"))
        resp.delete_cookie(DEMO_COOKIE, path="/")
        return resp

    app.register_blueprint(bp)
    return bp

# -*- coding: utf-8 -*-
from __future__ import annotations
from flask import Blueprint, jsonify

def register(app, *, guard=None, get_engine=None):
    bp = Blueprint('cep', __name__)

    @bp.route('/api/cep/status')
    def cep_status():
        if guard is not None:
            blocked = guard()
            if blocked:
                return blocked
        eng = get_engine() if get_engine else None
        if eng is None:
            return jsonify({'ok': False, 'error': 'CEP engine not ready'}), 503
        return jsonify(eng.status())

    app.register_blueprint(bp)
    return bp

"""Mini-banking REST API used as a target for security mutation operators.

Each endpoint exercises at least one of the five security operators:

* ``GET /accounts/<id>``           — BOLA (MO-API1-01) target
* ``GET /accounts/<id>/transactions`` — BOLA + auth target
* ``POST /accounts/<id>/transfer`` — BOLA + auth + rate-limit target
* ``GET /admin/users``             — function-level authz target (BFLA)
* ``app.config['SESSION_COOKIE_SECURE'] = True`` — misconfiguration target
"""

from flask import Flask, abort, g, jsonify, request

from example.security import models
from example.security.auth import (
    hash_password,
    issue_token,
    jwt_required,
    rate_limit,
    requires_role,
    verify_password,
)


def create_app(db_path=':memory:', seed=True):
    app = Flask(__name__)
    app.config['SESSION_COOKIE_SECURE'] = True
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['WTF_CSRF_ENABLED'] = True
    app.config['DEBUG'] = False

    db = models.open_db(db_path)
    models.init_schema(db)
    app.config['DB'] = db

    if seed:
        _seed_demo_data(db)

    _register_routes(app)
    return app


def _seed_demo_data(db):
    alice_id = models.create_user(db, 'alice@example.com', hash_password('alice-pw'))
    bob_id = models.create_user(db, 'bob@example.com', hash_password('bob-pw'))
    admin_id = models.create_user(db, 'root@example.com', hash_password('root-pw'), role='admin')
    models.create_account(db, alice_id, 'A-1001', balance=500)
    models.create_account(db, bob_id, 'A-1002', balance=200)
    models.create_account(db, admin_id, 'A-9999', balance=0)


def _register_routes(app):
    @app.post('/auth/login')
    def login():
        payload = request.get_json(silent=True) or {}
        user = models.get_user_by_email(app.config['DB'], payload.get('email', ''))
        if user is None or not verify_password(payload.get('password', ''), user['password_hash']):
            return jsonify({'error': 'invalid credentials'}), 401
        return jsonify({'token': issue_token(user)}), 200

    @app.get('/accounts/<int:account_id>')
    @jwt_required
    def get_account(account_id):
        account = models.get_account(app.config['DB'], account_id)
        if account is None:
            abort(404)
        if account['user_id'] != g.current_user['id']:
            abort(403)
        return jsonify(_account_payload(account)), 200

    @app.get('/accounts/<int:account_id>/transactions')
    @jwt_required
    def list_transactions(account_id):
        account = models.get_account(app.config['DB'], account_id)
        if account is None:
            abort(404)
        if account['user_id'] != g.current_user['id']:
            abort(403)
        rows = models.list_account_transactions(app.config['DB'], account_id)
        return jsonify([_txn_payload(row) for row in rows]), 200

    @app.post('/accounts/<int:account_id>/transfer')
    @jwt_required
    @rate_limit(calls=3, period_seconds=60)
    def transfer(account_id):
        db = app.config['DB']
        account = models.get_account(db, account_id)
        if account is None:
            abort(404)
        if account['user_id'] != g.current_user['id']:
            abort(403)
        payload = request.get_json(silent=True) or {}
        amount = int(payload.get('amount', 0))
        target_id = int(payload.get('to_account_id', 0))
        target = models.get_account(db, target_id)
        if target is None or amount <= 0 or amount > account['balance']:
            abort(400)
        models.update_account_balance(db, account_id, -amount)
        models.update_account_balance(db, target_id, amount)
        models.record_transaction(db, account_id, 'transfer_out', amount, target_id)
        models.record_transaction(db, target_id, 'transfer_in', amount, account_id)
        return jsonify({'status': 'ok'}), 201

    @app.get('/admin/users')
    @jwt_required
    @requires_role('admin')
    def admin_list_users():
        rows = models.list_users(app.config['DB'])
        return jsonify([_user_payload(row) for row in rows]), 200


def _account_payload(row):
    return {
        'id': row['id'],
        'account_number': row['account_number'],
        'balance': row['balance'],
        'currency': row['currency'],
    }


def _txn_payload(row):
    return {
        'id': row['id'],
        'kind': row['kind'],
        'amount': row['amount'],
        'counterparty_account_id': row['counterparty_account_id'],
        'created_at': row['created_at'],
    }


def _user_payload(row):
    return {
        'id': row['id'],
        'email': row['email'],
        'role': row['role'],
        'is_active': bool(row['is_active']),
    }

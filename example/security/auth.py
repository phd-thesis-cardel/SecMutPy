"""Authentication and authorization helpers for the mini-banking demo.

The decorators below are intentionally hand-rolled so the demo stays
dependency-free, but their *names* match what production frameworks use
(``login_required``, ``jwt_required``, ``requires_role``, ``rate_limit``)
so the security mutation operators recognize them.
"""

import functools
import hashlib
import hmac
import secrets
import time

from flask import current_app, g, jsonify, request


_SESSION_TOKENS = {}
_RATE_BUCKETS = {}


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.sha256((salt + password).encode('utf-8')).hexdigest()
    return '{}${}'.format(salt, digest)


def verify_password(password, password_hash):
    salt, _digest = password_hash.split('$', 1)
    return hmac.compare_digest(password_hash, hash_password(password, salt))


def issue_token(user_row):
    token = secrets.token_urlsafe(32)
    _SESSION_TOKENS[token] = user_row['id']
    return token


def revoke_all_tokens():
    _SESSION_TOKENS.clear()
    _RATE_BUCKETS.clear()


def _resolve_token():
    header = request.headers.get('Authorization', '')
    if not header.startswith('Bearer '):
        return None
    token = header[len('Bearer '):]
    user_id = _SESSION_TOKENS.get(token)
    if not user_id:
        return None
    from example.security import models
    return models.get_user(current_app.config['DB'], user_id)


def jwt_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        user = _resolve_token()
        if user is None:
            return jsonify({'error': 'authentication required'}), 401
        g.current_user = user
        return view(*args, **kwargs)
    return wrapper


def requires_role(role):
    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            user = getattr(g, 'current_user', None)
            if user is None or user['role'] != role:
                return jsonify({'error': 'role required: {}'.format(role)}), 403
            return view(*args, **kwargs)
        return wrapper
    return decorator


def rate_limit(calls, period_seconds):
    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            user = getattr(g, 'current_user', None)
            key = (view.__name__, user['id'] if user else request.remote_addr)
            now = time.monotonic()
            bucket = [t for t in _RATE_BUCKETS.get(key, []) if now - t < period_seconds]
            if len(bucket) >= calls:
                return jsonify({'error': 'rate limit exceeded'}), 429
            bucket.append(now)
            _RATE_BUCKETS[key] = bucket
            return view(*args, **kwargs)
        return wrapper
    return decorator

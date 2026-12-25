"""Adversarial tests for the mini-banking demo.

Each test class targets one of the security mutation operators in
``mutpy.operators.security``. The suite is split into a happy-path
section and an adversarial section so that a passing run before mutation
implies the security checks are in place, and any operator that drops a
check makes at least one of the adversarial tests fail (kill).
"""

import unittest

from example.security import auth
from example.security.app import create_app


def _login(client, email, password):
    response = client.post('/auth/login', json={'email': email, 'password': password})
    return response.get_json()['token']


def _bearer(token):
    return {'Authorization': 'Bearer {}'.format(token)}


class _BankingTestCase(unittest.TestCase):
    def setUp(self):
        auth.revoke_all_tokens()
        self.app = create_app(seed=True)
        self.client = self.app.test_client()
        self.alice_token = _login(self.client, 'alice@example.com', 'alice-pw')
        self.bob_token = _login(self.client, 'bob@example.com', 'bob-pw')
        self.admin_token = _login(self.client, 'root@example.com', 'root-pw')

    def tearDown(self):
        auth.revoke_all_tokens()


class HappyPathTest(_BankingTestCase):
    def test_owner_reads_own_account(self):
        response = self.client.get('/accounts/1', headers=_bearer(self.alice_token))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['account_number'], 'A-1001')

    def test_owner_lists_own_transactions(self):
        response = self.client.get('/accounts/1/transactions', headers=_bearer(self.alice_token))
        self.assertEqual(response.status_code, 200)
        self.assertIsInstance(response.get_json(), list)

    def test_owner_can_transfer(self):
        response = self.client.post(
            '/accounts/1/transfer',
            headers=_bearer(self.alice_token),
            json={'amount': 10, 'to_account_id': 2},
        )
        self.assertEqual(response.status_code, 201)

    def test_admin_can_list_users(self):
        response = self.client.get('/admin/users', headers=_bearer(self.admin_token))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.get_json()), 3)


class BrokenObjectLevelAuthorizationTest(_BankingTestCase):
    """Targets MO-API1-01: cross-user reads must be rejected."""

    def test_bob_cannot_read_alice_account(self):
        response = self.client.get('/accounts/1', headers=_bearer(self.bob_token))
        self.assertEqual(response.status_code, 403)

    def test_bob_cannot_list_alice_transactions(self):
        response = self.client.get('/accounts/1/transactions', headers=_bearer(self.bob_token))
        self.assertEqual(response.status_code, 403)

    def test_bob_cannot_transfer_from_alice_account(self):
        response = self.client.post(
            '/accounts/1/transfer',
            headers=_bearer(self.bob_token),
            json={'amount': 10, 'to_account_id': 2},
        )
        self.assertEqual(response.status_code, 403)


class BrokenAuthenticationTest(_BankingTestCase):
    """Targets MO-API2-01: no token must mean no access."""

    def test_get_account_without_token(self):
        response = self.client.get('/accounts/1')
        self.assertEqual(response.status_code, 401)

    def test_list_transactions_without_token(self):
        response = self.client.get('/accounts/1/transactions')
        self.assertEqual(response.status_code, 401)

    def test_transfer_without_token(self):
        response = self.client.post(
            '/accounts/1/transfer',
            json={'amount': 1, 'to_account_id': 2},
        )
        self.assertEqual(response.status_code, 401)

    def test_admin_without_token(self):
        response = self.client.get('/admin/users')
        self.assertEqual(response.status_code, 401)


class BrokenFunctionLevelAuthorizationTest(_BankingTestCase):
    """Targets MO-API5-01: regular users must not reach admin endpoints."""

    def test_regular_user_cannot_list_users(self):
        response = self.client.get('/admin/users', headers=_bearer(self.alice_token))
        self.assertEqual(response.status_code, 403)


class UnrestrictedResourceConsumptionTest(_BankingTestCase):
    """Targets MO-API4-01: the rate limit on /transfer must reject the 4th call."""

    def test_transfer_is_rate_limited(self):
        for _ in range(3):
            response = self.client.post(
                '/accounts/1/transfer',
                headers=_bearer(self.alice_token),
                json={'amount': 1, 'to_account_id': 2},
            )
            self.assertEqual(response.status_code, 201)
        response = self.client.post(
            '/accounts/1/transfer',
            headers=_bearer(self.alice_token),
            json={'amount': 1, 'to_account_id': 2},
        )
        self.assertEqual(response.status_code, 429)


class SecurityMisconfigurationTest(_BankingTestCase):
    """Targets MO-API8-01: the secure-cookie flag must stay enabled."""

    def test_session_cookie_secure_is_true(self):
        self.assertTrue(self.app.config['SESSION_COOKIE_SECURE'])

    def test_session_cookie_httponly_is_true(self):
        self.assertTrue(self.app.config['SESSION_COOKIE_HTTPONLY'])

    def test_csrf_enabled(self):
        self.assertTrue(self.app.config['WTF_CSRF_ENABLED'])

    def test_debug_disabled(self):
        self.assertFalse(self.app.config['DEBUG'])


if __name__ == '__main__':
    unittest.main()

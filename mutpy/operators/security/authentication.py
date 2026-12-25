"""Authentication operators: JWT signature (MO-API2-01) and password
hashing (MO-API2-02)."""

import ast

from mutpy.operators.security.base import (
    _ArgumentLiftOperator, _KeywordInsertionOperator,
)


class JwtSignatureRemoval(_KeywordInsertionOperator):
    """MO-API2-01 — disable JWT signature verification on a decode call.

    OWASP API2:2023 (Broken Authentication). Code construct: MM-APICALL
    (API-call argument flip). Rewrites ``jwt.decode(token, key, algorithms=[...])``
    to pass ``options={"verify_signature": False}``.
    """

    severity = 'Critical'
    cvss_base_score = 9.8

    # A call that already passes ``options`` carries a verification policy
    # the caller supplied, which the rewrite would overwrite; the family
    # declines it as a residual site.
    _KEYWORD = 'options'
    _WEAK_VALUE = {'verify_signature': False}

    def matches(self, node):
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr != 'decode':
            return False
        is_jwt = isinstance(func.value, ast.Name) and func.value.id == 'jwt'
        has_algorithms = any(kw.arg == 'algorithms' for kw in node.keywords)
        return is_jwt or has_algorithms

    @classmethod
    def name(cls):
        return 'MO-API2-01'


class WeakPasswordHashing(_ArgumentLiftOperator):
    """MO-API2-02 — replace a password-hashing call with its plaintext input.

    OWASP API2:2023. Code construct: MM-APICALL (API-call substitution). Rewrites a
    hashing call to its bare first argument, so the credential is stored
    without hashing. Two idioms are recognized:

    * a direct hashing function, ``generate_password_hash(pw)``; and
    * a passlib hasher handle, ``bcrypt_sha256.hash(pw)`` or a
      ``bcrypt_sha256.using(rounds=4).hash(pw)`` chain (also ``.encrypt``).
    """

    severity = 'High'
    cvss_base_score = 7.5

    _HASHERS = frozenset({
        'generate_password_hash', 'hash_password', 'make_password', 'hashpw',
    })
    _PASSLIB_SCHEMES = frozenset({
        'bcrypt', 'bcrypt_sha256', 'pbkdf2_sha256', 'pbkdf2_sha512',
        'sha256_crypt', 'sha512_crypt', 'argon2', 'scrypt', 'md5_crypt',
        'des_crypt', 'phpass', 'CryptContext', 'pwd_context',
    })
    _PASSLIB_METHODS = frozenset({'hash', 'encrypt'})

    @classmethod
    def _root_name(cls, node):
        """Walk an attribute/call chain down to its base ``Name`` id."""
        while isinstance(node, (ast.Attribute, ast.Call)):
            node = node.value if isinstance(node, ast.Attribute) else node.func
        return node.id if isinstance(node, ast.Name) else None

    def _is_hashing_call(self, func):
        if isinstance(func, ast.Name):
            return func.id in self._HASHERS
        if isinstance(func, ast.Attribute):
            if func.attr in self._HASHERS:
                return True
            return (func.attr in self._PASSLIB_METHODS
                    and self._root_name(func.value) in self._PASSLIB_SCHEMES)
        return False

    def matches(self, node):
        return self._is_hashing_call(node.func)

    @classmethod
    def name(cls):
        return 'MO-API2-02'

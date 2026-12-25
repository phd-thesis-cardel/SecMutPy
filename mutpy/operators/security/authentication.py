"""Authentication operators: JWT signature (MO-API2-01) and password
hashing (MO-API2-02)."""

import ast

from mutpy.operators.base import (
    MutationOperator, MutationResign, ResidualSiteResign,
)


class JwtSignatureRemoval(MutationOperator):
    """MO-API2-01 — disable JWT signature verification on a decode call.

    OWASP API2:2023 (Broken Authentication). Code construct: MM-APICALL
    (API-call argument flip). Rewrites ``jwt.decode(token, key, algorithms=[...])``
    to pass ``options={"verify_signature": False}``.
    """

    severity = 'Critical'
    cvss_base_score = 9.8

    def mutate_Call(self, node):
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr != 'decode':
            raise MutationResign()
        is_jwt = isinstance(func.value, ast.Name) and func.value.id == 'jwt'
        has_algorithms = any(kw.arg == 'algorithms' for kw in node.keywords)
        if not (is_jwt or has_algorithms):
            raise MutationResign()
        if any(kw.arg == 'options' for kw in node.keywords):
            # Residual: the call already carries a caller-supplied verification
            # policy, which this operator would overwrite rather than weaken.
            raise ResidualSiteResign()
        options = ast.Dict(
            keys=[ast.Constant(value='verify_signature')],
            values=[ast.Constant(value=False)],
        )
        new_node = ast.Call(
            func=func,
            args=node.args,
            keywords=list(node.keywords) + [ast.keyword(arg='options', value=options)],
        )
        return ast.fix_missing_locations(ast.copy_location(new_node, node))

    @classmethod
    def name(cls):
        return 'MO-API2-01'


class WeakPasswordHashing(MutationOperator):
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

    def mutate_Call(self, node):
        if not self._is_hashing_call(node.func):
            raise MutationResign()
        if not node.args:
            raise MutationResign()
        credential = node.args[0]
        # ``hash(*creds)`` unpacks an iterable at the call site, so no single
        # expression names the credential. Lifting the argument out would
        # leave a bare ``*creds`` where an expression is required, which is a
        # syntax error rather than a mutant: Python rejects a starred
        # expression outside a call, assignment target or literal. The site is
        # a hashing call the matcher recognized, so it is a residual site.
        if isinstance(credential, ast.Starred):
            raise ResidualSiteResign()
        return credential

    @classmethod
    def name(cls):
        return 'MO-API2-02'

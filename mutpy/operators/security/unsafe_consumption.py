"""Unsafe-consumption operator: TLS verification removal (MO-API10-01)."""

from mutpy.operators.security.base import _KeywordFlipOperator


class TlsVerificationRemoval(_KeywordFlipOperator):
    """MO-API10-01 — disable TLS certificate verification on an outbound call.

    OWASP API10:2023 (Unsafe Consumption of APIs). Code construct:
    MM-APICALL (API-call argument flip). Flips a ``verify=True`` keyword to
    ``verify=False`` on an outbound HTTP client call. A call that sets
    ``verify`` from an expression is a residual site, and one that names no
    ``verify`` keyword is a miss.
    """

    severity = 'High'
    cvss_base_score = 7.5

    _KEYWORD = 'verify'
    _SECURE_VALUE = True
    _WEAK_VALUE = False

    @classmethod
    def name(cls):
        return 'MO-API10-01'

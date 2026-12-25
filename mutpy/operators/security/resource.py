"""Resource-consumption operator: rate-limit weakening (MO-API4-01)."""

from mutpy.operators.security.base import _ConstantScalingOperator


class RateLimitWeakening(_ConstantScalingOperator):
    """MO-API4-01 — scale a rate-limit threshold up by ten.

    OWASP API4:2023 (Unrestricted Resource Consumption). Code construct:
    MM-CONSTSCALE (numeric-constant scaling). Multiplies the first integer of a
    ``limiter.limit("100 per hour")`` string by a factor of ten.
    """

    severity = 'High'
    cvss_base_score = 7.5

    _METHOD_NAMES = frozenset({'limit'})
    _FACTOR = 10

    @classmethod
    def name(cls):
        return 'MO-API4-01'

"""Security-misconfiguration operators: debug flag (MO-API8-01) and CORS
wildcard (MO-API8-02)."""

from mutpy.operators.security.base import _FlagSetOperator, _WildcardOperator


class DebugModeEnable(_FlagSetOperator):
    """MO-API8-01 — turn on debug/verbose error mode.

    OWASP API8:2023 (Security Misconfiguration). Code construct:
    MM-CONFIGFLIP (config-flag flip). Sets a falsy ``DEBUG`` configuration flag to
    ``True``, which exposes verbose error responses with stack traces.
    """

    severity = 'Medium'
    cvss_base_score = 5.3

    _FLAG = 'DEBUG'

    @classmethod
    def name(cls):
        return 'MO-API8-01'


class CorsWildcard(_WildcardOperator):
    """MO-API8-02 — open the CORS origin allowlist to a wildcard.

    OWASP API8:2023. Code construct: MM-CONFIGFLIP (config/header
    rewrite). Replaces an
    ``origins=[...]`` allowlist (or an ``Access-Control-Allow-Origin``
    header assignment) with ``"*"``.
    """

    severity = 'High'
    cvss_base_score = 7.5

    _KEYWORD = 'origins'
    _HEADER = 'Access-Control-Allow-Origin'

    @classmethod
    def name(cls):
        return 'MO-API8-02'

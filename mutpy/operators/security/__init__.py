"""Security mutation operators derived from the OWASP API Security Top 10.

Identifiers and grouping follow the catalog defined in Carlos A. Delgado S.,
*Mutation testing for security evaluation of RESTful APIs* (PhD thesis,
Universidad del Valle, 2026).

This package implements the **13 first-order operators (FOMs)** of the
post-triage catalog (one or more per OWASP API Security category) and records
the **5 higher-order cross-cutting operators (HOMs)** as compositions of those
FOMs (see :mod:`mutpy.operators.security.hom`). Each operator's nine-field
specification lives in the catalog reference sheets
(the catalog reference sheets).
"""

from mutpy.operators.security.authentication import (
    JwtSignatureRemoval,
    WeakPasswordHashing,
)
from mutpy.operators.security.authorization import (
    BrokenFunctionLevelAuthorization,
    BrokenObjectLevelAuthorization,
)
from mutpy.operators.security.business_flow import BotDetectionRemoval
from mutpy.operators.security.extensibility_demo import (
    MissingAuthenticationGate,
    extensibility_demo_operators,
)
from mutpy.operators.security.hom import HOM_COMPOSITIONS, HOM_METADATA
from mutpy.operators.security.inventory import DebugEndpointExposure
from mutpy.operators.security.misconfig import CorsWildcard, DebugModeEnable
from mutpy.operators.security.property_exposure import PrivilegedFieldExposure
from mutpy.operators.security.raw_serializer import RawSerializer
from mutpy.operators.security.resource import RateLimitWeakening
from mutpy.operators.security.ssrf import UrlSchemeValidationRemoval
from mutpy.operators.security.unsafe_consumption import TlsVerificationRemoval

# The 13 first-order operators of the post-triage catalog.
security_operators = {
    BrokenObjectLevelAuthorization,   # MO-API1-01
    JwtSignatureRemoval,              # MO-API2-01
    WeakPasswordHashing,             # MO-API2-02
    PrivilegedFieldExposure,         # MO-API3-01
    RawSerializer,                   # MO-API3-03
    RateLimitWeakening,              # MO-API4-01
    BrokenFunctionLevelAuthorization,  # MO-API5-01
    BotDetectionRemoval,             # MO-API6-01
    UrlSchemeValidationRemoval,      # MO-API7-01
    DebugModeEnable,                 # MO-API8-01
    CorsWildcard,                    # MO-API8-02
    DebugEndpointExposure,           # MO-API9-02
    TlsVerificationRemoval,          # MO-API10-01
}

# CVSS-aligned severity buckets used by the metrics report's Weighted
# Mutation Score (WMS). Override any of these on the command line via
# ``--severity-weights weights.yaml``.
SEVERITY_WEIGHTS = {
    'Critical': 10,
    'High': 7,
    'Medium': 4,
    'Low': 1,
    'None': 0,
}

__all__ = [
    'BrokenObjectLevelAuthorization',
    'JwtSignatureRemoval',
    'WeakPasswordHashing',
    'PrivilegedFieldExposure',
    'RawSerializer',
    'RateLimitWeakening',
    'BrokenFunctionLevelAuthorization',
    'BotDetectionRemoval',
    'UrlSchemeValidationRemoval',
    'DebugModeEnable',
    'CorsWildcard',
    'DebugEndpointExposure',
    'TlsVerificationRemoval',
    'MissingAuthenticationGate',
    'extensibility_demo_operators',
    'HOM_COMPOSITIONS',
    'HOM_METADATA',
    'SEVERITY_WEIGHTS',
    'security_operators',
]
